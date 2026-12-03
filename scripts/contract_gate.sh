#!/usr/bin/env bash
# Contract gate: runs the JS and Dart client suites against the sp-jwt-rust contract harness.
#
#   scripts/contract_gate.sh [--phase1 | --phase2 | --suite <name>] [--dry-run]
#
# --phase1 (default): JS auth.contract + verify.contract, the JS cookie suite, Dart analyze/test
#                     and the Dart live smoke (including its OTP second-factor and first-factor
#                     OTP steps).
# --suite <name>:     auth | verify | mfa | otp | sessions | account (auth, verify, mfa, otp and
#                     sessions are wired; the others report "not wired" and exit 3). `mfa` runs the JS mfa
#                     contract suite, `otp` the JS first-factor otp suite (test mode, fixed code).
# --phase2:           not wired yet (exit 3).
# --dry-run:          print the commands, start nothing.
#
# The server binds 127.0.0.1 on a free port, is killed on exit, and its throwaway credentials are
# reach this script over a pipe into its environment only: nothing is written to disk or printed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLIENTS="${SP_CLIENTS_DIR:-$ROOT/../sp-nodejs}"
JS="$CLIENTS/sp-jwt-auth-js"
DART="$CLIENTS/sp-jwt-auth-dart"
SMOKE="$ROOT/contract/dart_smoke"

mode="phase1"; suite=""; dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --phase1) mode="phase1" ;;
    --phase2) mode="phase2" ;;
    --suite) mode="suite"; suite="${2:-}"; shift ;;
    --dry-run) dry=1 ;;
    *) echo "contract_gate: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$mode" = "phase2" ]; then
  echo "contract_gate: phase 2 is not wired" >&2; exit 3
fi
if [ "$mode" = "suite" ]; then
  case "$suite" in
    auth|verify|mfa|otp|sessions) ;;
    account) echo "contract_gate: suite '$suite' is not wired" >&2; exit 3 ;;
    *) echo "contract_gate: unknown suite '$suite'" >&2; exit 2 ;;
  esac
fi

js_cmd() { echo "(cd '$JS' && pnpm vitest run $1)"; }
steps=()
want() { [ "$mode" = "phase1" ] || [ "$suite" = "$1" ]; }
want auth   && steps+=("$(js_cmd test/core/auth.contract.test.ts)")
want verify && steps+=("$(js_cmd test/verify/verify.contract.test.ts)")
want mfa    && steps+=("$(js_cmd test/mfa/mfa.contract.test.ts)")
want sessions && steps+=("$(js_cmd test/sessions)")
# Not part of --phase1: the suite expects `invalid_code` (422) for a wrong code at verify, the
# PHP package answers 401 (see CHANGELOG), so it only runs on request.
[ "$suite" = otp ] && steps+=("$(js_cmd test/otp/otp.contract.test.ts)")
if [ "$mode" = "phase1" ]; then
  # The unit run must not see the harness: the mfa/otp/sessions/account/oauth/social contract
  # suites go live when SP_CONTRACT_URL is set, and those modules are Phase 2.
  steps+=("(cd '$JS' && env -u SP_CONTRACT_URL -u SP_CONTRACT_TOKEN -u SP_CONTRACT_ISSUER -u SP_CONTRACT_USER_EMAIL -u SP_CONTRACT_USER_PASSWORD -u SP_CONTRACT_MFA_EMAIL -u SP_CONTRACT_MFA_PASSWORD -u SP_CONTRACT_OTP_DESTINATION -u SP_CONTRACT_OTP_CODE -u SP_CONTRACT_SESSIONS -u SP_CONTRACT_EMAIL -u SP_CONTRACT_PASSWORD bash -c 'pnpm typecheck && pnpm test && pnpm check')")
  steps+=("(cd '$DART' && dart analyze && dart test)")
  steps+=("(cd '$SMOKE' && dart pub get --offline && dart run bin/smoke.dart)")
fi

if [ "$dry" = 1 ]; then
  echo "CONTRACT_MFA=1 CONTRACT_OTP=1 CONTRACT_SESSIONS=1 cargo run --features testing,mfa,first-factor-otp,sessions --example contract_server -- --port <free> --print-env"
  for s in "${steps[@]}"; do echo "$s"; done
  exit 0
fi

PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')"
cd "$ROOT"
cargo build --features testing,mfa,first-factor-otp,sessions --example contract_server >/dev/null
SERVER="$ROOT/target/debug/examples/contract_server"
WORK="$(mktemp -d "${TMPDIR:-$ROOT/.superpowers}/contract_gate.XXXXXX")"
trap 'kill "${SERVER_PID:-0}" 2>/dev/null || true; rm -rf "$WORK"' EXIT

# The harness always runs with the MFA, first-factor OTP and session routes: the Dart smoke
# drives them, and the JS mfa / otp / sessions suites need them. They add seeded users; the other suites never see them.
export CONTRACT_MFA=1 CONTRACT_OTP=1 CONTRACT_SESSIONS=1 SP_CONTRACT_SESSIONS=1

# The credentials travel over a pipe straight into this shell's environment (never a file).
mkfifo "$WORK/env"
"$SERVER" --port "$PORT" --print-env >"$WORK/env" 2>"$WORK/err" &
SERVER_PID=$!
exec 3<"$WORK/env"
while IFS= read -r -u 3 line; do
  case "$line" in SP_CONTRACT_*=*) export "$line" ;; esac
  [ "${line%%=*}" = "SP_CONTRACT_END" ] && break
done
exec 3<&-
# The JS sessions contract suite reads the seeded user as SP_CONTRACT_EMAIL / SP_CONTRACT_PASSWORD.
export SP_CONTRACT_EMAIL="${SP_CONTRACT_USER_EMAIL:-}" SP_CONTRACT_PASSWORD="${SP_CONTRACT_USER_PASSWORD:-}"
# The server's stderr holds only its own log lines (the credentials go to the pipe above),
# so showing its tail is safe; the credential lines are filtered out anyway.
server_log() { tail -n 20 "$WORK/err" 2>/dev/null | grep -Ev 'SP_CONTRACT_|eyJ' >&2 || true; }
kill -0 "$SERVER_PID" 2>/dev/null || { echo "contract_gate: server exited early" >&2; server_log; exit 1; }
ready=0
for _ in $(seq 1 100); do
  if curl -fsS "http://127.0.0.1:$PORT/.well-known/sp-jwt-auth/jwks.json" >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$SERVER_PID" 2>/dev/null || break
  sleep 0.1
done
if [ "$ready" != 1 ]; then
  echo "contract_gate: server never became ready on port $PORT" >&2
  server_log
  exit 1
fi

status=0
for s in "${steps[@]}"; do
  echo "--- ${s//$ROOT/.}" | sed -E 's#/Users/[^ ]*/sp-nodejs#<clients>#g'
  bash -c "$s" || { status=$?; echo "contract_gate: step failed (exit $status)" >&2; server_log; break; }
done
exit "$status"
