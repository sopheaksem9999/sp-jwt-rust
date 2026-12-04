#!/usr/bin/env bash
# Contract gate: runs the JS and Dart client suites against the sp-jwt-rust contract harness.
#
#   scripts/contract_gate.sh [--phase1 | --phase2 | --suite <name>] [--dry-run]
#
# --phase1 (default): JS auth.contract + verify.contract, the JS cookie suite, Dart analyze/test
#                     and the Dart live smoke (including its OTP second-factor and first-factor
#                     OTP steps).
# --suite <name>:     auth | verify | mfa | otp | sessions | account | oauth. `mfa` runs the JS mfa
#                     contract suite, `otp` the JS first-factor otp suite (test mode, fixed code),
#                     `account` the JS account suite (password reset / e-mail verification routes), `oauth` the JS
#                     oauth suite (introspect / revoke / invalid_client against the seeded client).
# --phase2:           every JS contract suite (auth, verify, mfa, otp, sessions, account, oauth), the
#                     clients' offline suites and the Dart smoke, with every harness module on.
#                     It runs past a failing step and ends with a pass/fail table. The JS otp
#                     suite's wrong-code test expects 422 where PHP and this crate answer 401: that
#                     one failure is reported as KNOWN (a client-side mismatch), any other failure
#                     of the step is a FAIL. Exit 0 only when nothing FAILed.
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

if [ "$mode" = "suite" ]; then
  case "$suite" in
    auth|verify|mfa|otp|sessions|account|oauth) ;;
    *) echo "contract_gate: unknown suite '$suite'" >&2; exit 2 ;;
  esac
fi

FEATURES="testing,mfa,first-factor-otp,sessions,account,api-keys,devices,oauth-server"
js_cmd() { echo "(cd '$JS' && pnpm vitest run $1)"; }
steps=()      # "name|command"
add() { steps+=("$1|$2"); }
want() {
  case "$mode" in
    phase2) return 0 ;;
    phase1) case "$1" in otp|account|oauth) return 1 ;; *) return 0 ;; esac ;;
    *) [ "$suite" = "$1" ] ;;
  esac
}
want auth     && add "js auth"     "$(js_cmd test/core/auth.contract.test.ts)"
want verify   && add "js verify"   "$(js_cmd test/verify/verify.contract.test.ts)"
want mfa      && add "js mfa"      "$(js_cmd test/mfa/mfa.contract.test.ts)"
# Not part of --phase1: the suite expects `invalid_code` (422) for a wrong code at verify, the
# PHP package answers 401 (see CHANGELOG), so it only runs in --phase2 or on request.
want otp      && add "js otp"      "$(js_cmd test/otp/otp.contract.test.ts)"
want sessions && add "js sessions" "$(js_cmd test/sessions)"
want account  && add "js account"  "$(js_cmd test/account/account.contract.test.ts)"
# Not part of --phase1 (the OAuth module is Phase 3); --phase2 and --suite oauth run it live.
want oauth    && add "js oauth"    "$(js_cmd test/oauth/oauth.contract.test.ts)"
if [ "$mode" = "phase1" ] || [ "$mode" = "phase2" ]; then
  # The unit run must not see the harness: the contract suites go live when SP_CONTRACT_URL is
  # set, and the offline suites must stay offline.
  UNSET="-u SP_CONTRACT_URL -u SP_CONTRACT_TOKEN -u SP_CONTRACT_ISSUER -u SP_CONTRACT_USER_EMAIL -u SP_CONTRACT_USER_PASSWORD -u SP_CONTRACT_MFA_EMAIL -u SP_CONTRACT_MFA_PASSWORD -u SP_CONTRACT_OTP_DESTINATION -u SP_CONTRACT_OTP_CODE -u SP_CONTRACT_SESSIONS -u SP_CONTRACT_EMAIL -u SP_CONTRACT_PASSWORD -u SP_CONTRACT_API_KEY -u SP_CONTRACT_OAUTH_CLIENT_ID -u SP_CONTRACT_OAUTH_CLIENT_SECRET -u SP_CONTRACT_OAUTH_PUBLIC_CLIENT_ID -u SP_CONTRACT_OAUTH_DEVICE_CLIENT_ID"
  add "js offline" "(cd '$JS' && env $UNSET bash -c 'pnpm typecheck && pnpm test && pnpm check')"
  add "dart offline" "(cd '$DART' && env $UNSET dart analyze && env $UNSET dart test)"
  add "dart smoke" "(cd '$SMOKE' && dart pub get --offline && dart run bin/smoke.dart)"
fi

if [ "$dry" = 1 ]; then
  echo "CONTRACT_MFA=1 CONTRACT_OTP=1 CONTRACT_SESSIONS=1 CONTRACT_ACCOUNT=1 CONTRACT_API_KEYS=1 CONTRACT_DEVICES=1 CONTRACT_OAUTH=1 cargo run --features $FEATURES --example contract_server -- --port <free> --print-env"
  for entry in "${steps[@]}"; do echo "${entry#*|}"; done
  exit 0
fi

PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')"
cd "$ROOT"
cargo build --features "$FEATURES" --example contract_server >/dev/null
SERVER="$ROOT/target/debug/examples/contract_server"
WORK="$(mktemp -d "${TMPDIR:-$ROOT/.superpowers}/contract_gate.XXXXXX")"
trap 'kill "${SERVER_PID:-0}" 2>/dev/null || true; rm -rf "$WORK"' EXIT

# The harness always runs with every module: the Dart smoke drives them, and the JS suites need
# them. They add seeded users and routes; the suites that do not use them never see them.
export CONTRACT_MFA=1 CONTRACT_OTP=1 CONTRACT_SESSIONS=1 SP_CONTRACT_SESSIONS=1 CONTRACT_ACCOUNT=1 CONTRACT_API_KEYS=1 CONTRACT_DEVICES=1 CONTRACT_OAUTH=1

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
# The JS sessions and account contract suites read the seeded user as SP_CONTRACT_EMAIL / SP_CONTRACT_PASSWORD.
export SP_CONTRACT_EMAIL="${SP_CONTRACT_USER_EMAIL:-}" SP_CONTRACT_PASSWORD="${SP_CONTRACT_USER_PASSWORD:-}"
# The server's stderr holds only its own log lines (the credentials go to the pipe above),
# so showing its tail is safe; the credential lines are filtered out anyway.
server_log() { tail -n 20 "$WORK/err" 2>/dev/null | grep -Ev 'SP_CONTRACT_|eyJ|spak_' >&2 || true; }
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

scrub() { sed -E 's#/Users/[^ ]*/sp-nodejs#<clients>#g; s#spak_[a-z0-9]+_[a-z0-9]+\.[0-9a-f]+#spak_***#g; s#eyJ[A-Za-z0-9_.-]+#<jwt>#g'; }
# The JS otp suite's wrong-code test expects 422; PHP and this crate answer 401. True when the
# step's only failed test is that one (so the mismatch is the client's, not a regression here).
only_known_otp_failure() {
  local failed
  failed="$(grep -E '^ *(FAIL|×|✗)' "$1" | grep -Ev 'wrong code|invalid.?code' || true)"
  [ -z "$failed" ] && grep -Eq '^ *(FAIL|×|✗).*(wrong code|invalid.?code)' "$1"
}

status=0
names=(); results=()
for entry in "${steps[@]}"; do
  name="${entry%%|*}"; cmd="${entry#*|}"
  echo "--- $name: ${cmd//$ROOT/.}" | scrub
  out="$WORK/step.out"
  if bash -c "$cmd" >"$out" 2>&1; then
    result="PASS"
  elif [ "$name" = "js otp" ] && only_known_otp_failure "$out"; then
    result="KNOWN (otp wrong-code expects 422; PHP and Rust answer 401)"
  else
    result="FAIL"; status=1
  fi
  [ "$result" = "PASS" ] || { tail -n 40 "$out" | scrub; }
  # What ran (a skipped suite is visible here, never silently green).
  grep -E '^ *(Test Files|Tests|OK |SKIP )|All tests passed|tests? passed' "$out" | scrub || true
  names+=("$name"); results+=("$result")
  if [ "$result" = "FAIL" ] && [ "$mode" = "phase1" ]; then
    echo "contract_gate: step failed" >&2; server_log; break
  fi
done
echo
echo "contract gate ($mode)"
printf '%-14s %s\n' "step" "result"
for i in "${!names[@]}"; do printf '%-14s %s\n' "${names[$i]}" "${results[$i]}"; done
[ "$status" = 0 ] || server_log
exit "$status"
