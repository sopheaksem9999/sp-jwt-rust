// Live smoke: the sp_jwt_auth Dart client against the sp-jwt-rust contract harness.
// Reads SP_CONTRACT_URL, SP_CONTRACT_USER_EMAIL and SP_CONTRACT_USER_PASSWORD; never prints a
// token or code. Exits non-zero on the first failed expectation. When SP_CONTRACT_MFA_EMAIL and
// SP_CONTRACT_MFA_PASSWORD are set (the harness runs with CONTRACT_MFA=1) it also drives the
// OTP second factor, and the first-factor OTP sign-in when the harness runs with
// CONTRACT_OTP=1 (SP_CONTRACT_OTP_DESTINATION and SP_CONTRACT_OTP_CODE). With
// SP_CONTRACT_SESSIONS=1 (the gate sets it when the harness runs with CONTRACT_SESSIONS=1) it
// lists the user's sessions and revokes the others.
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:sp_jwt_auth/mfa.dart';
import 'package:sp_jwt_auth/otp.dart';
import 'package:sp_jwt_auth/sessions.dart';
import 'package:sp_jwt_auth/sp_jwt_auth.dart';

void expect(bool ok, String what) {
  if (!ok) {
    stderr.writeln('FAIL: $what');
    exit(1);
  }
}

String env(String name) {
  final value = Platform.environment[name];
  if (value == null || value.isEmpty) {
    stderr.writeln('missing environment variable $name');
    exit(2);
  }
  return value;
}

/// The harness login answers `{user, token:{...}}`; refresh answers the flat token object.
StoredSession parseSession(dynamic body) {
  if (body is Map && body['token'] is Map) {
    final merged = Map<String, dynamic>.from(body['token'] as Map);
    if (body['user'] is Map) {
      merged['user'] = Map<String, dynamic>.from(body['user'] as Map);
    }
    return StoredSession.fromEnvelope(merged);
  }
  return StoredSession.fromEnvelope(body);
}

Future<void> main() async {
  final base = Uri.parse(env('SP_CONTRACT_URL'));
  final credentials = {
    'email': env('SP_CONTRACT_USER_EMAIL'),
    'password': env('SP_CONTRACT_USER_PASSWORD'),
  };
  final dio = Dio(BaseOptions(validateStatus: (_) => true));

  SpJwtAuth client(MemoryTokenStore store) => SpJwtAuth(
    baseUrl: base,
    endpoints: Endpoints(
      login: '/auth/login',
      refresh: '/auth/refresh',
      logout: '/auth/logout',
      whoami: '/me',
      parseSession: parseSession,
    ),
    store: store,
    // Larger than the access token lifetime, so `accessToken()` always refreshes.
    refreshAhead: const Duration(hours: 1),
    dio: Dio(),
  );

  Future<int> refreshStatus(String refreshToken) async =>
      (await dio.postUri(
        base.resolve('/auth/refresh'),
        data: {'refresh_token': refreshToken},
      )).statusCode ??
      0;

  // login
  final store = MemoryTokenStore();
  final auth = client(store);
  final result = await auth.login(credentials);
  expect(result is AuthenticatedResult, 'login authenticates');
  final first = await store.read();
  expect(
    first != null && first.accessToken.isNotEmpty,
    'login stores an access token',
  );
  final firstRefresh = first!.refreshToken ?? '';
  expect(firstRefresh.isNotEmpty, 'login stores a refresh token');

  // refresh rotation
  final rotated = await auth.accessToken();
  expect(
    rotated != null && rotated.isNotEmpty,
    'refresh returns an access token',
  );
  final second = await store.read();
  expect(second != null, 'refresh stores the session');
  expect(
    (second!.refreshToken ?? '').isNotEmpty &&
        second.refreshToken != firstRefresh,
    'refresh rotates the refresh token',
  );

  // reuse of the already-rotated token ends the session (the rotated one dies too)
  expect(
    await refreshStatus(firstRefresh) == 401,
    'reused refresh token is 401',
  );
  expect(
    await refreshStatus(second.refreshToken!) == 401,
    'reuse detection revoked the session',
  );

  // logout
  final store2 = MemoryTokenStore();
  final auth2 = client(store2);
  await auth2.login(credentials);
  final live = await store2.read();
  final liveRefresh = live?.refreshToken ?? '';
  expect(liveRefresh.isNotEmpty, 'second login stores a refresh token');
  final me = await dio.getUri(
    base.resolve('/me'),
    options: Options(headers: {'Authorization': 'Bearer ${live!.accessToken}'}),
  );
  expect(me.statusCode == 200, 'me works with the access token');
  await auth2.logout();
  expect(await store2.read() == null, 'logout clears the local session');
  expect(await refreshStatus(liveRefresh) == 401, 'logout revoked the session');

  stdout.writeln('OK login/refresh/reuse/logout');

  // Sessions: list and revoke-others (only against a harness started with CONTRACT_SESSIONS=1)
  if (Platform.environment['SP_CONTRACT_SESSIONS'] != '1') {
    stdout.writeln('SKIP sessions (no SP_CONTRACT_SESSIONS)');
  } else {
    final otherStore = MemoryTokenStore();
    await client(otherStore).login(credentials);
    final otherRefresh = (await otherStore.read())?.refreshToken ?? '';
    final storeS = MemoryTokenStore();
    final authS = client(storeS);
    await authS.login(credentials);
    final sessions = SessionsModule(authS, host: SessionsHost.spJwtAuth);
    final listed = await sessions.list();
    expect(listed.length >= 2, 'the user has at least two sessions');
    expect(
      listed.where((s) => s['current'] == true).length == 1,
      'exactly one session is current',
    );
    await sessions.revokeOthers();
    final after = await sessions.list();
    expect(after.length == 1, 'revoke-others leaves one session');
    expect(after.single['current'] == true, 'the remaining session is current');
    expect(
      await refreshStatus(otherRefresh) == 401,
      'a revoked session cannot refresh',
    );
    stdout.writeln('OK sessions list/revoke-others');
  }

  // First-factor OTP sign-in (only against a harness started with CONTRACT_OTP=1)
  final otpDestination =
      Platform.environment['SP_CONTRACT_OTP_DESTINATION'] ?? '';
  if (otpDestination.isEmpty) {
    stdout.writeln('SKIP first-factor otp (no SP_CONTRACT_OTP_DESTINATION)');
  } else {
    final store4 = MemoryTokenStore();
    final auth4 = client(store4);
    // One module instance: it keeps the challenge id between request and verify.
    final otp = OtpModule(auth4);
    await otp.sendOtp(identifier: otpDestination);
    var wrongOtpRejected = false;
    try {
      await otp.verifyOtp(identifier: otpDestination, code: '000000');
    } on DioException catch (e) {
      wrongOtpRejected = e.response?.statusCode == 401;
    }
    expect(wrongOtpRejected, 'a wrong first-factor code is 401');
    final signedIn = await otp.verifyOtp(
      identifier: otpDestination,
      code: env('SP_CONTRACT_OTP_CODE'),
    );
    expect(signedIn is AuthenticatedResult, 'the test code signs in');
    final session4 = await store4.read();
    expect(
      session4 != null && (session4.refreshToken ?? '').isNotEmpty,
      'first-factor otp stores a session',
    );
    stdout.writeln('OK first-factor otp');
  }

  // OTP second factor (only against a harness started with CONTRACT_MFA=1)
  final mfaEmail = Platform.environment['SP_CONTRACT_MFA_EMAIL'] ?? '';
  if (mfaEmail.isEmpty) {
    stdout.writeln('SKIP second factor (no SP_CONTRACT_MFA_EMAIL)');
    return;
  }
  final store3 = MemoryTokenStore();
  final auth3 = client(store3);
  final first3 = await auth3.login({
    'email': mfaEmail,
    'password': env('SP_CONTRACT_MFA_PASSWORD'),
  });
  expect(
    first3 is SecondFactorRequiredResult,
    'mfa login asks for a second factor',
  );
  expect(await store3.read() == null, 'no session before the second factor');
  final challengeId = (first3 as SecondFactorRequiredResult).challengeId;
  Future<String> lastCode() async {
    final res = await dio.getUri(base.resolve('/__contract/last-otp'));
    return (res.data as Map)['code'] as String;
  }

  final code = await lastCode();
  final wrong = code == '000000' ? '000001' : '000000';
  var wrongRejected = false;
  try {
    await MfaModule(auth3).verify(challengeId: challengeId, code: wrong);
  } on DioException catch (e) {
    wrongRejected = e.response?.statusCode == 401;
  }
  expect(wrongRejected, 'a wrong code is 401');
  final done = await MfaModule(
    auth3,
  ).verify(challengeId: challengeId, code: code);
  expect(done is AuthenticatedResult, 'the right code completes the login');
  final session3 = await store3.read();
  expect(
    session3 != null && (session3.refreshToken ?? '').isNotEmpty,
    'the second factor stores a session',
  );
  var replayRejected = false;
  try {
    await MfaModule(auth3).verify(challengeId: challengeId, code: code);
  } on DioException catch (e) {
    replayRejected = e.response?.statusCode == 401;
  }
  expect(replayRejected, 'a used code is 401');
  stdout.writeln('OK second factor (otp)');
}
