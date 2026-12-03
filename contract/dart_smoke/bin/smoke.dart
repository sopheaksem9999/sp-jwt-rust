// Live smoke: the sp_jwt_auth Dart client against the sp-jwt-rust contract harness.
// Reads SP_CONTRACT_URL, SP_CONTRACT_USER_EMAIL and SP_CONTRACT_USER_PASSWORD; never prints a
// token. Exits non-zero on the first failed expectation.
import 'dart:io';

import 'package:dio/dio.dart';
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
          ))
          .statusCode ??
      0;

  // login
  final store = MemoryTokenStore();
  final auth = client(store);
  final result = await auth.login(credentials);
  expect(result is AuthenticatedResult, 'login authenticates');
  final first = await store.read();
  expect(first != null && first.accessToken.isNotEmpty, 'login stores an access token');
  final firstRefresh = first!.refreshToken ?? '';
  expect(firstRefresh.isNotEmpty, 'login stores a refresh token');

  // refresh rotation
  final rotated = await auth.accessToken();
  expect(rotated != null && rotated.isNotEmpty, 'refresh returns an access token');
  final second = await store.read();
  expect(second != null, 'refresh stores the session');
  expect(
    (second!.refreshToken ?? '').isNotEmpty && second.refreshToken != firstRefresh,
    'refresh rotates the refresh token',
  );

  // reuse of the already-rotated token ends the session (the rotated one dies too)
  expect(await refreshStatus(firstRefresh) == 401, 'reused refresh token is 401');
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
}
