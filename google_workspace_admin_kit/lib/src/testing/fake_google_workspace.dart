// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../directory_client.dart';
import '../model.dart';
import '../sha512_crypt.dart';
import 'rsa.dart';

/// A service account key generated on the fly (RSA pair in memory), never a
/// real credential.
final class TestServiceAccount {
  TestServiceAccount({
    this.clientEmail = 'kit-test@fake-project.iam.gserviceaccount.com',
    this.privateKeyId = 'fake-key-id',
    this.clientId = '000000000000000000000',
    this.projectId = 'fake-project',
    TestRsaKeyPair? keyPair,
  }) : keyPair = keyPair ?? TestRsaKeyPair.generate();

  final String clientEmail;
  final String privateKeyId;
  final String clientId;
  final String projectId;
  final TestRsaKeyPair keyPair;

  /// Service account JSON in Google's format, with [tokenUri].
  String toJson({required String tokenUri}) => jsonEncode({
    'type': 'service_account',
    'project_id': projectId,
    'private_key_id': privateKeyId,
    'private_key': keyPair.toPkcs8Pem(),
    'client_email': clientEmail,
    'client_id': clientId,
    'auth_uri': 'https://accounts.google.com/o/oauth2/auth',
    'token_uri': tokenUri,
  });
}

/// A user of the [FakeGoogleWorkspace].
final class FakeWorkspaceUser {
  FakeWorkspaceUser({
    required this.id,
    required this.primaryEmail,
    this.aliases = const [],
    this.suspended = false,
    this.isAdmin = false,
    this.isDelegatedAdmin = false,
  });

  final String id;
  final String primaryEmail;
  final List<String> aliases;
  bool suspended;
  bool isAdmin;
  bool isDelegatedAdmin;

  /// Last password written by `users.update`/`users.patch`.
  String? password;
  String? hashFunction;
  bool? changePasswordAtNextLogin;

  /// Number of accepted `users.signOut` calls.
  int signOutCount = 0;

  Map<String, Object?> toJson() => {
    'kind': 'admin#directory#user',
    'id': id,
    'primaryEmail': primaryEmail,
    if (aliases.isNotEmpty) 'aliases': aliases,
    'suspended': suspended,
    'isAdmin': isAdmin,
    'isDelegatedAdmin': isDelegatedAdmin,
  };
}

/// Operations of the [FakeGoogleWorkspace].
enum FakeOperation { token, get, update, patch, signOut, list }

/// An error the [FakeGoogleWorkspace] returns instead of the normal answer.
final class FakeGoogleError {
  const FakeGoogleError(
    this.statusCode,
    this.message, {
    this.echoPassword = false,
    this.times,
  });

  final int statusCode;
  final String message;

  /// Appends the received `password` to the message, to check that clients
  /// remove it from their errors.
  final bool echoPassword;

  /// How many times to fail; `null` means until removed.
  final int? times;
}

/// A request received by the [FakeGoogleWorkspace].
final class FakeCall {
  FakeCall({
    required this.operation,
    required this.method,
    required this.path,
    required this.query,
    required this.userKey,
    required this.body,
    required this.statusCode,
  });

  final FakeOperation operation;
  final String method;
  final String path;
  final Map<String, String> query;

  /// The user key of the URL (id, e-mail or alias), if any.
  final String? userKey;

  /// The JSON body (update/patch) or form fields (token).
  final Map<String, Object?>? body;

  /// Status answered.
  final int statusCode;

  /// Names of the JSON body fields.
  Set<String> get bodyFields => body?.keys.toSet() ?? const {};
}

/// A JWT assertion received at `/token` whose RS256 signature was valid.
final class FakeTokenAssertion {
  FakeTokenAssertion(this.header, this.claims);

  final Map<String, Object?> header;
  final Map<String, Object?> claims;

  String? get kid => header['kid'] as String?;
  String? get alg => header['alg'] as String?;
  String? get iss => claims['iss'] as String?;

  /// The impersonated user (domain-wide delegation).
  String? get sub => claims['sub'] as String?;
  String? get aud => claims['aud'] as String?;
  List<String> get scopes =>
      (claims['scope'] as String? ?? '').split(' ').where((s) => s.isNotEmpty)
          .toList();
  int? get iat => claims['iat'] as int?;
  int? get exp => claims['exp'] as int?;
}

/// A local fake of the Google OAuth token endpoint (JWT bearer, RFC 7523)
/// and of the Directory API `users.get`, `users.update`, `users.patch`,
/// `users.signOut` and `users.list`, for tests without network.
///
/// `/token` only accepts assertions signed by [serviceAccount], with `iss` =
/// its e-mail, `sub` in [authorizedAdmins] and scopes in [authorizedScopes]
/// (the domain-wide delegation of the Admin console). The Directory API only
/// accepts the tokens it issued, checking their scopes per operation.
///
/// ```dart
/// final google = await FakeGoogleWorkspace.start();
/// addTearDown(google.close);
/// google.addUser(FakeWorkspaceUser(id: '1', primaryEmail: 'a@example.test'));
/// final client = google.client();
/// await client.setPasswordHash('1', Sha512Crypt.hash('secret'));
/// expect(google.users['1']!.hashFunction, 'crypt');
/// ```
final class FakeGoogleWorkspace {
  FakeGoogleWorkspace._(this._server, this.serviceAccount, this.admin)
    : authorizedAdmins = {admin};

  /// Starts on `127.0.0.1` on a free port. A [serviceAccount] is generated
  /// when not given (RSA 2048, takes a moment).
  static Future<FakeGoogleWorkspace> start({
    String admin = 'admin@example.test',
    TestServiceAccount? serviceAccount,
  }) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final fake = FakeGoogleWorkspace._(
      server,
      serviceAccount ?? TestServiceAccount(),
      admin,
    );
    server.listen(fake._handle);
    return fake;
  }

  /// The `aud` Google requires in the assertion.
  static const String googleTokenAudience =
      'https://oauth2.googleapis.com/token';

  final HttpServer _server;

  /// The service account whose key signs accepted assertions.
  final TestServiceAccount serviceAccount;

  /// The default impersonated admin.
  final String admin;

  /// Users that may be impersonated (`sub`).
  final Set<String> authorizedAdmins;

  /// Scopes authorized for the service account (domain-wide delegation).
  final Set<String> authorizedScopes = {
    DirectoryScopes.user,
    DirectoryScopes.userReadonly,
    DirectoryScopes.userSecurity,
  };

  /// Users by id.
  final Map<String, FakeWorkspaceUser> users = {};

  /// `expires_in` of issued tokens, in seconds.
  int tokenLifetimeSeconds = 3599;

  /// Delay before answering any request.
  Duration delay = Duration.zero;

  /// Errors to answer instead of the normal response, per operation.
  final Map<FakeOperation, FakeGoogleError> errors = {};

  /// Every request received, in order.
  final List<FakeCall> calls = [];

  /// Assertions with a valid signature, in order.
  final List<FakeTokenAssertion> assertions = [];

  final Map<String, ({Set<String> scopes, DateTime expiry})> _tokens = {};
  final Map<FakeOperation, int> _errorCounts = {};
  var _tokenCounter = 0;

  /// Base URL (the `rootUrl` of the Directory API client).
  String get rootUrl => 'http://127.0.0.1:${_server.port}/';

  /// `token_uri` of [serviceAccountJson].
  String get tokenUri => '${rootUrl}token';

  /// Requests received at `/token`, accepted or not.
  int get tokenRequests =>
      calls.where((c) => c.operation == FakeOperation.token).length;

  /// Calls of [operation].
  List<FakeCall> callsOf(FakeOperation operation) =>
      calls.where((c) => c.operation == operation).toList();

  /// Service account JSON whose `token_uri` points to this server.
  String serviceAccountJson() => serviceAccount.toJson(tokenUri: tokenUri);

  /// Writes [serviceAccountJson] to `service-account.json` in [directory] and
  /// returns the path.
  Future<String> writeServiceAccountFile(Directory directory) async {
    final file = File(
      '${directory.path}${Platform.pathSeparator}service-account.json',
    );
    await file.writeAsString(serviceAccountJson());
    return file.path;
  }

  /// A [WorkspaceDirectoryClient] pointed to this server.
  WorkspaceDirectoryClient client({
    List<String> scopes = const [DirectoryScopes.user],
    String? impersonatedAdmin,
    Duration timeout = const Duration(seconds: 10),
    DateTime Function()? clock,
  }) => WorkspaceDirectoryClient(
    serviceAccountJson: serviceAccountJson(),
    impersonatedAdmin: impersonatedAdmin ?? admin,
    scopes: scopes,
    rootUrl: rootUrl,
    timeout: timeout,
    clock: clock,
  );

  /// Adds [user], found by id, primary e-mail and aliases (case-insensitive).
  void addUser(FakeWorkspaceUser user) => users[user.id] = user;

  /// The user of [key] (id, primary e-mail or alias), or `null`.
  FakeWorkspaceUser? user(String key) {
    final byId = users[key];
    if (byId != null) return byId;
    final lower = key.toLowerCase();
    for (final u in users.values) {
      if (u.primaryEmail.toLowerCase() == lower ||
          u.aliases.any((a) => a.toLowerCase() == lower)) {
        return u;
      }
    }
    return null;
  }

  /// Invalidates every issued token, as when they expire or are revoked.
  void revokeTokens() => _tokens.clear();

  /// Forgets users, calls, assertions, errors and delay; issued tokens stay
  /// valid.
  void reset() {
    users.clear();
    calls.clear();
    assertions.clear();
    errors.clear();
    _errorCounts.clear();
    delay = Duration.zero;
    tokenLifetimeSeconds = 3599;
    authorizedAdmins
      ..clear()
      ..add(admin);
    authorizedScopes
      ..clear()
      ..addAll({
        DirectoryScopes.user,
        DirectoryScopes.userReadonly,
        DirectoryScopes.userSecurity,
      });
  }

  /// Stops the server, dropping pending connections.
  Future<void> close() => _server.close(force: true);

  FakeGoogleError? _error(FakeOperation operation) {
    final error = errors[operation];
    if (error == null) return null;
    final count = (_errorCounts[operation] ?? 0) + 1;
    _errorCounts[operation] = count;
    if (error.times != null && count >= error.times!) {
      errors.remove(operation);
      _errorCounts.remove(operation);
    }
    return error;
  }

  Future<void> _handle(HttpRequest request) async {
    try {
      if (delay > Duration.zero) await Future<void>.delayed(delay);
      final segments = request.uri.pathSegments;
      if (request.method == 'POST' && request.uri.path == '/token') {
        await _token(request);
      } else if (segments.length >= 4 &&
          segments.take(4).join('/') == 'admin/directory/v1/users') {
        await _users(request, segments.skip(4).toList());
      } else {
        _apiError(request.response, 404, 'Not Found');
      }
    } catch (e) {
      _apiError(request.response, 500, 'fake Google error: $e');
    }
  }

  void _record(
    HttpRequest request,
    FakeOperation operation,
    int status, {
    String? userKey,
    Map<String, Object?>? body,
  }) => calls.add(
    FakeCall(
      operation: operation,
      method: request.method,
      path: request.uri.path,
      query: request.uri.queryParameters,
      userKey: userKey,
      body: body,
      statusCode: status,
    ),
  );

  Future<void> _token(HttpRequest request) async {
    final response = request.response;
    final form = Uri.splitQueryString(await utf8.decodeStream(request));
    void answer(int status, Map<String, Object?> body) {
      _record(request, FakeOperation.token, status, body: form);
      _json(response, status, body);
    }

    final injected = _error(FakeOperation.token);
    if (injected != null) {
      return answer(injected.statusCode, {
        'error': 'unauthorized_client',
        'error_description': injected.message,
      });
    }
    if (form['grant_type'] != 'urn:ietf:params:oauth:grant-type:jwt-bearer') {
      return answer(400, {
        'error': 'unsupported_grant_type',
        'error_description': 'Invalid grant_type.',
      });
    }
    final assertion = _verify(form['assertion'] ?? '');
    if (assertion == null) {
      return answer(400, {
        'error': 'invalid_grant',
        'error_description': 'Invalid JWT Signature.',
      });
    }
    assertions.add(assertion);
    final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    final iat = assertion.iat ?? 0;
    final exp = assertion.exp ?? 0;
    if (assertion.alg != 'RS256' ||
        assertion.iss != serviceAccount.clientEmail ||
        (assertion.aud != googleTokenAudience && assertion.aud != tokenUri) ||
        exp <= iat ||
        exp - iat > 3600 ||
        iat > now + 300 ||
        exp < now - 300) {
      return answer(400, {
        'error': 'invalid_grant',
        'error_description': 'Invalid JWT: claims rejected.',
      });
    }
    final sub = assertion.sub;
    final scopes = assertion.scopes.toSet();
    if (sub == null ||
        !authorizedAdmins.contains(sub) ||
        scopes.isEmpty ||
        !authorizedScopes.containsAll(scopes)) {
      return answer(401, {
        'error': 'unauthorized_client',
        'error_description':
            'Client is unauthorized to retrieve access tokens using this '
            'method, or client not authorized for any of the scopes '
            'requested.',
      });
    }
    final token = 'ya29.fake-token-${++_tokenCounter}';
    _tokens[token] = (
      scopes: scopes,
      expiry: DateTime.now().add(Duration(seconds: tokenLifetimeSeconds)),
    );
    answer(200, {
      'access_token': token,
      'expires_in': tokenLifetimeSeconds,
      'token_type': 'Bearer',
    });
  }

  FakeTokenAssertion? _verify(String compact) {
    try {
      final parts = compact.split('.');
      if (parts.length != 3) return null;
      final signature = base64Url.decode(base64Url.normalize(parts[2]));
      if (!serviceAccount.keyPair.verifyRs256(
        ascii.encode('${parts[0]}.${parts[1]}'),
        signature,
      )) {
        return null;
      }
      Map<String, Object?> decode(String part) =>
          jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(part))))
              as Map<String, Object?>;
      final header = decode(parts[0]);
      if (header['kid'] != null &&
          header['kid'] != serviceAccount.privateKeyId) {
        return null;
      }
      return FakeTokenAssertion(header, decode(parts[1]));
    } catch (_) {
      return null;
    }
  }

  static const _readScopes = {
    DirectoryScopes.user,
    DirectoryScopes.userReadonly,
  };

  Future<void> _users(HttpRequest request, List<String> rest) async {
    final response = request.response;
    final method = request.method;
    final FakeOperation operation;
    final String? key;
    if (rest.isEmpty && method == 'GET') {
      operation = FakeOperation.list;
      key = null;
    } else if (rest.length == 1 && method == 'GET') {
      operation = FakeOperation.get;
      key = rest[0];
    } else if (rest.length == 1 && method == 'PUT') {
      operation = FakeOperation.update;
      key = rest[0];
    } else if (rest.length == 1 && method == 'PATCH') {
      operation = FakeOperation.patch;
      key = rest[0];
    } else if (rest.length == 2 && rest[1] == 'signOut' && method == 'POST') {
      operation = FakeOperation.signOut;
      key = rest[0];
    } else {
      return _apiError(response, 405, 'Method Not Allowed');
    }

    Map<String, Object?>? body;
    if (operation == FakeOperation.update || operation == FakeOperation.patch) {
      final decoded = jsonDecode(await utf8.decodeStream(request));
      if (decoded is! Map<String, Object?>) {
        _record(request, operation, 400, userKey: key);
        return _apiError(response, 400, 'Invalid JSON payload received.');
      }
      body = decoded;
    }

    void fail(int status, String message) {
      _record(request, operation, status, userKey: key, body: body);
      _apiError(response, status, message);
    }

    void ok(int status, [Object? json]) {
      _record(request, operation, status, userKey: key, body: body);
      if (json == null) {
        response.statusCode = status;
        unawaited(response.close());
      } else {
        _json(response, status, json);
      }
    }

    final authorization = request.headers.value(
      HttpHeaders.authorizationHeader,
    );
    final token =
        authorization != null && authorization.startsWith('Bearer ')
            ? _tokens[authorization.substring('Bearer '.length)]
            : null;
    if (token == null || DateTime.now().isAfter(token.expiry)) {
      return fail(401, 'Request had invalid authentication credentials.');
    }
    final required = switch (operation) {
      FakeOperation.get || FakeOperation.list => _readScopes,
      FakeOperation.signOut => {DirectoryScopes.userSecurity},
      _ => {DirectoryScopes.user},
    };
    if (!token.scopes.any(required.contains)) {
      return fail(403, 'Request had insufficient authentication scopes.');
    }

    final injected = _error(operation);
    if (injected != null) {
      final echo =
          injected.echoPassword && body != null
              ? ' (password=${body['password']})'
              : '';
      return fail(injected.statusCode, '${injected.message}$echo');
    }

    final fields = request.uri.queryParameters['fields'];
    if (operation == FakeOperation.list) {
      final domain = request.uri.queryParameters['domain'];
      final customer = request.uri.queryParameters['customer'];
      if (domain == null && customer == null) {
        return fail(400, 'Bad Request');
      }
      final all =
          users.values
              .where(
                (u) =>
                    domain == null ||
                    u.primaryEmail.toLowerCase().endsWith(
                      '@${domain.toLowerCase()}',
                    ),
              )
              .toList()
            ..sort((a, b) => a.primaryEmail.compareTo(b.primaryEmail));
      final query = request.uri.queryParameters;
      final max = int.tryParse(query['maxResults'] ?? '');
      final pageSize = (max == null || max < 1 || max > 500) ? 100 : max;
      final from = int.tryParse(query['pageToken'] ?? '') ?? 0;
      final page = all.skip(from).take(pageSize).toList();
      final end = from + page.length;
      final next = end < all.length ? '$end' : null;
      return ok(200, _filterList(page, next, fields));
    }

    final found = user(key!);
    if (found == null) {
      return fail(404, 'Resource Not Found: userKey');
    }
    switch (operation) {
      case FakeOperation.get:
        return ok(200, _filter(found.toJson(), fields));
      case FakeOperation.signOut:
        found.signOutCount++;
        return ok(204);
      default:
        final password = body!['password'];
        final hashFunction = body['hashFunction'];
        if (password != null) {
          if (password is! String) return fail(400, 'Invalid Password');
          if (hashFunction == 'crypt' &&
              !Sha512Crypt.format.hasMatch(password) &&
              !password.startsWith(r'$1$') &&
              !password.startsWith(r'$5$')) {
            return fail(400, 'Invalid Password');
          }
          if (hashFunction == null &&
              (password.length < 8 || password.length > 100)) {
            return fail(400, 'Invalid Password');
          }
          found
            ..password = password
            ..hashFunction = hashFunction as String?;
        }
        final change = body['changePasswordAtNextLogin'];
        if (change is bool) found.changePasswordAtNextLogin = change;
        final suspended = body['suspended'];
        if (suspended is bool) found.suspended = suspended;
        return ok(200, _filter(found.toJson(), fields));
    }
  }

  static Map<String, Object?> _filter(
    Map<String, Object?> json,
    String? fields,
  ) {
    if (fields == null || fields.isEmpty) return json;
    final wanted = fields.split(',').map((f) => f.trim()).toSet();
    return {
      for (final e in json.entries)
        if (wanted.contains(e.key)) e.key: e.value,
    };
  }

  static Map<String, Object?> _filterList(
    List<FakeWorkspaceUser> page,
    String? next,
    String? fields,
  ) {
    var userFields = fields;
    var includeToken = true;
    if (fields != null && fields.isNotEmpty) {
      final match = RegExp(r'users\(([^)]*)\)').firstMatch(fields);
      userFields = match?[1];
      includeToken = fields.contains('nextPageToken');
    }
    return {
      'kind': 'admin#directory#users',
      if (includeToken && next != null) 'nextPageToken': next,
      'users': [for (final u in page) _filter(u.toJson(), userFields)],
    };
  }

  static void _apiError(HttpResponse response, int status, String message) =>
      _json(response, status, {
        'error': {
          'code': status,
          'message': message,
          'errors': [
            {'message': message, 'domain': 'global', 'reason': 'fake'},
          ],
        },
      });

  static void _json(HttpResponse response, int status, Object body) {
    response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(body));
    unawaited(response.close());
  }
}
