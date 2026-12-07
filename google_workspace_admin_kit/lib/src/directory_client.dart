// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

// Only the Directory API library is imported: the analyzer and compilers of
// applications using this kit never load the other generated APIs.
import 'package:googleapis_auth_compat/auth_io.dart'
    show
        AccessCredentials,
        AccessDeniedException,
        ServerRequestFailedException,
        ServiceAccountCredentials,
        obtainAccessCredentialsViaServiceAccount;
import 'package:googleapis_compat/admin/directory_v1.dart' as directory;
import 'package:http/http.dart' as http;

import 'model.dart';
import 'sha512_crypt.dart';

/// Admin SDK Directory API client for password synchronization, acting as a
/// Google Workspace admin through a service account with domain-wide
/// delegation (the JWT `sub` claim is [impersonatedAdmin]).
///
/// The service account JSON is read lazily on the first call, so the
/// constructor never fails because of it; a missing or invalid credential
/// becomes a [WorkspaceAdminException] with
/// [WorkspaceAdminFailure.credential] and status 0 on every call, and nothing
/// is sent to Google.
///
/// The access token is kept in memory and renewed automatically
/// [tokenRefreshMargin] before it expires; concurrent calls share one token
/// request. A 401 from the API drops the token, so the next call asks for a
/// new one. Calls are not retried.
///
/// Error messages never contain the token, the signed assertion, the private
/// key or a password hash.
final class WorkspaceDirectoryClient {
  /// [serviceAccountJson] (the JSON text) or [serviceAccountFile] (its path)
  /// is the service account key; give exactly one. [scopes] must be
  /// authorized for the service account client id in the Admin console
  /// (domain-wide delegation): [DirectoryScopes.user] for [getUser],
  /// [setPasswordHash], [setRandomPassword] and [listUsers];
  /// [DirectoryScopes.userReadonly] is enough for reads;
  /// [DirectoryScopes.userSecurity] is needed by [signOut].
  ///
  /// [rootUrl], [httpClient] and [clock] exist mainly for tests (see
  /// `package:google_workspace_admin_kit/testing.dart`). [timeout] applies to
  /// each call, token request included. A given [httpClient] is not closed by
  /// [close].
  WorkspaceDirectoryClient({
    String? serviceAccountJson,
    String? serviceAccountFile,
    required this.impersonatedAdmin,
    List<String> scopes = const [DirectoryScopes.user],
    String rootUrl = 'https://admin.googleapis.com/',
    http.Client? httpClient,
    this.timeout = const Duration(seconds: 10),
    this.tokenRefreshMargin = const Duration(seconds: 60),
    DateTime Function()? clock,
  }) : scopes = List.unmodifiable(scopes),
       _serviceAccountJson = serviceAccountJson,
       _serviceAccountFile = serviceAccountFile,
       _ownsHttpClient = httpClient == null,
       _httpClient = httpClient ?? http.Client(),
       _clock = clock ?? DateTime.now {
    if (serviceAccountJson != null && serviceAccountFile != null) {
      throw ArgumentError(
        'Give serviceAccountJson or serviceAccountFile, not both.',
      );
    }
    if (scopes.isEmpty) {
      throw ArgumentError.value(scopes, 'scopes', 'must not be empty');
    }
    _auth = _ServiceAccountAuthClient(this);
    _api = directory.DirectoryApi(
      _auth,
      rootUrl: rootUrl.endsWith('/') ? rootUrl : '$rootUrl/',
    );
  }

  /// Fields written by [setPasswordHash].
  static const String cryptHashFunction = 'crypt';

  /// Message of [WorkspaceAdminFailure.credential] failures caused by the
  /// service account JSON.
  static const String credentialUnavailable =
      'service account credential unavailable';

  /// E-mail of the Workspace admin the service account acts for (`sub`).
  final String impersonatedAdmin;

  /// Scopes requested in the token.
  final List<String> scopes;

  /// Limit of each call, token request included.
  final Duration timeout;

  /// How long before its expiry an access token is renewed.
  final Duration tokenRefreshMargin;

  final String? _serviceAccountJson;
  final String? _serviceAccountFile;
  final bool _ownsHttpClient;
  final http.Client _httpClient;
  final DateTime Function() _clock;
  late final _ServiceAccountAuthClient _auth;
  late final directory.DirectoryApi _api;

  /// `users.get` by primary e-mail, alias or id, asking only [fields].
  /// Returns `null` on 404.
  Future<WorkspaceUser?> getUser(
    String userKey, {
    String fields = WorkspaceUser.defaultFields,
  }) async {
    _checkKey(userKey, 'userKey');
    try {
      final user = await _call(() => _api.users.get(userKey, $fields: fields));
      return WorkspaceUser.fromJson(user.toJson());
    } on WorkspaceAdminException catch (e) {
      if (e.failure == WorkspaceAdminFailure.api && e.statusCode == 404) {
        return null;
      }
      rethrow;
    }
  }

  /// `users.update` of [userId] with `password` = [sha512CryptHash],
  /// `hashFunction` = `crypt` and `changePasswordAtNextLogin` = false, asking
  /// only `primaryEmail` back. Throws [ArgumentError] (without the value) if
  /// [sha512CryptHash] is not a SHA-512 crypt string ([Sha512Crypt.format]), so
  /// a plain password is never sent as a hash.
  ///
  /// `users.update` has patch semantics in the Directory API (fields absent
  /// from the body are kept) and Google recommends it over `users.patch`.
  Future<void> setPasswordHash(String userId, String sha512CryptHash) async {
    _checkKey(userId, 'userId');
    if (!Sha512Crypt.format.hasMatch(sha512CryptHash)) {
      throw ArgumentError('password hash is not in SHA-512 crypt format');
    }
    await _call(
      () => _api.users.update(
        directory.User(
          password: sha512CryptHash,
          hashFunction: cryptHashFunction,
          changePasswordAtNextLogin: false,
        ),
        userId,
        $fields: 'primaryEmail',
      ),
      secret: sha512CryptHash,
    );
  }

  /// `users.update` of [userId] with a random 64-character password that is
  /// never stored, logged or returned, and `changePasswordAtNextLogin` =
  /// false, asking only `id` back. Used to invalidate a password; combine with
  /// [signOut] to end the sessions.
  Future<void> setRandomPassword(String userId) async {
    _checkKey(userId, 'userId');
    final random = Random.secure();
    final password = base64UrlEncode(
      List<int>.generate(48, (_) => random.nextInt(256)),
    );
    await _call(
      () => _api.users.update(
        directory.User(password: password, changePasswordAtNextLogin: false),
        userId,
        $fields: 'id',
      ),
      secret: password,
    );
  }

  /// `users.signOut` of [userId]: ends the web and device sessions and resets
  /// the sign-in cookies. Needs [DirectoryScopes.userSecurity].
  Future<void> signOut(String userId) async {
    _checkKey(userId, 'userId');
    await _call(() => _api.users.signOut(userId));
  }

  /// `users.list` of [domain] (or of [customer], default `my_customer`),
  /// [pageSize] users per page (1..500), asking only [fields] of each user.
  Stream<WorkspaceUser> listUsers({
    String? domain,
    String? customer,
    int pageSize = 500,
    String fields = WorkspaceUser.defaultFields,
  }) async* {
    RangeError.checkValueInInterval(pageSize, 1, 500, 'pageSize');
    String? pageToken;
    do {
      final page = await _call(
        () => _api.users.list(
          domain: domain,
          customer: domain == null ? (customer ?? 'my_customer') : customer,
          maxResults: pageSize,
          pageToken: pageToken,
          $fields: 'nextPageToken,users($fields)',
        ),
      );
      for (final user in page.users ?? const <directory.User>[]) {
        yield WorkspaceUser.fromJson(user.toJson());
      }
      pageToken = page.nextPageToken;
    } while (pageToken != null && pageToken.isNotEmpty);
  }

  /// Closes the HTTP client if this instance created it.
  void close() {
    if (_ownsHttpClient) _httpClient.close();
  }

  static void _checkKey(String value, String name) {
    if (value.trim().isEmpty) {
      throw ArgumentError.value(value, name, 'must not be empty');
    }
  }

  /// Runs [op] within [timeout] and maps every failure to
  /// [WorkspaceAdminException], removing [secret] from messages.
  Future<T> _call<T>(Future<T> Function() op, {String? secret}) async {
    try {
      return await op().timeout(timeout);
    } on WorkspaceAdminException catch (e) {
      throw _redacted(e, secret);
    } on directory.DetailedApiRequestError catch (e) {
      final status = e.status ?? 0;
      if (status == 401) _auth.invalidate();
      throw _redacted(
        WorkspaceAdminException(
          WorkspaceAdminFailure.api,
          status,
          _limit(e.message ?? 'HTTP $status'),
        ),
        secret,
      );
    } on directory.ApiRequestError catch (e) {
      throw _redacted(
        WorkspaceAdminException(
          WorkspaceAdminFailure.api,
          0,
          _limit(e.message ?? 'invalid response from Google'),
        ),
        secret,
      );
    } on TimeoutException {
      throw WorkspaceAdminException(
        WorkspaceAdminFailure.transport,
        0,
        'Google did not answer within ${timeout.inMilliseconds} ms',
      );
    } on http.ClientException catch (e) {
      throw _transport('no connection to Google', e.message, secret);
    } on SocketException catch (e) {
      throw _transport('no connection to Google', e.message, secret);
    } on TlsException catch (e) {
      throw _transport('TLS failure with Google', e.message, secret);
    }
  }

  static WorkspaceAdminException _transport(
    String what,
    String detail,
    String? secret,
  ) => _redacted(
    WorkspaceAdminException(
      WorkspaceAdminFailure.transport,
      0,
      _limit('$what: $detail'),
    ),
    secret,
  );

  static final _jwtPattern = RegExp(
    r'eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',
  );
  static final _cryptPattern = RegExp(r'\$6\$[^\s"\x27,;)]+');
  static final _googleTokenPattern = RegExp(r'ya29\.[A-Za-z0-9._-]+');

  static WorkspaceAdminException _redacted(
    WorkspaceAdminException e,
    String? secret,
  ) {
    var message = e.message;
    if (secret != null && secret.isNotEmpty) {
      message = message.replaceAll(secret, '[secret omitted]');
    }
    message = message
        .replaceAll(_jwtPattern, '[jwt omitted]')
        .replaceAll(_cryptPattern, '[hash omitted]')
        .replaceAll(_googleTokenPattern, '[token omitted]');
    return message == e.message
        ? e
        : WorkspaceAdminException(e.failure, e.statusCode, message);
  }

  static String _limit(String text) {
    final trimmed = text.trim();
    return trimmed.length > 300 ? '${trimmed.substring(0, 300)}...' : trimmed;
  }
}

/// Adds `Authorization: Bearer` with a service account token, renewed
/// [WorkspaceDirectoryClient.tokenRefreshMargin] before expiry; concurrent
/// requests share one token request.
final class _ServiceAccountAuthClient extends http.BaseClient {
  _ServiceAccountAuthClient(this._owner);

  final WorkspaceDirectoryClient _owner;
  ServiceAccountCredentials? _credentials;
  AccessCredentials? _token;
  Future<AccessCredentials>? _pending;

  void invalidate() => _token = null;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final token = await _accessToken();
    request.headers['Authorization'] = 'Bearer ${token.accessToken.data}';
    return _owner._httpClient.send(request);
  }

  Future<AccessCredentials> _accessToken() {
    final current = _token;
    if (current != null &&
        _owner
            ._clock()
            .toUtc()
            .isBefore(
              current.accessToken.expiry.subtract(_owner.tokenRefreshMargin),
            )) {
      return Future.value(current);
    }
    return _pending ??= _requestToken().whenComplete(() => _pending = null);
  }

  Future<AccessCredentials> _requestToken() async {
    final credentials = await _loadCredentials();
    try {
      return _token = await obtainAccessCredentialsViaServiceAccount(
        credentials,
        _owner.scopes,
        _owner._httpClient,
      );
    } on ServerRequestFailedException catch (e) {
      throw WorkspaceAdminException(
        WorkspaceAdminFailure.token,
        e.statusCode ?? 0,
        'token request refused: ${_tokenError(e)}',
      );
    } on AccessDeniedException catch (e) {
      throw WorkspaceAdminException(
        WorkspaceAdminFailure.token,
        0,
        'token request refused: ${e.message}',
      );
    }
  }

  static String _tokenError(ServerRequestFailedException e) {
    final content = e.responseContent;
    if (content is Map) {
      final error = content['error'];
      final description = content['error_description'];
      if (error is String && error.isNotEmpty) {
        return description is String && description.isNotEmpty
            ? '$error: $description'
            : error;
      }
      if (error is Map && error['message'] is String) {
        return error['message'] as String;
      }
    }
    return e.statusCode == null ? e.message : 'HTTP ${e.statusCode}';
  }

  Future<ServiceAccountCredentials> _loadCredentials() async {
    final loaded = _credentials;
    if (loaded != null) return loaded;
    if (_owner.impersonatedAdmin.trim().isEmpty) {
      throw const WorkspaceAdminException(
        WorkspaceAdminFailure.credential,
        0,
        'impersonated admin not configured',
      );
    }
    String text;
    final json = _owner._serviceAccountJson;
    final file = _owner._serviceAccountFile;
    if (json != null) {
      text = json;
    } else if (file != null && file.trim().isNotEmpty) {
      try {
        text = await File(file).readAsString();
      } on FileSystemException {
        throw const WorkspaceAdminException(
          WorkspaceAdminFailure.credential,
          0,
          WorkspaceDirectoryClient.credentialUnavailable,
        );
      }
    } else {
      throw const WorkspaceAdminException(
        WorkspaceAdminFailure.credential,
        0,
        WorkspaceDirectoryClient.credentialUnavailable,
      );
    }
    try {
      // The PEM key is parsed here: a broken key fails now, as a credential
      // failure.
      return _credentials = ServiceAccountCredentials.fromJson(
        text,
        impersonatedUser: _owner.impersonatedAdmin,
      );
    } catch (_) {
      // The cause may quote parts of the key: it is not propagated.
      throw const WorkspaceAdminException(
        WorkspaceAdminFailure.credential,
        0,
        WorkspaceDirectoryClient.credentialUnavailable,
      );
    }
  }
}
