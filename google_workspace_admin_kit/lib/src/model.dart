// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// OAuth scopes of the Admin SDK Directory API used by this kit.
abstract final class DirectoryScopes {
  /// Read and write users (`users.get`, `users.update`, `users.list`).
  static const String user =
      'https://www.googleapis.com/auth/admin.directory.user';

  /// Read-only users (`users.get`, `users.list`).
  static const String userReadonly =
      'https://www.googleapis.com/auth/admin.directory.user.readonly';

  /// User security settings; required by `users.signOut`.
  static const String userSecurity =
      'https://www.googleapis.com/auth/admin.directory.user.security';
}

/// The few fields of a Directory API `User` this kit reads.
final class WorkspaceUser {
  /// Fields requested by default in `users.get` and `users.list`.
  static const String defaultFields =
      'id,primaryEmail,suspended,isAdmin,isDelegatedAdmin';

  const WorkspaceUser({
    required this.id,
    required this.primaryEmail,
    this.suspended = false,
    this.isAdmin = false,
    this.isDelegatedAdmin = false,
  });

  /// Reads the Directory API JSON; missing booleans are `false`.
  factory WorkspaceUser.fromJson(Map<String, Object?> json) => WorkspaceUser(
    id: json['id'] is String ? json['id'] as String : '',
    primaryEmail:
        json['primaryEmail'] is String ? json['primaryEmail'] as String : '',
    suspended: json['suspended'] == true,
    isAdmin: json['isAdmin'] == true,
    isDelegatedAdmin: json['isDelegatedAdmin'] == true,
  );

  /// Immutable Google user id.
  final String id;
  final String primaryEmail;
  final bool suspended;
  final bool isAdmin;
  final bool isDelegatedAdmin;

  /// Super admins and delegated admins.
  bool get isAnyAdmin => isAdmin || isDelegatedAdmin;

  Map<String, Object> toJson() => {
    'id': id,
    'primaryEmail': primaryEmail,
    'suspended': suspended,
    'isAdmin': isAdmin,
    'isDelegatedAdmin': isDelegatedAdmin,
  };

  @override
  bool operator ==(Object other) =>
      other is WorkspaceUser &&
      other.id == id &&
      other.primaryEmail == primaryEmail &&
      other.suspended == suspended &&
      other.isAdmin == isAdmin &&
      other.isDelegatedAdmin == isDelegatedAdmin;

  @override
  int get hashCode =>
      Object.hash(id, primaryEmail, suspended, isAdmin, isDelegatedAdmin);

  @override
  String toString() =>
      'WorkspaceUser(id: $id, primaryEmail: $primaryEmail, '
      'suspended: $suspended, isAdmin: $isAdmin, '
      'isDelegatedAdmin: $isDelegatedAdmin)';
}

/// What failed in a [WorkspaceAdminException].
enum WorkspaceAdminFailure {
  /// The service account JSON or the impersonated admin is missing or
  /// invalid; nothing was sent to Google.
  credential,

  /// The token endpoint refused the assertion or answered without a token.
  token,

  /// The Directory API answered with a non-2xx status.
  api,

  /// No response: network, TLS or timeout.
  transport,
}

/// Google refused a request or did not answer.
///
/// [statusCode] is the HTTP status, or `0` when there was no HTTP response
/// ([WorkspaceAdminFailure.credential] and [WorkspaceAdminFailure.transport]).
/// [message] never contains the access token, the signed assertion, the
/// private key or a password hash.
final class WorkspaceAdminException implements Exception {
  const WorkspaceAdminException(this.failure, this.statusCode, this.message);

  final WorkspaceAdminFailure failure;
  final int statusCode;
  final String message;

  /// Whether retrying later may succeed (no response, 429 or 5xx).
  bool get isTransient =>
      failure == WorkspaceAdminFailure.transport ||
      statusCode == 429 ||
      statusCode >= 500;

  @override
  String toString() =>
      'WorkspaceAdminException(${failure.name}, $statusCode): $message';
}
