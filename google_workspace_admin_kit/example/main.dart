// Synchronizes one password to Google Workspace, as a password-sync service
// would after the directory (e.g. Active Directory) accepted it.
//
// Usage:
//   dart run example/main.dart <service-account.json> <admin@domain> \
//       <user@domain>
//
// The password is read from standard input and never printed. The service
// account needs domain-wide delegation for the admin.directory.user scope.
import 'dart:convert';
import 'dart:io';

import 'package:google_workspace_admin_kit/google_workspace_admin_kit.dart';

Future<void> main(List<String> args) async {
  if (args.length != 3) {
    stderr.writeln(
      'usage: main.dart <service-account.json> <admin-email> <user-email>',
    );
    exitCode = 64;
    return;
  }
  final [keyFile, admin, email] = args;
  final client = WorkspaceDirectoryClient(
    serviceAccountFile: keyFile,
    impersonatedAdmin: admin,
  );
  try {
    final user = await client.getUser(email);
    if (user == null) {
      stderr.writeln('$email does not exist in Google Workspace');
      exitCode = 1;
      return;
    }
    if (user.isAnyAdmin || user.suspended) {
      stderr.writeln('$email is an admin or suspended: not synchronized');
      exitCode = 1;
      return;
    }
    stdout.write('New password for $email: ');
    final password = stdin.readLineSync(encoding: utf8) ?? '';
    await client.setPasswordHash(user.id, Sha512Crypt.hash(password));
    stdout.writeln('password synchronized for ${user.primaryEmail}');
  } on WorkspaceAdminException catch (e) {
    stderr.writeln('Google refused (${e.failure.name}, ${e.statusCode}): '
        '${e.message}');
    exitCode = e.isTransient ? 75 : 1;
  } finally {
    client.close();
  }
}
