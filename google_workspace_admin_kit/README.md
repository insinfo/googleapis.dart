> [!IMPORTANT]
> **Unofficial package. Not affiliated with, endorsed by or supported by
> Google.** "Google", "Google Workspace" and "Admin SDK" are trademarks of
> Google LLC and are used here only to describe what the package talks to.
> Source and issue tracker:
> <https://github.com/insinfo/googleapis.dart/tree/dart-3.6/google_workspace_admin_kit>.

Small Google Workspace Admin SDK toolkit for **Dart 3.6+**, built on the
unofficial Dart 3.6 republications
[`googleapis_compat`](https://pub.dev/packages/googleapis_compat) and
[`googleapis_auth_compat`](https://pub.dev/packages/googleapis_auth_compat).
It covers what a password-synchronization service needs:

- `WorkspaceDirectoryClient`: Directory API client acting as a Workspace admin
  through a service account with **domain-wide delegation** (the JWT `sub` is
  the impersonated admin), built from the service account JSON key. The token
  is renewed by itself; errors are typed and never carry the token, the signed
  assertion, the private key or a password hash.
- `Sha512Crypt`: SHA-512 crypt (`$6$`, optional `rounds=`) in pure Dart over
  the **UTF-8 bytes** of the password, the format the Directory API accepts
  with `hashFunction: crypt`. (`package:crypt` hashes UTF-16 code units, which
  is wrong for accented passwords.)
- `package:google_workspace_admin_kit/testing.dart`: a **fake Google** (local
  HTTP server) and a test service account generated on the fly, for tests
  without network or real credentials.

Only `package:googleapis_compat/admin/directory_v1.dart` is imported, and only
the kit's own types are exported, so the analyzer and compilers of your
application never load the other ~300 generated Google API libraries.

## Usage

```dart
import 'package:google_workspace_admin_kit/google_workspace_admin_kit.dart';

Future<void> main() async {
  final client = WorkspaceDirectoryClient(
    serviceAccountFile: '/etc/my-service/service-account.json',
    impersonatedAdmin: 'admin@example.com',
    scopes: const [DirectoryScopes.user, DirectoryScopes.userSecurity],
  );
  try {
    final user = await client.getUser('someone@example.com'); // null on 404
    if (user != null && !user.isAnyAdmin && !user.suspended) {
      await client.setPasswordHash(user.id, Sha512Crypt.hash('Sénha#123'));
    }
  } on WorkspaceAdminException catch (e) {
    print('${e.failure.name} ${e.statusCode}: ${e.message}');
  } finally {
    client.close();
  }
}
```

See [`example/main.dart`](example/main.dart) for a complete command-line
example.

## API

| Member | Directory API call |
| --- | --- |
| `getUser(userKey, {fields})` | `users.get` with `fields=id,primaryEmail,suspended,isAdmin,isDelegatedAdmin`; e-mail, alias or id; `null` on 404 |
| `setPasswordHash(userId, hash)` | `users.update` with `password`=hash, `hashFunction`=`crypt`, `changePasswordAtNextLogin`=false, `fields=primaryEmail`; refuses anything that is not SHA-512 crypt |
| `setRandomPassword(userId)` | `users.update` with a random 64-character password that is never returned, `changePasswordAtNextLogin`=false, `fields=id` |
| `signOut(userId)` | `users.signOut` (needs `DirectoryScopes.userSecurity`) |
| `listUsers({domain, customer, pageSize, fields})` | `users.list`, all pages, `fields=nextPageToken,users(...)` |
| `Sha512Crypt.hash / hashBytes / verify / generateSalt / format` | SHA-512 crypt, random salt from `Random.secure` |

`WorkspaceAdminException` has `failure` (`credential`, `token`, `api`,
`transport`), `statusCode` (HTTP status, `0` without response) and `message`.
The service account JSON is read on the first call: a missing or broken key
fails closed with `failure == credential` and nothing is sent to Google.
Calls are not retried; a 401 drops the cached token so the next call gets a
new one.

Scopes (`DirectoryScopes`), which must be authorized for the service account
client id in the Admin console (Security > API controls > Domain-wide
delegation):

- `user` (`admin.directory.user`): read and write users.
- `userReadonly` (`admin.directory.user.readonly`): `getUser`, `listUsers`.
- `userSecurity` (`admin.directory.user.security`): `signOut`.

## Testing with the fake Google

```dart
import 'package:google_workspace_admin_kit/google_workspace_admin_kit.dart';
import 'package:google_workspace_admin_kit/testing.dart';
import 'package:test/test.dart';

void main() {
  test('syncs the password', () async {
    final google = await FakeGoogleWorkspace.start(admin: 'admin@example.test');
    addTearDown(google.close);
    google.addUser(FakeWorkspaceUser(
      id: '1', primaryEmail: 'a@example.test', aliases: ['b@example.test']));

    final client = google.client(); // or WorkspaceDirectoryClient(
    //   serviceAccountJson: google.serviceAccountJson(),
    //   impersonatedAdmin: 'admin@example.test', rootUrl: google.rootUrl)
    await client.setPasswordHash('1', Sha512Crypt.hash('secret'));

    expect(google.users['1']!.hashFunction, 'crypt');
    expect(google.assertions.single.sub, 'admin@example.test');
  });
}
```

`FakeGoogleWorkspace` checks the RS256 signature of the JWT assertion, `iss`,
`sub` (against `authorizedAdmins`), `aud` and the scopes (against
`authorizedScopes`), issues tokens with `tokenLifetimeSeconds`, and emulates
`users.get`, `users.update`, `users.patch`, `users.signOut` and `users.list`
with aliases, admin, delegated-admin and suspended accounts. Errors are
injected per operation (`errors[FakeOperation.update] = FakeGoogleError(403,
'...')`), `delay` simulates timeouts, `revokeTokens()` expires tokens, and
every request is recorded in `calls` / `callsOf(...)`. `TestServiceAccount`
generates an RSA key pair in pure Dart; no real key is ever needed.

## License

BSD-3-Clause, see [LICENSE](LICENSE).
