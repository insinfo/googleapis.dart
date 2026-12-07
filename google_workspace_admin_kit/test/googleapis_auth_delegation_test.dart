// Checks, against the fake Google, that googleapis_auth_compat alone covers
// service accounts with domain-wide delegation (JWT `sub`) read from the JSON
// key, and renews the access token by itself.
import 'package:google_workspace_admin_kit/google_workspace_admin_kit.dart';
import 'package:google_workspace_admin_kit/testing.dart';
import 'package:googleapis_auth_compat/auth_io.dart';
import 'package:googleapis_compat/admin/directory_v1.dart';
import 'package:test/test.dart';

void main() {
  late FakeGoogleWorkspace google;

  setUpAll(() async => google = await FakeGoogleWorkspace.start());
  tearDownAll(() => google.close());

  setUp(() {
    google
      ..reset()
      ..addUser(
        FakeWorkspaceUser(id: '42', primaryEmail: 'someone@example.test'),
      );
  });

  test('ServiceAccountCredentials.fromJson with impersonatedUser', () async {
    final credentials = ServiceAccountCredentials.fromJson(
      google.serviceAccountJson(),
      impersonatedUser: google.admin,
    );
    expect(credentials.impersonatedUser, google.admin);
    expect(credentials.tokenUri, Uri.parse(google.tokenUri));

    final client = await clientViaServiceAccount(credentials, [
      DirectoryScopes.user,
    ]);
    addTearDown(client.close);
    final api = DirectoryApi(client, rootUrl: google.rootUrl);
    final user = await api.users.get('someone@example.test', $fields: 'id');
    expect(user.id, '42');

    final assertion = google.assertions.single;
    expect(assertion.sub, google.admin);
    expect(assertion.iss, google.serviceAccount.clientEmail);
    expect(assertion.kid, google.serviceAccount.privateKeyId);
    expect(assertion.scopes, [DirectoryScopes.user]);
  });

  test('AutoRefreshingAuthClient renews an expired token by itself', () async {
    // googleapis_auth treats a token as expired 20 s early: 21 s of lifetime
    // leaves 1 s of use.
    google.tokenLifetimeSeconds = 21;
    final client = await clientViaServiceAccount(
      ServiceAccountCredentials.fromJson(
        google.serviceAccountJson(),
        impersonatedUser: google.admin,
      ),
      [DirectoryScopes.user],
    );
    addTearDown(client.close);
    final renewed = <AccessCredentials>[];
    client.credentialUpdates.listen(renewed.add);
    final api = DirectoryApi(client, rootUrl: google.rootUrl);

    await api.users.get('42');
    expect(google.tokenRequests, 1);

    await Future<void>.delayed(const Duration(milliseconds: 1500));
    await api.users.get('42');
    expect(google.tokenRequests, 2);
    expect(renewed, hasLength(1));
    expect(google.assertions.map((a) => a.sub), everyElement(google.admin));
  });
}
