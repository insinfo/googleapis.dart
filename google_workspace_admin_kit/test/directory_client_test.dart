import 'dart:convert';
import 'dart:io';

import 'package:google_workspace_admin_kit/google_workspace_admin_kit.dart';
import 'package:google_workspace_admin_kit/testing.dart';
import 'package:test/test.dart';

Matcher _failure(
  WorkspaceAdminFailure failure,
  int status, [
  Object? message,
]) => isA<WorkspaceAdminException>()
    .having((e) => e.failure, 'failure', failure)
    .having((e) => e.statusCode, 'statusCode', status)
    .having((e) => e.message, 'message', message ?? anything);

void main() {
  late FakeGoogleWorkspace google;
  late Directory tmp;
  final account = TestServiceAccount();

  FakeWorkspaceUser regular() => FakeWorkspaceUser(
    id: '1001',
    primaryEmail: 'regular@example.test',
    aliases: const ['regular+alias@example.test'],
  );
  FakeWorkspaceUser superAdmin() => FakeWorkspaceUser(
    id: '1002',
    primaryEmail: 'boss@example.test',
    isAdmin: true,
  );
  FakeWorkspaceUser suspendedDelegate() => FakeWorkspaceUser(
    id: '1003',
    primaryEmail: 'delegate@example.test',
    isDelegatedAdmin: true,
    suspended: true,
  );

  Future<String> closedPortUrl() async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final url = 'http://127.0.0.1:${server.port}/';
    await server.close(force: true);
    return url;
  }

  setUpAll(() async {
    google = await FakeGoogleWorkspace.start(serviceAccount: account);
    tmp = await Directory.systemTemp.createTemp('admin_kit_test_');
  });

  tearDownAll(() async {
    await google.close();
    await tmp.delete(recursive: true);
  });

  setUp(() {
    google.reset();
    google
      ..addUser(regular())
      ..addUser(superAdmin())
      ..addUser(suspendedDelegate());
  });

  group('token', () {
    test('one token for several calls, signed with sub and scopes', () async {
      final client = google.client();
      expect((await client.getUser('regular@example.test'))?.id, '1001');
      expect((await client.getUser('1003'))?.suspended, isTrue);
      await client.setPasswordHash('1001', Sha512Crypt.hash('Secret#1'));

      expect(google.tokenRequests, 1);
      final assertion = google.assertions.single;
      expect(assertion.alg, 'RS256');
      expect(assertion.kid, account.privateKeyId);
      expect(assertion.iss, account.clientEmail);
      expect(assertion.sub, google.admin);
      expect(assertion.scopes, [DirectoryScopes.user]);
      expect(assertion.aud, FakeGoogleWorkspace.googleTokenAudience);
      expect(assertion.exp! - assertion.iat!, 3600);
    });

    test('concurrent calls share one token request', () async {
      final client = google.client();
      await Future.wait([
        client.getUser('1001'),
        client.getUser('1002'),
        client.getUser('1003'),
      ]);
      expect(google.tokenRequests, 1);
    });

    test('renews the token by itself before it expires', () async {
      google.tokenLifetimeSeconds = 200;
      var now = DateTime.now();
      final client = google.client(clock: () => now);

      await client.getUser('1001');
      // googleapis_auth stores expiry = now + 200 s - 20 s; the kit renews
      // 60 s before that, i.e. at now + 120 s.
      now = now.add(const Duration(seconds: 110));
      await client.getUser('1001');
      expect(google.tokenRequests, 1);

      now = now.add(const Duration(seconds: 15));
      await client.getUser('1001');
      expect(google.tokenRequests, 2);
    });

    test('a 401 drops the token and the next call gets a new one', () async {
      final client = google.client();
      await client.getUser('1001');
      google.revokeTokens();

      await expectLater(
        client.getUser('1001'),
        throwsA(_failure(WorkspaceAdminFailure.api, 401)),
      );
      expect((await client.getUser('1001'))?.id, '1001');
      expect(google.tokenRequests, 2);
    });

    test('refused token keeps the status and Google description', () async {
      google.errors[FakeOperation.token] = const FakeGoogleError(
        401,
        'Client is unauthorized to retrieve access tokens',
      );
      await expectLater(
        google.client().getUser('1001'),
        throwsA(
          _failure(
            WorkspaceAdminFailure.token,
            401,
            allOf(
              contains('unauthorized_client'),
              contains('Client is unauthorized'),
            ),
          ),
        ),
      );
    });

    test('admin without domain-wide delegation is refused', () async {
      await expectLater(
        google.client(impersonatedAdmin: 'other@example.test').getUser('1001'),
        throwsA(_failure(WorkspaceAdminFailure.token, 401)),
      );
      expect(google.assertions.single.sub, 'other@example.test');
    });

    test('scope not authorized in the Admin console is refused', () async {
      google.authorizedScopes.remove(DirectoryScopes.userSecurity);
      final client = google.client(
        scopes: [DirectoryScopes.user, DirectoryScopes.userSecurity],
      );
      await expectLater(
        client.signOut('1001'),
        throwsA(_failure(WorkspaceAdminFailure.token, 401)),
      );
    });

    test('key of another service account is refused', () async {
      final other = TestServiceAccount(
        clientEmail: account.clientEmail,
        privateKeyId: account.privateKeyId,
      );
      final client = WorkspaceDirectoryClient(
        serviceAccountJson: other.toJson(tokenUri: google.tokenUri),
        impersonatedAdmin: google.admin,
        rootUrl: google.rootUrl,
      );
      await expectLater(
        client.getUser('1001'),
        throwsA(
          _failure(WorkspaceAdminFailure.token, 400, contains('invalid_grant')),
        ),
      );
      expect(google.assertions, isEmpty);
    });

    test('reads the service account JSON from a file', () async {
      final path = await google.writeServiceAccountFile(tmp);
      final client = WorkspaceDirectoryClient(
        serviceAccountFile: path,
        impersonatedAdmin: google.admin,
        rootUrl: google.rootUrl,
      );
      expect((await client.getUser('1001'))?.primaryEmail,
          'regular@example.test');
    });
  });

  group('getUser', () {
    test('asks the five fields and reads admin, delegate, suspended', () async {
      final client = google.client();
      final boss = await client.getUser('boss@example.test');
      final delegate = await client.getUser('delegate@example.test');
      final user = await client.getUser('regular@example.test');

      expect(boss, const WorkspaceUser(
        id: '1002',
        primaryEmail: 'boss@example.test',
        isAdmin: true,
      ));
      expect(boss!.isAnyAdmin, isTrue);
      expect(delegate!.isDelegatedAdmin, isTrue);
      expect(delegate.suspended, isTrue);
      expect(user!.isAnyAdmin, isFalse);
      expect(
        google.callsOf(FakeOperation.get).first.query['fields'],
        'id,primaryEmail,suspended,isAdmin,isDelegatedAdmin',
      );
    });

    test('alias with + returns the account', () async {
      final user = await google.client().getUser('regular+alias@example.test');
      expect(user?.id, '1001');
      expect(user?.primaryEmail, 'regular@example.test');
      expect(
        google.callsOf(FakeOperation.get).single.userKey,
        'regular+alias@example.test',
      );
    });

    test('404 returns null', () async {
      expect(await google.client().getUser('nobody@example.test'), isNull);
    });

    test('custom fields', () async {
      await google.client().getUser('1001', fields: 'id,primaryEmail');
      expect(
        google.callsOf(FakeOperation.get).single.query['fields'],
        'id,primaryEmail',
      );
    });

    test('works with the read-only scope', () async {
      final client = google.client(scopes: [DirectoryScopes.userReadonly]);
      expect((await client.getUser('1001'))?.id, '1001');
      await expectLater(
        client.setPasswordHash('1001', Sha512Crypt.hash('x')),
        throwsA(_failure(WorkspaceAdminFailure.api, 403)),
      );
    });

    test('Google error keeps status and message', () async {
      google.errors[FakeOperation.get] = const FakeGoogleError(
        403,
        'Not Authorized to access this resource/api',
      );
      await expectLater(
        google.client().getUser('1001'),
        throwsA(
          _failure(
            WorkspaceAdminFailure.api,
            403,
            'Not Authorized to access this resource/api',
          ),
        ),
      );
    });
  });

  group('setPasswordHash', () {
    test('users.update with crypt and no change at next login', () async {
      final hash = Sha512Crypt.hash('Sénha#Forte123');
      await google.client().setPasswordHash('1001', hash);

      final call = google.callsOf(FakeOperation.update).single;
      expect(call.method, 'PUT');
      expect(call.userKey, '1001');
      expect(call.query['fields'], 'primaryEmail');
      expect(call.body, {
        'password': hash,
        'hashFunction': 'crypt',
        'changePasswordAtNextLogin': false,
      });
      final stored = google.users['1001']!;
      expect(stored.password, hash);
      expect(stored.hashFunction, 'crypt');
      expect(stored.changePasswordAtNextLogin, isFalse);
      expect(Sha512Crypt.verify('Sénha#Forte123', stored.password!), isTrue);
    });

    test('accepts rounds=', () async {
      final hash = Sha512Crypt.hash('x', rounds: 6000);
      await google.client().setPasswordHash('1001', hash);
      expect(google.users['1001']!.password, hash);
    });

    test('error message omits the hash and the token', () async {
      final hash = Sha512Crypt.hash('Senha#Forte123');
      google.errors[FakeOperation.update] = const FakeGoogleError(
        403,
        'Not Authorized to access this resource/api',
        echoPassword: true,
      );
      await expectLater(
        google.client().setPasswordHash('1001', hash),
        throwsA(
          _failure(
            WorkspaceAdminFailure.api,
            403,
            allOf(
              contains('Not Authorized'),
              contains('omitted'),
              isNot(contains(hash)),
              isNot(contains(hash.split(r'$')[3])),
              isNot(contains('ya29.')),
            ),
          ),
        ),
      );
    });

    test('plain password never leaves as a hash', () async {
      for (final bad in ['PlainPassword1', r'$5$abc$def', '']) {
        await expectLater(
          google.client().setPasswordHash('1001', bad),
          throwsA(
            isA<ArgumentError>().having(
              (e) => e.toString(),
              'text',
              bad.isEmpty ? anything : isNot(contains(bad)),
            ),
          ),
        );
      }
      expect(google.calls, isEmpty);
    });

    test('unknown user is a 404 failure', () async {
      await expectLater(
        google.client().setPasswordHash('9999', Sha512Crypt.hash('x')),
        throwsA(_failure(WorkspaceAdminFailure.api, 404)),
      );
    });
  });

  group('setRandomPassword and signOut', () {
    test('random password, not returned, then signOut', () async {
      final client = google.client(
        scopes: [DirectoryScopes.user, DirectoryScopes.userSecurity],
      );
      await client.setRandomPassword('1001');
      await client.signOut('1001');

      final update = google.callsOf(FakeOperation.update).single;
      expect(update.bodyFields, {'password', 'changePasswordAtNextLogin'});
      expect(update.query['fields'], 'id');
      final password = update.body!['password']! as String;
      expect(password.length, greaterThanOrEqualTo(64));
      expect(password.length, lessThanOrEqualTo(100));
      expect(google.users['1001']!.hashFunction, isNull);

      final signOut = google.callsOf(FakeOperation.signOut).single;
      expect(signOut.method, 'POST');
      expect(signOut.path, '/admin/directory/v1/users/1001/signOut');
      expect(google.users['1001']!.signOutCount, 1);
    });

    test('random passwords differ', () async {
      final client = google.client();
      await client.setRandomPassword('1001');
      await client.setRandomPassword('1001');
      final passwords = google
          .callsOf(FakeOperation.update)
          .map((c) => c.body!['password'])
          .toSet();
      expect(passwords, hasLength(2));
    });

    test('signOut needs the security scope', () async {
      await expectLater(
        google.client().signOut('1001'),
        throwsA(_failure(WorkspaceAdminFailure.api, 403)),
      );
    });

    test('signOut of unknown user is a 404 failure', () async {
      await expectLater(
        google.client(scopes: [DirectoryScopes.userSecurity]).signOut('9999'),
        throwsA(_failure(WorkspaceAdminFailure.api, 404)),
      );
    });
  });

  group('listUsers', () {
    test('pages through the domain with the requested fields', () async {
      for (var i = 0; i < 7; i++) {
        google.addUser(
          FakeWorkspaceUser(id: 'x$i', primaryEmail: 'user$i@example.test'),
        );
      }
      google.addUser(
        FakeWorkspaceUser(id: 'other', primaryEmail: 'someone@other.test'),
      );
      final client = google.client(scopes: [DirectoryScopes.userReadonly]);
      final users = await client
          .listUsers(domain: 'example.test', pageSize: 3)
          .toList();

      expect(users, hasLength(10));
      expect(users.map((u) => u.id), isNot(contains('other')));
      final calls = google.callsOf(FakeOperation.list);
      expect(calls, hasLength(4));
      expect(calls.first.query, {
        'alt': 'json',
        'domain': 'example.test',
        'maxResults': '3',
        'fields':
            'nextPageToken,users(id,primaryEmail,suspended,isAdmin,'
            'isDelegatedAdmin)',
      });
      expect(calls[1].query['pageToken'], '3');
      expect(users.firstWhere((u) => u.id == '1002').isAdmin, isTrue);
    });
  });

  group('fails closed', () {
    test('missing, empty or invalid credential: status 0, no request',
        () async {
      final clients = [
        WorkspaceDirectoryClient(
          serviceAccountFile: '${tmp.path}/missing.json',
          impersonatedAdmin: google.admin,
          rootUrl: google.rootUrl,
        ),
        WorkspaceDirectoryClient(
          impersonatedAdmin: google.admin,
          rootUrl: google.rootUrl,
        ),
        WorkspaceDirectoryClient(
          serviceAccountJson: '{}',
          impersonatedAdmin: google.admin,
          rootUrl: google.rootUrl,
        ),
        WorkspaceDirectoryClient(
          serviceAccountJson: 'not json',
          impersonatedAdmin: google.admin,
          rootUrl: google.rootUrl,
        ),
        WorkspaceDirectoryClient(
          serviceAccountJson: jsonEncode(
            (jsonDecode(google.serviceAccountJson()) as Map<String, Object?>)
              ..['private_key'] =
                  '-----BEGIN PRIVATE KEY-----\nAAAA\n'
                  '-----END PRIVATE KEY-----\n',
          ),
          impersonatedAdmin: google.admin,
          rootUrl: google.rootUrl,
        ),
      ];
      for (final client in clients) {
        await expectLater(
          client.getUser('1001'),
          throwsA(
            _failure(
              WorkspaceAdminFailure.credential,
              0,
              WorkspaceDirectoryClient.credentialUnavailable,
            ),
          ),
        );
      }
      expect(google.calls, isEmpty);
    });

    test('empty impersonated admin: status 0, no request', () async {
      await expectLater(
        google.client(impersonatedAdmin: ' ').getUser('1001'),
        throwsA(_failure(WorkspaceAdminFailure.credential, 0)),
      );
      expect(google.calls, isEmpty);
    });

    test('Directory API down: transport failure, status 0', () async {
      final client = WorkspaceDirectoryClient(
        serviceAccountJson: google.serviceAccountJson(),
        impersonatedAdmin: google.admin,
        rootUrl: await closedPortUrl(),
      );
      final failure = _failure(WorkspaceAdminFailure.transport, 0);
      await expectLater(client.getUser('1001'), throwsA(failure));
      await expectLater(
        client.setPasswordHash('1001', Sha512Crypt.hash('x')),
        throwsA(failure),
      );
    });

    test('token endpoint down: transport failure, status 0', () async {
      final client = WorkspaceDirectoryClient(
        serviceAccountJson: account.toJson(
          tokenUri: '${await closedPortUrl()}token',
        ),
        impersonatedAdmin: google.admin,
        rootUrl: google.rootUrl,
      );
      await expectLater(
        client.getUser('1001'),
        throwsA(_failure(WorkspaceAdminFailure.transport, 0)),
      );
    });

    test('timeout: transport failure, status 0', () async {
      google.delay = const Duration(seconds: 2);
      await expectLater(
        google
            .client(timeout: const Duration(milliseconds: 300))
            .getUser('1001'),
        throwsA(
          _failure(WorkspaceAdminFailure.transport, 0, contains('did not')),
        ),
      );
      expect(
        const WorkspaceAdminException(WorkspaceAdminFailure.transport, 0, '')
            .isTransient,
        isTrue,
      );
    });

    test('both credential sources is a programming error', () {
      expect(
        () => WorkspaceDirectoryClient(
          serviceAccountJson: '{}',
          serviceAccountFile: 'x',
          impersonatedAdmin: 'a@example.test',
        ),
        throwsArgumentError,
      );
    });
  });
}
