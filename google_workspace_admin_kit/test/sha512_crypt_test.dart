import 'dart:convert';
import 'dart:io';

import 'package:google_workspace_admin_kit/google_workspace_admin_kit.dart';
import 'package:test/test.dart';

String _saltOf(String hash) => hash.split(r'$')[2];

/// `openssl passwd -6 -salt <salt> -stdin` over the UTF-8 bytes of
/// [password]; `null` when openssl is not on the PATH.
Future<String?> _openssl(String password, String salt) async {
  final Process process;
  try {
    process = await Process.start('openssl', [
      'passwd',
      '-6',
      '-salt',
      salt,
      '-stdin',
    ]);
  } on ProcessException {
    return null;
  }
  process.stdin.add(utf8.encode('$password\n'));
  await process.stdin.close();
  final out = await process.stdout.transform(utf8.decoder).join();
  await process.stderr.drain<void>();
  if (await process.exitCode != 0) return null;
  return out.trim();
}

void main() {
  group('glibc / Drepper test vectors', () {
    // From the SHA-crypt specification by Ulrich Drepper, also used by the
    // glibc test suite; all confirmed with `openssl passwd -6`.
    const vectors = [
      (
        'saltstring',
        null,
        'Hello world!',
        r'$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJ'
            r'uesI68u4OTLiBFdcbYEdFCoEOfaS35inz1',
      ),
      (
        'saltstringsaltstring',
        10000,
        'Hello world!',
        r'$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sb'
            r'HbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.',
      ),
      (
        'toolongsaltstring',
        5000,
        'This is just a test',
        r'$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQ'
            r'zQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0',
      ),
      (
        'anotherlongsaltstring',
        1400,
        'a very much longer text to encrypt.  This one even stretches over '
            'morethan one line.',
        r'$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wP'
            r'vMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1',
      ),
      (
        'short',
        77777,
        'we have a short salt string but not a short password',
        r'$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0g'
            r'ge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0',
      ),
      (
        'asaltof16chars..',
        123456,
        'a short string',
        r'$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwc'
            r'elCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1',
      ),
      (
        'roundstoolow',
        10,
        'the minimum number is still observed',
        r'$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1x'
            r'hLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.',
      ),
    ];
    for (final (salt, rounds, password, expected) in vectors) {
      test('$salt / rounds=$rounds', () {
        expect(
          Sha512Crypt.hash(password, salt: salt, rounds: rounds),
          expected,
        );
        expect(Sha512Crypt.verify(password, expected), isTrue);
        expect(Sha512Crypt.verify('$password!', expected), isFalse);
      });
    }
  });

  group('UTF-8', () {
    // Computed with: printf 'Sénha çã ação€\n' |
    //   openssl passwd -6 -salt acentoUTF8salt16 -stdin
    const accented = 'Sénha çã ação€';
    const fromOpenssl =
        r'$6$acentoUTF8salt16$ZSE.MYfZEt8aY0GNsiwrVK/HXzAtEMUVyG/nrx19ew/UEKX'
        r'r9EvyZ6KlhS4RpsWQTYnBu2X5GLtmFqzZeEfh10';

    test('accented password hashes its UTF-8 bytes, like openssl', () {
      expect(Sha512Crypt.hash(accented, salt: 'acentoUTF8salt16'), fromOpenssl);
      expect(Sha512Crypt.verify(accented, fromOpenssl), isTrue);
      expect(
        Sha512Crypt.hashBytes(utf8.encode(accented), salt: 'acentoUTF8salt16'),
        fromOpenssl,
      );
    });

    test('UTF-16 code units would give a different hash', () {
      expect(
        Sha512Crypt.hashBytes(accented.codeUnits, salt: 'acentoUTF8salt16'),
        isNot(fromOpenssl),
      );
    });

    test('same as the local openssl passwd -6 for random salts', () async {
      for (final password in const [
        'Hello world!',
        'Senha#Forte123',
        'Sénha çã',
        'ÁÉÍÓÚ àèìòù ñ ü €',
      ]) {
        final hash = Sha512Crypt.hash(password);
        final expected = await _openssl(password, _saltOf(hash));
        if (expected == null) {
          markTestSkipped('openssl not available on PATH');
          return;
        }
        expect(hash, expected);
      }
    });
  });

  group('generated hashes', () {
    test('16-char salt from the crypt alphabet, default rounds', () {
      final hash = Sha512Crypt.hash('Senha#Forte123');
      expect(hash, matches(Sha512Crypt.format));
      expect(hash, isNot(contains('rounds=')));
      expect(_saltOf(hash), matches(RegExp(r'^[./A-Za-z0-9]{16}$')));
      expect(hash.split(r'$')[3], hasLength(86));
    });

    test('salt changes on every call', () {
      final hashes = List.generate(30, (_) => Sha512Crypt.hash('same'));
      expect(hashes.map(_saltOf).toSet(), hasLength(30));
    });

    test('explicit rounds are written and clamped', () {
      expect(
        Sha512Crypt.hash('x', salt: 'abc', rounds: 5000),
        startsWith(r'$6$rounds=5000$abc$'),
      );
      expect(
        Sha512Crypt.hash('x', salt: 'abc', rounds: 1),
        startsWith(r'$6$rounds=1000$abc$'),
      );
    });

    test('invalid salts are rejected without echoing them', () {
      expect(
        () => Sha512Crypt.hash('x', salt: r'a$b'),
        throwsA(
          isA<ArgumentError>().having(
            (e) => e.toString(),
            'text',
            isNot(contains(r'a$b')),
          ),
        ),
      );
      expect(() => Sha512Crypt.hash('x', salt: ''), throwsArgumentError);
      expect(() => Sha512Crypt.generateSalt(0), throwsRangeError);
    });

    test('verify rejects malformed hashes', () {
      expect(Sha512Crypt.verify('x', 'x'), isFalse);
      expect(Sha512Crypt.verify('x', r'$5$abc$def'), isFalse);
    });
  });
}
