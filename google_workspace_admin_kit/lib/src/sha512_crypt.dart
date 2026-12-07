// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// ignore_for_file: avoid_classes_with_only_static_members

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// SHA-512 crypt (`$6$`), the "Unix crypt using SHA-256 and SHA-512" scheme by
/// Ulrich Drepper, as implemented by glibc `crypt(3)` and `openssl passwd -6`.
///
/// This is the format the Directory API accepts with `hashFunction: crypt`.
/// The hash is always computed over the **UTF-8 bytes** of the password, like
/// glibc, OpenSSL and Google at sign-in time (`package:crypt` uses UTF-16 code
/// units, which gives a different hash for non-ASCII passwords).
abstract final class Sha512Crypt {
  /// Default number of rounds; when used implicitly the hash has no
  /// `rounds=` field.
  static const int defaultRounds = 5000;

  /// Smallest and largest accepted `rounds=` values; values outside are
  /// clamped, as glibc does.
  static const int minRounds = 1000;
  static const int maxRounds = 999999999;

  /// Maximum salt length; longer salts are truncated, as glibc does.
  static const int maxSaltLength = 16;

  /// Alphabet of generated salts and of the hash encoding.
  static const String alphabet =
      './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

  /// A well-formed SHA-512 crypt string with a salt from [alphabet], the
  /// format the Directory API accepts with `hashFunction: crypt`.
  static final RegExp format = RegExp(
    r'^\$6\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$',
  );

  static final Random _secureRandom = Random.secure();

  /// Hashes [password] (its UTF-8 bytes).
  ///
  /// Without [salt], a new 16-character salt is drawn from [Random.secure].
  /// A given [salt] is truncated to 16 characters and must not contain `$`,
  /// `:` or line breaks. Without [rounds], the default 5000 rounds are used and
  /// no `rounds=` field is written; with [rounds] (clamped to
  /// [minRounds]..[maxRounds]) the field is always written.
  static String hash(String password, {String? salt, int? rounds}) =>
      hashBytes(utf8.encode(password), salt: salt, rounds: rounds);

  /// Like [hash], over raw password bytes.
  static String hashBytes(List<int> password, {String? salt, int? rounds}) {
    final saltText = salt == null ? generateSalt() : _checkSalt(salt);
    final effectiveRounds =
        rounds == null ? defaultRounds : min(max(rounds, minRounds), maxRounds);
    final encoded = _compute(
      Uint8List.fromList(password),
      Uint8List.fromList(utf8.encode(saltText)),
      effectiveRounds,
    );
    final roundsField = rounds == null ? '' : 'rounds=$effectiveRounds\$';
    return '\$6\$$roundsField$saltText\$$encoded';
  }

  /// Whether [password] matches [cryptHash] (a `$6$` string), recomputing
  /// it with the same salt and rounds. Compares in constant time.
  static bool verify(String password, String cryptHash) {
    final parsed = _parse(cryptHash);
    if (parsed == null) return false;
    final again = hash(password, salt: parsed.salt, rounds: parsed.rounds);
    if (again.length != cryptHash.length) return false;
    var diff = 0;
    for (var i = 0; i < again.length; i++) {
      diff |= again.codeUnitAt(i) ^ cryptHash.codeUnitAt(i);
    }
    return diff == 0;
  }

  /// A new random salt of [length] (1..16) characters of [alphabet], drawn
  /// from [Random.secure]. The alphabet has 64 symbols, so drawing an index
  /// uniformly has no bias.
  static String generateSalt([int length = maxSaltLength]) {
    RangeError.checkValueInInterval(length, 1, maxSaltLength, 'length');
    return String.fromCharCodes(
      List<int>.generate(
        length,
        (_) => alphabet.codeUnitAt(_secureRandom.nextInt(alphabet.length)),
      ),
    );
  }

  static String _checkSalt(String salt) {
    final truncated =
        salt.length > maxSaltLength ? salt.substring(0, maxSaltLength) : salt;
    if (truncated.isEmpty || truncated.contains(RegExp(r'[$:\n\r]'))) {
      throw ArgumentError.value('(omitted)', 'salt', 'invalid salt');
    }
    return truncated;
  }

  static ({String salt, int? rounds})? _parse(String cryptHash) {
    final m = RegExp(
      r'^\$6\$(?:rounds=([0-9]+)\$)?([^$:\n]{1,16})\$[./A-Za-z0-9]{86}$',
    ).firstMatch(cryptHash);
    if (m == null) return null;
    final rounds = m[1] == null ? null : int.tryParse(m[1]!);
    if (m[1] != null && rounds == null) return null;
    return (salt: m[2]!, rounds: rounds);
  }

  static Uint8List _sha512(List<int> data) =>
      Uint8List.fromList(sha512.convert(data).bytes);

  /// Repeats [digest] to fill [length] bytes.
  static Uint8List _fill(Uint8List digest, int length) {
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      out[i] = digest[i % digest.length];
    }
    return out;
  }

  static String _compute(Uint8List p, Uint8List s, int rounds) {
    // Digest B = SHA512(P || S || P).
    final b = _sha512([...p, ...s, ...p]);

    // Digest A.
    final a = BytesBuilder(copy: false)
      ..add(p)
      ..add(s)
      ..add(_fill(b, p.length));
    for (var n = p.length; n > 0; n >>= 1) {
      a.add((n & 1) != 0 ? b : p);
    }
    var c = _sha512(a.takeBytes());

    // Byte sequence P' from digest DP = SHA512(P repeated |P| times).
    final dp = BytesBuilder(copy: false);
    for (var i = 0; i < p.length; i++) {
      dp.add(p);
    }
    final pBytes = _fill(_sha512(dp.takeBytes()), p.length);

    // Byte sequence S' from digest DS = SHA512(S repeated 16 + A[0] times).
    final ds = BytesBuilder(copy: false);
    for (var i = 0; i < 16 + c[0]; i++) {
      ds.add(s);
    }
    final sBytes = _fill(_sha512(ds.takeBytes()), s.length);

    for (var i = 0; i < rounds; i++) {
      final r = BytesBuilder(copy: false);
      r.add(i.isOdd ? pBytes : c);
      if (i % 3 != 0) r.add(sBytes);
      if (i % 7 != 0) r.add(pBytes);
      r.add(i.isOdd ? c : pBytes);
      c = _sha512(r.takeBytes());
    }

    final out = StringBuffer();
    void b64(int b2, int b1, int b0, int n) {
      var w = (b2 << 16) | (b1 << 8) | b0;
      for (var i = 0; i < n; i++) {
        out.writeCharCode(alphabet.codeUnitAt(w & 0x3f));
        w >>= 6;
      }
    }

    const order = [
      [0, 21, 42], [22, 43, 1], [44, 2, 23], [3, 24, 45], [25, 46, 4], //
      [47, 5, 26], [6, 27, 48], [28, 49, 7], [50, 8, 29], [9, 30, 51],
      [31, 52, 10], [53, 11, 32], [12, 33, 54], [34, 55, 13], [56, 14, 35],
      [15, 36, 57], [37, 58, 16], [59, 17, 38], [18, 39, 60], [40, 61, 19],
      [62, 20, 41],
    ];
    for (final t in order) {
      b64(c[t[0]], c[t[1]], c[t[2]], 4);
    }
    b64(0, 0, c[63], 2);
    return out.toString();
  }
}
