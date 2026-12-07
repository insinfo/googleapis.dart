// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// ignore_for_file: avoid_classes_with_only_static_members

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// An RSA key pair generated in pure Dart, for tests only.
final class TestRsaKeyPair {
  TestRsaKeyPair._(this.n, this.e, this.d, this.p, this.q);

  /// Generates a key of [bits] (default 2048) with `e = 65537`, from
  /// [Random.secure].
  factory TestRsaKeyPair.generate({int bits = 2048}) {
    if (bits < 1024 || bits.isOdd) {
      throw ArgumentError.value(bits, 'bits', 'must be even and >= 1024');
    }
    final random = Random.secure();
    final e = BigInt.from(65537);
    while (true) {
      final p = _prime(bits ~/ 2, random, e);
      final q = _prime(bits ~/ 2, random, e);
      if (p == q) continue;
      final n = p * q;
      if (n.bitLength != bits) continue;
      final phi = (p - BigInt.one) * (q - BigInt.one);
      final d = e.modInverse(phi);
      return TestRsaKeyPair._(n, e, d, p, q);
    }
  }

  final BigInt n;
  final BigInt e;
  final BigInt d;
  final BigInt p;
  final BigInt q;

  /// The private key as PEM PKCS#8 (`BEGIN PRIVATE KEY`), the format of the
  /// `private_key` of Google service account JSON files.
  String toPkcs8Pem() {
    final rsaPrivateKey = _Der.sequence([
      _Der.integer(BigInt.zero),
      _Der.integer(n),
      _Der.integer(e),
      _Der.integer(d),
      _Der.integer(p),
      _Der.integer(q),
      _Der.integer(d % (p - BigInt.one)),
      _Der.integer(d % (q - BigInt.one)),
      _Der.integer(q.modInverse(p)),
    ]);
    final info = _Der.sequence([
      _Der.integer(BigInt.zero),
      _Der.sequence([_Der.rsaEncryptionOid, _Der.nullValue]),
      _Der.octetString(rsaPrivateKey),
    ]);
    final b64 = base64Encode(info);
    final lines = [
      for (var i = 0; i < b64.length; i += 64)
        b64.substring(i, min(i + 64, b64.length)),
    ];
    return '-----BEGIN PRIVATE KEY-----\n${lines.join('\n')}\n'
        '-----END PRIVATE KEY-----\n';
  }

  /// Signs [data] with RSASSA-PKCS1-v1_5 and SHA-256 (JWS `RS256`).
  Uint8List signRs256(List<int> data) {
    final k = (n.bitLength + 7) >> 3;
    final em = _emsaPkcs1Sha256(data, k);
    if (em == null) throw StateError('key too small');
    return _toBytes(_fromBytes(em).modPow(d, n), k);
  }

  /// Whether [signature] is a valid RS256 signature of [data].
  bool verifyRs256(List<int> data, List<int> signature) {
    final k = (n.bitLength + 7) >> 3;
    if (signature.length != k) return false;
    final s = _fromBytes(signature);
    if (s >= n) return false;
    final em = _toBytes(s.modPow(e, n), k);
    final expected = _emsaPkcs1Sha256(data, k);
    if (expected == null) return false;
    var diff = 0;
    for (var i = 0; i < k; i++) {
      diff |= em[i] ^ expected[i];
    }
    return diff == 0;
  }

  static const _sha256DigestInfo = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, //
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
  ];

  static Uint8List? _emsaPkcs1Sha256(List<int> data, int k) {
    final t = [..._sha256DigestInfo, ...sha256.convert(data).bytes];
    if (k < t.length + 11) return null;
    final em = Uint8List(k);
    em[1] = 0x01;
    for (var i = 2; i < k - t.length - 1; i++) {
      em[i] = 0xff;
    }
    em.setRange(k - t.length, k, t);
    return em;
  }

  static BigInt _fromBytes(List<int> bytes) {
    var v = BigInt.zero;
    for (final b in bytes) {
      v = (v << 8) | BigInt.from(b);
    }
    return v;
  }

  static Uint8List _toBytes(BigInt v, int length) {
    final out = Uint8List(length);
    var x = v;
    final mask = BigInt.from(0xff);
    for (var i = length - 1; i >= 0; i--) {
      out[i] = (x & mask).toInt();
      x >>= 8;
    }
    return out;
  }

  static final List<int> _smallPrimes = () {
    const limit = 2000;
    final sieve = List<bool>.filled(limit, true);
    final primes = <int>[];
    for (var i = 2; i < limit; i++) {
      if (!sieve[i]) continue;
      primes.add(i);
      for (var j = i * i; j < limit; j += i) {
        sieve[j] = false;
      }
    }
    return primes;
  }();

  static BigInt _prime(int bits, Random random, BigInt e) {
    while (true) {
      final bytes = Uint8List((bits + 7) >> 3);
      for (var i = 0; i < bytes.length; i++) {
        bytes[i] = random.nextInt(256);
      }
      var candidate = _fromBytes(bytes);
      // Top two bits set (so p*q has exactly 2*bits bits) and odd.
      candidate |= BigInt.from(3) << (bits - 2);
      candidate |= BigInt.one;
      if (!_divisibleBySmallPrime(candidate) &&
          ((candidate - BigInt.one) % e) != BigInt.zero &&
          _millerRabin(candidate, 40, random)) {
        return candidate;
      }
    }
  }

  static bool _divisibleBySmallPrime(BigInt n) {
    for (final p in _smallPrimes) {
      if ((n % BigInt.from(p)) == BigInt.zero) return true;
    }
    return false;
  }

  static bool _millerRabin(BigInt n, int rounds, Random random) {
    final nMinus1 = n - BigInt.one;
    var d = nMinus1;
    var r = 0;
    while (d.isEven) {
      d >>= 1;
      r++;
    }
    final two = BigInt.two;
    final byteLength = (n.bitLength + 7) >> 3;
    outer:
    for (var i = 0; i < rounds; i++) {
      BigInt a;
      do {
        final bytes = Uint8List(byteLength);
        for (var j = 0; j < byteLength; j++) {
          bytes[j] = random.nextInt(256);
        }
        a = _fromBytes(bytes) % n;
      } while (a < two || a > n - two);
      var x = a.modPow(d, n);
      if (x == BigInt.one || x == nMinus1) continue;
      for (var j = 1; j < r; j++) {
        x = x.modPow(two, n);
        if (x == nMinus1) continue outer;
      }
      return false;
    }
    return true;
  }
}

/// Minimal DER encoder for the PKCS#8 structure.
abstract final class _Der {
  static List<int> _tlv(int tag, List<int> value) {
    final length = value.length;
    final List<int> lengthBytes;
    if (length < 0x80) {
      lengthBytes = [length];
    } else {
      final bytes = <int>[];
      for (var l = length; l > 0; l >>= 8) {
        bytes.insert(0, l & 0xff);
      }
      lengthBytes = [0x80 | bytes.length, ...bytes];
    }
    return [tag, ...lengthBytes, ...value];
  }

  static List<int> integer(BigInt v) {
    if (v == BigInt.zero) return _tlv(0x02, [0]);
    final bytes = <int>[];
    for (var x = v; x > BigInt.zero; x >>= 8) {
      bytes.insert(0, (x & BigInt.from(0xff)).toInt());
    }
    if (bytes.first & 0x80 != 0) bytes.insert(0, 0);
    return _tlv(0x02, bytes);
  }

  static List<int> sequence(List<List<int>> items) =>
      _tlv(0x30, [for (final i in items) ...i]);

  static List<int> octetString(List<int> bytes) => _tlv(0x04, bytes);

  static const List<int> nullValue = [0x05, 0x00];

  /// OID 1.2.840.113549.1.1.1 (rsaEncryption).
  static const List<int> rsaEncryptionOid = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, //
  ];
}
