// Pure-Dart pairing cryptography, domain-separated payload builders,
// NIST P-256 (secp256r1) ES256 signing/verification, and strict ASN.1 DER
// low-S normalization matching `core/nuka-infra-common`.
//
// Zero external dependencies and zero floating-point operations.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:nuka_client/core/security/jcs_canonicalizer.dart';
import 'package:nuka_client/core/security/sha256.dart';

// NIST P-256 (secp256r1) domain parameters (FIPS 186-4 / SEC 2).
final BigInt _p = BigInt.parse(
  'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF',
  radix: 16,
);
final BigInt _a = _p - BigInt.from(3);
final BigInt _b = BigInt.parse(
  '5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B',
  radix: 16,
);
final BigInt _gx = BigInt.parse(
  '6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296',
  radix: 16,
);
final BigInt _gy = BigInt.parse(
  '4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5',
  radix: 16,
);
final BigInt _n = BigInt.parse(
  'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
  radix: 16,
);
final BigInt _halfN = _n >> 1;

// Standard 27-byte ASN.1 DER prefix for uncompressed NIST P-256 SubjectPublicKeyInfo:
// SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING (0x00 || 0x04) }
const List<int> _p256SpkiUncompressedPrefix = <int>[
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
  0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01,
  0x07, 0x03, 0x42, 0x00, 0x04,
];

BigInt _modP(BigInt v) {
  final r = v % _p;
  return r.isNegative ? r + _p : r;
}

BigInt _modN(BigInt v) {
  final r = v % _n;
  return r.isNegative ? r + _n : r;
}

BigInt _bytesToBigInt(Uint8List bytes) {
  var result = BigInt.zero;
  for (final byte in bytes) {
    result = (result << 8) | BigInt.from(byte);
  }
  return result;
}

Uint8List _bigIntToFixed32(BigInt value) {
  final out = Uint8List(32);
  var tmp = value;
  final mask = BigInt.from(0xFF);
  for (var i = 31; i >= 0; i--) {
    out[i] = (tmp & mask).toInt();
    tmp >>= 8;
  }
  return out;
}

Uint8List _encodeDerInteger(BigInt value) {
  if (value.isNegative) {
    throw const FormatException('ASN.1 DER INTEGER must be non-negative');
  }
  final hex = value.toRadixString(16);
  final paddedHex = hex.length.isOdd ? '0$hex' : hex;
  final byteCount = paddedHex.length ~/ 2;
  final raw = Uint8List(byteCount);
  for (var i = 0; i < byteCount; i++) {
    raw[i] = int.parse(paddedHex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  final needsLeadingZero = (raw[0] & 0x80) != 0;
  final contentLen = raw.length + (needsLeadingZero ? 1 : 0);
  final out = BytesBuilder(copy: false)
    ..addByte(0x02)
    ..addByte(contentLen);
  if (needsLeadingZero) {
    out.addByte(0x00);
  }
  out.add(raw);
  return out.toBytes();
}

/// Parses a strict canonical ASN.1 DER `(r, s)` ECDSA signature.
/// Returns `null` on any structural, canonicality, or low-S violation.
(BigInt, BigInt)? _parseCanonicalDerLowS(Uint8List der) {
  // Minimum valid SEQUENCE { INTEGER(1), INTEGER(1) } is 8 bytes.
  if (der.length < 8 || der[0] != 0x30) {
    return null;
  }
  final seqLen = der[1];
  // P-256 DER signatures are at most 72 bytes, so length is always short-form.
  if ((seqLen & 0x80) != 0 || seqLen + 2 != der.length) {
    return null;
  }

  final rParsed = _parseCanonicalDerInt(der, 2, der.length);
  if (rParsed == null) {
    return null;
  }
  final (r, nextOffset) = rParsed;

  final sParsed = _parseCanonicalDerInt(der, nextOffset, der.length);
  if (sParsed == null) {
    return null;
  }
  final (s, endOffset) = sParsed;
  if (endOffset != der.length) {
    return null;
  }

  if (r < BigInt.one || r >= _n) {
    return null;
  }
  if (s < BigInt.one || s > _halfN) {
    return null;
  }
  return (r, s);
}

(BigInt, int)? _parseCanonicalDerInt(Uint8List der, int offset, int limit) {
  if (offset + 2 > limit || der[offset] != 0x02) {
    return null;
  }
  final len = der[offset + 1];
  if (len == 0 || (len & 0x80) != 0 || offset + 2 + len > limit) {
    return null;
  }
  final start = offset + 2;
  final first = der[start];
  // Reject negative integers (MSB set without leading 0x00).
  if ((first & 0x80) != 0) {
    return null;
  }
  // Reject unnecessary leading 0x00 padding (DER minimal encoding rule).
  if (len > 1 && first == 0x00 && (der[start + 1] & 0x80) == 0) {
    return null;
  }
  final slice = Uint8List.sublistView(der, start, start + len);
  return (_bytesToBigInt(slice), start + len);
}

class _JacobianPoint {
  const _JacobianPoint(this.x, this.y, this.z);

  static final _JacobianPoint infinity = _JacobianPoint(
    BigInt.zero,
    BigInt.one,
    BigInt.zero,
  );

  final BigInt x;
  final BigInt y;
  final BigInt z;

  bool get isInfinity => z == BigInt.zero;
}

final _JacobianPoint _generator = _JacobianPoint(_gx, _gy, BigInt.one);

_JacobianPoint _pointDouble(_JacobianPoint pt) {
  if (pt.isInfinity || pt.y == BigInt.zero) {
    return _JacobianPoint.infinity;
  }
  final ySq = _modP(pt.y * pt.y);
  final s = _modP(BigInt.from(4) * pt.x * ySq);
  final zSq = _modP(pt.z * pt.z);
  final z4 = _modP(zSq * zSq);
  final m = _modP(BigInt.from(3) * pt.x * pt.x + _a * z4);
  final x3 = _modP(m * m - BigInt.two * s);
  final y4 = _modP(ySq * ySq);
  final y3 = _modP(m * (s - x3) - BigInt.from(8) * y4);
  final z3 = _modP(BigInt.two * pt.y * pt.z);
  return _JacobianPoint(x3, y3, z3);
}

_JacobianPoint _pointAdd(_JacobianPoint p1, _JacobianPoint p2) {
  if (p1.isInfinity) {
    return p2;
  }
  if (p2.isInfinity) {
    return p1;
  }
  final z1Sq = _modP(p1.z * p1.z);
  final z2Sq = _modP(p2.z * p2.z);
  final u1 = _modP(p1.x * z2Sq);
  final u2 = _modP(p2.x * z1Sq);
  final s1 = _modP(p1.y * z2Sq * p2.z);
  final s2 = _modP(p2.y * z1Sq * p1.z);

  if (u1 == u2) {
    if (s1 != s2) {
      return _JacobianPoint.infinity;
    }
    return _pointDouble(p1);
  }

  final h = _modP(u2 - u1);
  final r = _modP(s2 - s1);
  final h2 = _modP(h * h);
  final h3 = _modP(h * h2);
  final u1h2 = _modP(u1 * h2);
  final x3 = _modP(r * r - h3 - BigInt.two * u1h2);
  final y3 = _modP(r * (u1h2 - x3) - s1 * h3);
  final z3 = _modP(h * p1.z * p2.z);
  return _JacobianPoint(x3, y3, z3);
}

_JacobianPoint _scalarMul(BigInt k, _JacobianPoint base) {
  var scalar = _modN(k);
  if (scalar == BigInt.zero || base.isInfinity) {
    return _JacobianPoint.infinity;
  }
  var result = _JacobianPoint.infinity;
  var addend = base;
  while (scalar > BigInt.zero) {
    if (scalar.isOdd) {
      result = _pointAdd(result, addend);
    }
    addend = _pointDouble(addend);
    scalar >>= 1;
  }
  return result;
}

(BigInt, BigInt)? _toAffine(_JacobianPoint pt) {
  if (pt.isInfinity) {
    return null;
  }
  final zInv = pt.z.modInverse(_p);
  final zInv2 = _modP(zInv * zInv);
  final zInv3 = _modP(zInv2 * zInv);
  return (_modP(pt.x * zInv2), _modP(pt.y * zInv3));
}

bool _isOnCurve(BigInt x, BigInt y) {
  if (x.isNegative || x >= _p || y.isNegative || y >= _p) {
    return false;
  }
  final lhs = _modP(y * y);
  final rhs = _modP(x * x * x + _a * x + _b);
  return lhs == rhs;
}

/// Pure-Dart FIPS 198-1 HMAC-SHA256 helper used for RFC 6979 deterministic k.
Uint8List _hmacSha256(Uint8List key, Uint8List message) {
  const blockSize = 64;
  final keyBlock = Uint8List(blockSize);
  if (key.length > blockSize) {
    keyBlock.setRange(0, 32, NukaSha256.digest(key));
  } else {
    keyBlock.setRange(0, key.length, key);
  }

  final inner = BytesBuilder(copy: false);
  final outer = BytesBuilder(copy: false);
  for (var i = 0; i < blockSize; i++) {
    inner.addByte(keyBlock[i] ^ 0x36);
  }
  inner.add(message);
  final innerHash = NukaSha256.digest(inner.toBytes());

  for (var i = 0; i < blockSize; i++) {
    outer.addByte(keyBlock[i] ^ 0x5C);
  }
  outer.add(innerHash);
  return NukaSha256.digest(outer.toBytes());
}

/// RFC 6979 section 3.2 deterministic nonce generation over SHA-256 and P-256.
BigInt _generateDeterministicK(Uint8List privKey32, Uint8List digest32) {
  final h1 = _bigIntToFixed32(_modN(_bytesToBigInt(digest32)));
  var v = Uint8List(32)..fillRange(0, 32, 0x01);
  var k = Uint8List(32);

  final buf0 = BytesBuilder(copy: false)
    ..add(v)
    ..addByte(0x00)
    ..add(privKey32)
    ..add(h1);
  k = _hmacSha256(k, buf0.toBytes());
  v = _hmacSha256(k, v);

  final buf1 = BytesBuilder(copy: false)
    ..add(v)
    ..addByte(0x01)
    ..add(privKey32)
    ..add(h1);
  k = _hmacSha256(k, buf1.toBytes());
  v = _hmacSha256(k, v);

  while (true) {
    v = _hmacSha256(k, v);
    final candidate = _bytesToBigInt(v);
    if (candidate >= BigInt.one && candidate < _n) {
      return candidate;
    }
    final retry = BytesBuilder(copy: false)
      ..add(v)
      ..addByte(0x00);
    k = _hmacSha256(k, retry.toBytes());
    v = _hmacSha256(k, v);
  }
}

Uint8List _u32Be(int value) {
  if (value < 0 || value > 0xFFFFFFFF) {
    throw RangeError.range(value, 0, 0xFFFFFFFF, 'u32');
  }
  final bd = ByteData(4)..setUint32(0, value, Endian.big);
  return bd.buffer.asUint8List();
}

Uint8List _domainDigest(String tagWithoutNul, List<int> body) {
  final out = BytesBuilder(copy: false)
    ..add(utf8.encode(tagWithoutNul))
    ..addByte(0x00)
    ..add(body);
  return NukaSha256.digest(out.toBytes());
}

/// Binary pairing payloads, SAS derivation, JCS digests, and ES256 low-S
/// helpers with exact byte-level parity to `core/nuka-infra-common`.
abstract final class PairingCrypto {
  /// Encodes [bytes] as `u32_be(len) || bytes`.
  static Uint8List lpEncode(Uint8List bytes) {
    final out = BytesBuilder(copy: false)
      ..add(_u32Be(bytes.length))
      ..add(bytes);
    return out.toBytes();
  }

  /// Builds the `nuka-attest-v1\0` length-prefixed payload.
  static Uint8List buildAttestPayload({
    required String tenantId,
    required String serverUrl,
    required int authEpoch,
    required String bootstrapToken,
  }) {
    final out = BytesBuilder(copy: false)
      ..add(utf8.encode('nuka-attest-v1'))
      ..addByte(0x00)
      ..add(lpEncode(utf8.encode(tenantId)))
      ..add(lpEncode(utf8.encode(serverUrl)))
      ..add(_u32Be(authEpoch))
      ..add(lpEncode(utf8.encode(bootstrapToken)));
    return out.toBytes();
  }

  /// Builds the `nuka-pair-v1\0` length-prefixed PoP payload.
  static Uint8List buildPairPayload({
    required String tenantId,
    required String serverUrl,
    required int authEpoch,
    required String bootstrapToken,
    required Uint8List devicePubkeySpkiDer,
  }) {
    final out = BytesBuilder(copy: false)
      ..add(utf8.encode('nuka-pair-v1'))
      ..addByte(0x00)
      ..add(lpEncode(utf8.encode(tenantId)))
      ..add(lpEncode(utf8.encode(serverUrl)))
      ..add(_u32Be(authEpoch))
      ..add(lpEncode(utf8.encode(bootstrapToken)))
      ..add(lpEncode(devicePubkeySpkiDer));
    return out.toBytes();
  }

  /// Derives the 6-digit ASCII SAS verification code (`nuka-sas-v1\0`).
  static String deriveSasCode6({
    required String tenantId,
    required String bootstrapToken,
    required String spkiSha256Primary,
    required Uint8List pasetoPubkey,
    required Uint8List auditPubkey,
    required Uint8List deviceSpkiDer,
  }) {
    final body = BytesBuilder(copy: false)
      ..add(lpEncode(utf8.encode(tenantId)))
      ..add(lpEncode(utf8.encode(bootstrapToken)))
      ..add(lpEncode(utf8.encode(spkiSha256Primary)))
      ..add(lpEncode(pasetoPubkey))
      ..add(lpEncode(auditPubkey))
      ..add(lpEncode(deviceSpkiDer));
    final digest = _domainDigest('nuka-sas-v1', body.toBytes());
    final value = ByteData.sublistView(digest).getUint32(0, Endian.big) % 1000000;
    return value.toString().padLeft(6, '0');
  }

  /// Builds the `nuka-confirm-sas-v1\0` length-prefixed PoP payload.
  static Uint8List buildConfirmSasPayload({
    required String deviceId,
    required String bootstrapToken,
    required String sasCode6,
    required String serverConfirmOtp,
  }) {
    final out = BytesBuilder(copy: false)
      ..add(utf8.encode('nuka-confirm-sas-v1'))
      ..addByte(0x00)
      ..add(lpEncode(utf8.encode(deviceId)))
      ..add(lpEncode(utf8.encode(bootstrapToken)))
      ..add(lpEncode(utf8.encode(sasCode6)))
      ..add(lpEncode(utf8.encode(serverConfirmOtp)));
    return out.toBytes();
  }

  /// Computes `SHA-256("nuka-refresh-pop-v1\0" || RFC8785_JCS(payload))`.
  static Uint8List buildRefreshPopDigest({
    required String tenantId,
    required String deviceId,
    required String sessionId,
    required String refreshTokenSha256Hex,
    required int clientTimestamp,
  }) {
    final canonical = JcsCanonicalizer.canonicalize(<String, Object?>{
      'v': 1,
      'tenant_id': tenantId,
      'device_id': deviceId,
      'session_id': sessionId,
      'refresh_token_sha256_hex': refreshTokenSha256Hex,
      'client_timestamp': clientTimestamp,
    });
    return _domainDigest('nuka-refresh-pop-v1', utf8.encode(canonical));
  }

  /// Computes `SHA-256("nuka-rotate-key-v1\0" || RFC8785_JCS(payload))`
  /// matching the v5.4.0 canonical dual-signed key-rotation schema.
  static Uint8List buildRotateKeyDigest({
    required String tenantId,
    required String deviceId,
    required String oldPubkeySpkiSha256,
    required String newPubkeySpkiSha256,
    String attestationChallengeHex = '',
    required int clientTimestamp,
  }) {
    final canonical = JcsCanonicalizer.canonicalize(<String, Object?>{
      'v': 1,
      'tenant_id': tenantId,
      'device_id': deviceId,
      'old_pubkey_spki_sha256': oldPubkeySpkiSha256,
      'new_pubkey_spki_sha256': newPubkeySpkiSha256,
      'attestation_challenge_hex': attestationChallengeHex,
      'client_timestamp': clientTimestamp,
    });
    return _domainDigest('nuka-rotate-key-v1', utf8.encode(canonical));
  }

  /// Normalizes a 64-byte IEEE P1363 `(r || s)` P-256 signature into strict
  /// canonical ASN.1 DER with low-S (`1 <= s <= n/2`).
  static Uint8List normalizeP1363ToDerLowS(Uint8List p1363) {
    if (p1363.length != 64) {
      throw FormatException(
        'Expected 64-byte P1363 signature, got ${p1363.length} bytes',
      );
    }
    final r = _bytesToBigInt(Uint8List.sublistView(p1363, 0, 32));
    var s = _bytesToBigInt(Uint8List.sublistView(p1363, 32, 64));
    if (r < BigInt.one || r >= _n) {
      throw const FormatException('ES256 signature scalar r out of range');
    }
    if (s < BigInt.one || s >= _n) {
      throw const FormatException('ES256 signature scalar s out of range');
    }
    if (s > _halfN) {
      s = _n - s;
    }
    final rDer = _encodeDerInteger(r);
    final sDer = _encodeDerInteger(s);
    final out = BytesBuilder(copy: false)
      ..addByte(0x30)
      ..addByte(rDer.length + sDer.length)
      ..add(rDer)
      ..add(sDer);
    return out.toBytes();
  }

  /// Returns true iff [der] is a strictly canonical ASN.1 DER P-256 signature
  /// satisfying `1 <= r < n` and `1 <= s <= n/2` with zero trailing bytes.
  static bool isCanonicalDerLowS(Uint8List der) {
    return _parseCanonicalDerLowS(der) != null;
  }

  /// Verifies an ES256 signature over a 32-byte prehashed [digest], strictly
  /// requiring a 91-byte uncompressed P-256 SPKI DER key and canonical low-S DER.
  static bool verifyEs256DerLowS({
    required Uint8List pubkeySpkiDer,
    required Uint8List digest,
    required Uint8List signatureDer,
  }) {
    if (digest.length != 32 || pubkeySpkiDer.length != 91) {
      return false;
    }
    for (var i = 0; i < _p256SpkiUncompressedPrefix.length; i++) {
      if (pubkeySpkiDer[i] != _p256SpkiUncompressedPrefix[i]) {
        return false;
      }
    }
    final parsed = _parseCanonicalDerLowS(signatureDer);
    if (parsed == null) {
      return false;
    }
    final (r, s) = parsed;

    final qx = _bytesToBigInt(Uint8List.sublistView(pubkeySpkiDer, 27, 59));
    final qy = _bytesToBigInt(Uint8List.sublistView(pubkeySpkiDer, 59, 91));
    if (!_isOnCurve(qx, qy)) {
      return false;
    }

    final z = _modN(_bytesToBigInt(digest));
    final w = s.modInverse(_n);
    final u1 = _modN(z * w);
    final u2 = _modN(r * w);

    final pt = _pointAdd(
      _scalarMul(u1, _generator),
      _scalarMul(u2, _JacobianPoint(qx, qy, BigInt.one)),
    );
    final affine = _toAffine(pt);
    if (affine == null) {
      return false;
    }
    final (rx, _) = affine;
    return _modN(rx) == r;
  }
}

/// Staged incoming P-256 keypair produced by
/// [NukaHardwareSigner.prepareKeyRotation]. The active signer key MUST only be
/// replaced when [commit] is called; [abort] discards it safely.
abstract interface class NukaPendingKeyRotation {
  /// Returns the 91-byte uncompressed NIST P-256 SubjectPublicKeyInfo DER key
  /// for the staged incoming keypair.
  Uint8List get newPublicKeySpkiDer;

  /// Signs a 32-byte prehashed SHA-256 digest with the staged incoming key.
  Future<Uint8List> signWithIncomingKey(Uint8List digest);

  /// Promotes the staged incoming keypair to become the active signer key.
  Future<void> commit();

  /// Discards the staged incoming keypair without modifying the active key.
  Future<void> abort();
}

/// Platform-neutral hardware-backed ES256 signing interface
/// (AndroidKeyStore TEE/StrongBox on Android, CNG/TPM 2.0 on Windows 11 24H2+).
abstract interface class NukaHardwareSigner {
  /// Returns the 91-byte uncompressed NIST P-256 SubjectPublicKeyInfo DER key.
  Future<Uint8List> getPublicKeySpkiDer();

  /// Signs a 32-byte prehashed SHA-256 digest and returns canonical DER low-S.
  Future<Uint8List> signDigestDerLowS(Uint8List digest);

  /// Prepares a distinct incoming P-256 keypair for dual-signed key rotation.
  Future<NukaPendingKeyRotation> prepareKeyRotation();
}

Uint8List _signP256DigestDerLowS(
  Uint8List privKey32,
  BigInt d,
  Uint8List digest,
) {
  if (digest.length != 32) {
    throw FormatException(
      'Expected 32-byte SHA-256 digest, got ${digest.length} bytes',
    );
  }
  final z = _modN(_bytesToBigInt(digest));
  final k = _generateDeterministicK(privKey32, digest);
  final pt = _toAffine(_scalarMul(k, _generator));
  if (pt == null) {
    throw StateError('Invalid ephemeral ECDSA point');
  }
  final (rx, _) = pt;
  final r = _modN(rx);
  if (r == BigInt.zero) {
    throw StateError('Derived zero ES256 scalar r');
  }
  final kInv = k.modInverse(_n);
  final s = _modN(kInv * _modN(z + r * d));
  if (s == BigInt.zero) {
    throw StateError('Derived zero ES256 scalar s');
  }
  final p1363 = Uint8List(64)
    ..setRange(0, 32, _bigIntToFixed32(r))
    ..setRange(32, 64, _bigIntToFixed32(s));
  return PairingCrypto.normalizeP1363ToDerLowS(p1363);
}

Uint8List _deriveSpkiDer(BigInt d) {
  final pub = _toAffine(_scalarMul(d, _generator));
  if (pub == null) {
    throw StateError('Failed to derive P-256 public key');
  }
  final (qx, qy) = pub;
  final spki = BytesBuilder(copy: false)
    ..add(_p256SpkiUncompressedPrefix)
    ..add(_bigIntToFixed32(qx))
    ..add(_bigIntToFixed32(qy));
  return spki.toBytes();
}

/// Deterministic pure-Dart P-256 signer strictly for automated tests and
/// offline developer previews (never backed by hardware attestation).
class SoftwareTestP256Signer implements NukaHardwareSigner {
  SoftwareTestP256Signer._(this._privKey32, this._d, this._spkiDer);

  factory SoftwareTestP256Signer.fromSeed(Uint8List seed) {
    if (kReleaseMode) {
      throw StateError(
        'SoftwareTestP256Signer is strictly forbidden in release builds',
      );
    }
    if (seed.length != 32) {
      throw FormatException(
        'Expected 32-byte P-256 private key seed, got ${seed.length} bytes',
      );
    }
    final privCopy = Uint8List.fromList(seed);
    final d = _bytesToBigInt(privCopy);
    if (d < BigInt.one || d >= _n) {
      throw const FormatException('P-256 private key scalar out of range');
    }
    return SoftwareTestP256Signer._(privCopy, d, _deriveSpkiDer(d));
  }

  Uint8List _privKey32;
  BigInt _d;
  Uint8List _spkiDer;
  int _rotationCounter = 0;

  @override
  Future<Uint8List> getPublicKeySpkiDer() async {
    return Uint8List.fromList(_spkiDer);
  }

  @override
  Future<Uint8List> signDigestDerLowS(Uint8List digest) async {
    return _signP256DigestDerLowS(_privKey32, _d, digest);
  }

  @override
  Future<NukaPendingKeyRotation> prepareKeyRotation() async {
    final labelBytes = utf8.encode('nuka-test-rotate');
    while (true) {
      final counter = _rotationCounter++;
      final material = BytesBuilder(copy: false)
        ..add(_privKey32)
        ..add(labelBytes)
        ..add(_u32Be(counter));
      final nextPriv = NukaSha256.digest(material.toBytes());
      final nextD = _bytesToBigInt(nextPriv);
      if (nextD >= BigInt.one && nextD < _n && nextD != _d) {
        return _SoftwarePendingKeyRotation(
          this,
          nextPriv,
          nextD,
          _deriveSpkiDer(nextD),
        );
      }
    }
  }
}

class _SoftwarePendingKeyRotation implements NukaPendingKeyRotation {
  _SoftwarePendingKeyRotation(
    this.owner,
    this._privKey32,
    this.d,
    this._spkiDer,
  );

  final SoftwareTestP256Signer owner;
  final Uint8List _privKey32;
  final BigInt d;
  final Uint8List _spkiDer;
  bool _committed = false;
  bool _aborted = false;

  @override
  Uint8List get newPublicKeySpkiDer => Uint8List.fromList(_spkiDer);

  @override
  Future<Uint8List> signWithIncomingKey(Uint8List digest) async {
    if (_aborted) {
      throw StateError('Pending key rotation has been aborted');
    }
    if (_committed) {
      throw StateError('Pending key rotation has already been committed');
    }
    return _signP256DigestDerLowS(_privKey32, d, digest);
  }

  @override
  Future<void> commit() async {
    if (_aborted) {
      throw StateError('Cannot commit an aborted key rotation');
    }
    if (_committed) {
      return;
    }
    _committed = true;
    owner._privKey32.fillRange(0, owner._privKey32.length, 0);
    owner._privKey32 = Uint8List.fromList(_privKey32);
    owner._d = d;
    owner._spkiDer = Uint8List.fromList(_spkiDer);
    _privKey32.fillRange(0, _privKey32.length, 0);
  }

  @override
  Future<void> abort() async {
    if (_committed || _aborted) {
      return;
    }
    _aborted = true;
    _privKey32.fillRange(0, _privKey32.length, 0);
  }
}

class _UnconfiguredHardwareSigner implements NukaHardwareSigner {
  const _UnconfiguredHardwareSigner();

  @override
  Future<Uint8List> getPublicKeySpkiDer() {
    throw UnsupportedError(
      'Hardware keystore signer is not configured on this platform',
    );
  }

  @override
  Future<Uint8List> signDigestDerLowS(Uint8List digest) {
    throw UnsupportedError(
      'Hardware keystore signer is not configured on this platform',
    );
  }

  @override
  Future<NukaPendingKeyRotation> prepareKeyRotation() {
    throw UnsupportedError(
      'Hardware keystore signer is not configured on this platform',
    );
  }
}

/// Riverpod provider supplying the active [NukaHardwareSigner].
/// Production builds override this with AndroidKeyStore / Windows CNG-TPM;
/// tests override this with [SoftwareTestP256Signer.fromSeed].
final hardwareSignerProvider = Provider<NukaHardwareSigner>(
  (ref) => const _UnconfiguredHardwareSigner(),
);
