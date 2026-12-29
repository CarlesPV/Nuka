// Fail-closed X.509 DER SubjectPublicKeyInfo (SPKI) extraction and SHA-256
// pinning for Nuka v5.4.0 HTTPS / WSS connections.
import 'dart:io';
import 'dart:typed_data';

import 'package:nuka_client/core/security/sha256.dart';

final RegExp _sha256HexPattern = RegExp(r'^[0-9a-fA-F]{64}$');

String _normalizePinHex(String value, String fieldName) {
  if (!_sha256HexPattern.hasMatch(value)) {
    throw FormatException(
      '$fieldName must be a strict 64-character hexadecimal SHA-256 digest',
    );
  }
  return value.toLowerCase();
}

/// Primary and optional backup SPKI SHA-256 pin configuration.
class SpkiPinConfig {
  SpkiPinConfig({
    required String primarySha256Hex,
    String? backupSha256Hex,
  }) : primarySha256Hex = _normalizePinHex(primarySha256Hex, 'primarySha256Hex'),
       backupSha256Hex = backupSha256Hex == null
           ? null
           : _normalizePinHex(backupSha256Hex, 'backupSha256Hex');

  final String primarySha256Hex;
  final String? backupSha256Hex;
}

class _DerTlv {
  const _DerTlv({
    required this.tag,
    required this.headerStart,
    required this.contentStart,
    required this.end,
  });

  final int tag;
  final int headerStart;
  final int contentStart;
  final int end;
}

_DerTlv _readDerTlv(Uint8List bytes, int offset, int limit) {
  if (offset < 0 || offset >= limit || limit > bytes.length) {
    throw const FormatException('ASN.1 DER: truncated TLV header');
  }
  final tag = bytes[offset];
  // Reject high-tag-number form (not used in RFC 5280 Certificate/TBS headers).
  if ((tag & 0x1F) == 0x1F) {
    throw const FormatException('ASN.1 DER: unsupported high-tag-number form');
  }
  if (offset + 1 >= limit) {
    throw const FormatException('ASN.1 DER: missing length byte');
  }

  final lenByte = bytes[offset + 1];
  int contentStart;
  int contentLength;

  if ((lenByte & 0x80) == 0) {
    contentLength = lenByte;
    contentStart = offset + 2;
  } else {
    final numLenBytes = lenByte & 0x7F;
    if (numLenBytes == 0) {
      throw const FormatException('ASN.1 DER: indefinite length is forbidden');
    }
    if (numLenBytes == 0x7F || numLenBytes > 4) {
      throw const FormatException('ASN.1 DER: invalid length encoding');
    }
    if (offset + 2 + numLenBytes > limit) {
      throw const FormatException('ASN.1 DER: truncated long-form length');
    }
    if (bytes[offset + 2] == 0x00) {
      throw const FormatException('ASN.1 DER: non-minimal length encoding');
    }
    contentLength = 0;
    for (var i = 0; i < numLenBytes; i++) {
      contentLength = (contentLength << 8) | bytes[offset + 2 + i];
    }
    if (contentLength < 0x80) {
      throw const FormatException('ASN.1 DER: non-minimal long-form length');
    }
    contentStart = offset + 2 + numLenBytes;
  }

  final end = contentStart + contentLength;
  if (end < contentStart || end > limit) {
    throw const FormatException('ASN.1 DER: TLV length exceeds bounds');
  }

  return _DerTlv(
    tag: tag,
    headerStart: offset,
    contentStart: contentStart,
    end: end,
  );
}

_DerTlv _expectTag(Uint8List bytes, int offset, int limit, int expectedTag, String label) {
  final tlv = _readDerTlv(bytes, offset, limit);
  if (tlv.tag != expectedTag) {
    throw FormatException(
      'ASN.1 DER: expected tag 0x${expectedTag.toRadixString(16)} for $label, '
      'got 0x${tlv.tag.toRadixString(16)}',
    );
  }
  return tlv;
}

/// Strictly parses an X.509 DER certificate and returns the exact raw TLV
/// bytes of its `SubjectPublicKeyInfo` field (RFC 5280 section 4.1).
Uint8List extractSpkiDerFromX509Der(Uint8List certDer) {
  if (certDer.isEmpty) {
    throw const FormatException('ASN.1 DER: empty certificate');
  }

  final outer = _expectTag(certDer, 0, certDer.length, 0x30, 'Certificate');
  if (outer.end != certDer.length) {
    throw const FormatException('ASN.1 DER: trailing bytes after Certificate');
  }

  // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
  final tbs = _expectTag(
    certDer,
    outer.contentStart,
    outer.end,
    0x30,
    'TBSCertificate',
  );
  final certSigAlg = _expectTag(
    certDer,
    tbs.end,
    outer.end,
    0x30,
    'Certificate.signatureAlgorithm',
  );
  final certSigVal = _expectTag(
    certDer,
    certSigAlg.end,
    outer.end,
    0x03,
    'Certificate.signatureValue',
  );
  if (certSigVal.end != outer.end) {
    throw const FormatException('ASN.1 DER: trailing bytes inside Certificate');
  }

  // TBSCertificate ::= SEQUENCE {
  //   version [0] EXPLICIT Version DEFAULT v1,
  //   serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ...
  // }
  var cursor = tbs.contentStart;
  final first = _readDerTlv(certDer, cursor, tbs.end);
  if (first.tag == 0xA0) {
    cursor = first.end;
  }

  final serial = _expectTag(certDer, cursor, tbs.end, 0x02, 'serialNumber');
  final sig = _expectTag(certDer, serial.end, tbs.end, 0x30, 'signature');
  final issuer = _expectTag(certDer, sig.end, tbs.end, 0x30, 'issuer');
  final validity = _expectTag(certDer, issuer.end, tbs.end, 0x30, 'validity');
  final subject = _expectTag(certDer, validity.end, tbs.end, 0x30, 'subject');
  final spki = _expectTag(
    certDer,
    subject.end,
    tbs.end,
    0x30,
    'subjectPublicKeyInfo',
  );

  return Uint8List.fromList(certDer.sublist(spki.headerStart, spki.end));
}

bool _constantTimeEquals(String a, String b) {
  if (a.length != b.length) {
    return false;
  }
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

/// Fail-closed verifier matching an X.509 certificate's SPKI SHA-256 digest
/// against primary and optional backup pins in constant time.
class SpkiPinVerifier {
  const SpkiPinVerifier(this.config);

  final SpkiPinConfig config;

  bool verifyCertificateDer(Uint8List certDer) {
    try {
      final spkiDer = extractSpkiDerFromX509Der(certDer);
      final actualHex = NukaSha256.digestHex(spkiDer);
      final primaryMatch = _constantTimeEquals(actualHex, config.primarySha256Hex);
      final backup = config.backupSha256Hex;
      final backupMatch =
          backup != null && _constantTimeEquals(actualHex, backup);
      return primaryMatch || backupMatch;
    } on Object {
      return false;
    }
  }
}

/// Creates an [HttpClient] with zero trusted system roots so every TLS
/// handshake MUST pass strict SPKI pin verification.
HttpClient createPinnedHttpClient(
  SpkiPinConfig pinConfig, {
  Duration connectionTimeout = const Duration(seconds: 10),
}) {
  final context = SecurityContext(withTrustedRoots: false);
  final verifier = SpkiPinVerifier(pinConfig);
  final client = HttpClient(context: context)
    ..connectionTimeout = connectionTimeout
    ..badCertificateCallback = (X509Certificate cert, String host, int port) {
      return verifier.verifyCertificateDer(cert.der);
    };
  return client;
}
