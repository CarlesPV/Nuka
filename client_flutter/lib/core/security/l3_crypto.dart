// Pure-Dart L3 HITL cryptography, RFC 8785 JCS zero-float helpers,
// RFC 7396 JSON Merge Patch, ES256 DER low-S signing wrappers,
// Punycode/confusable target warnings, and opaque wake_id deduplication.
//
// Zero external dependencies and zero floating-point operations.
import 'dart:convert';
import 'dart:typed_data';

import 'package:nuka_client/core/security/jcs_canonicalizer.dart';
import 'package:nuka_client/core/security/pairing_crypto.dart';
import 'package:nuka_client/core/security/sha256.dart';

final RegExp _hex64Pattern = RegExp(r'^[0-9a-fA-F]{64}$');
final RegExp _opaqueWakeIdPattern = RegExp(r'^wk_[A-Za-z0-9_-]{1,125}$');

Uint8List _domainDigest(String tagWithoutNul, List<int> body) {
  final out = BytesBuilder(copy: false)
    ..add(utf8.encode(tagWithoutNul))
    ..addByte(0x00)
    ..add(body);
  return NukaSha256.digest(out.toBytes());
}

bool _constantTimeEqualsAscii(String a, String b) {
  if (a.length != b.length) {
    return false;
  }
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

/// Pure-Dart strict RFC 8259 JSON recursive-descent parser enforcing:
/// - Zero floating-point literals (`.` or `e`/`E` rejected strictly in numeric tokens)
/// - Zero duplicate keys in any JSON object (matching Rust `UniqueKeyValue`)
/// - Safe IEEE-754 integer range `+/-(2^53 - 1)`
/// - Bounded nesting depth to prevent stack exhaustion
class _StrictNoFloatJsonParser {
  _StrictNoFloatJsonParser(this._src);

  static const int _maxDepth = 64;
  static final BigInt _minSafeBigInt = BigInt.from(JcsCanonicalizer.minSafeInt);
  static final BigInt _maxSafeBigInt = BigInt.from(JcsCanonicalizer.maxSafeInt);

  final String _src;
  int _pos = 0;

  Object? parse() {
    _skipWhitespace();
    if (_pos >= _src.length) {
      throw const FormatException('Unexpected end of JSON input');
    }
    final value = _parseValue(0);
    _skipWhitespace();
    if (_pos != _src.length) {
      throw FormatException('Trailing characters in JSON at offset $_pos');
    }
    return value;
  }

  void _skipWhitespace() {
    while (_pos < _src.length) {
      final cu = _src.codeUnitAt(_pos);
      if (cu == 0x20 || cu == 0x09 || cu == 0x0A || cu == 0x0D) {
        _pos++;
      } else {
        break;
      }
    }
  }

  Object? _parseValue(int depth) {
    if (depth > _maxDepth) {
      throw const FormatException('JSON nesting depth limit exceeded');
    }
    _skipWhitespace();
    if (_pos >= _src.length) {
      throw const FormatException('Unexpected end of JSON value');
    }
    final cu = _src.codeUnitAt(_pos);
    return switch (cu) {
      0x7B => _parseObject(depth + 1), // '{'
      0x5B => _parseArray(depth + 1), // '['
      0x22 => _parseString(), // '"'
      0x74 => _parseLiteral('true', true), // 't'
      0x66 => _parseLiteral('false', false), // 'f'
      0x6E => _parseLiteral('null', null), // 'n'
      _ when cu == 0x2D || (cu >= 0x30 && cu <= 0x39) => _parseInteger(),
      _ => throw FormatException('Unexpected JSON token at offset $_pos'),
    };
  }

  Object? _parseLiteral(String literal, Object? value) {
    if (_pos + literal.length > _src.length ||
        !_src.startsWith(literal, _pos)) {
      throw FormatException('Invalid JSON literal at offset $_pos');
    }
    _pos += literal.length;
    return value;
  }

  Map<String, Object?> _parseObject(int depth) {
    _pos++; // consume '{'
    final result = <String, Object?>{};
    final seenKeys = <String>{};
    _skipWhitespace();
    if (_pos < _src.length && _src.codeUnitAt(_pos) == 0x7D) {
      _pos++;
      return result;
    }
    while (true) {
      _skipWhitespace();
      if (_pos >= _src.length || _src.codeUnitAt(_pos) != 0x22) {
        throw FormatException('Expected JSON object key string at offset $_pos');
      }
      final key = _parseString();
      if (!seenKeys.add(key)) {
        throw FormatException('Duplicate JSON object key rejected: "$key"');
      }
      _skipWhitespace();
      if (_pos >= _src.length || _src.codeUnitAt(_pos) != 0x3A) {
        throw FormatException('Expected ":" after object key at offset $_pos');
      }
      _pos++;
      result[key] = _parseValue(depth);
      _skipWhitespace();
      if (_pos >= _src.length) {
        throw const FormatException('Unterminated JSON object');
      }
      final sep = _src.codeUnitAt(_pos);
      if (sep == 0x7D) {
        _pos++;
        return result;
      }
      if (sep != 0x2C) {
        throw FormatException('Expected "," or "}" in JSON object at $_pos');
      }
      _pos++;
    }
  }

  List<Object?> _parseArray(int depth) {
    _pos++; // consume '['
    final result = <Object?>[];
    _skipWhitespace();
    if (_pos < _src.length && _src.codeUnitAt(_pos) == 0x5D) {
      _pos++;
      return result;
    }
    while (true) {
      result.add(_parseValue(depth));
      _skipWhitespace();
      if (_pos >= _src.length) {
        throw const FormatException('Unterminated JSON array');
      }
      final sep = _src.codeUnitAt(_pos);
      if (sep == 0x5D) {
        _pos++;
        return result;
      }
      if (sep != 0x2C) {
        throw FormatException('Expected "," or "]" in JSON array at $_pos');
      }
      _pos++;
    }
  }

  String _parseString() {
    _pos++; // consume opening '"'
    final buffer = StringBuffer();
    while (_pos < _src.length) {
      final cu = _src.codeUnitAt(_pos++);
      if (cu == 0x22) {
        return buffer.toString();
      }
      if (cu < 0x20) {
        throw const FormatException('Unescaped control character in JSON string');
      }
      if (cu != 0x5C) {
        buffer.writeCharCode(cu);
        continue;
      }
      if (_pos >= _src.length) {
        throw const FormatException('Unterminated escape sequence in JSON');
      }
      final esc = _src.codeUnitAt(_pos++);
      switch (esc) {
        case 0x22:
          buffer.writeCharCode(0x22);
        case 0x5C:
          buffer.writeCharCode(0x5C);
        case 0x2F:
          buffer.writeCharCode(0x2F);
        case 0x62:
          buffer.writeCharCode(0x08);
        case 0x66:
          buffer.writeCharCode(0x0C);
        case 0x6E:
          buffer.writeCharCode(0x0A);
        case 0x72:
          buffer.writeCharCode(0x0D);
        case 0x74:
          buffer.writeCharCode(0x09);
        case 0x75:
          final codeUnit = _parseHex4();
          if (codeUnit >= 0xD800 && codeUnit <= 0xDBFF) {
            if (_pos + 6 > _src.length ||
                _src.codeUnitAt(_pos) != 0x5C ||
                _src.codeUnitAt(_pos + 1) != 0x75) {
              throw const FormatException('Lone high surrogate in JSON string');
            }
            _pos += 2;
            final low = _parseHex4();
            if (low < 0xDC00 || low > 0xDFFF) {
              throw const FormatException('Invalid low surrogate in JSON');
            }
            buffer.writeCharCode(codeUnit);
            buffer.writeCharCode(low);
          } else if (codeUnit >= 0xDC00 && codeUnit <= 0xDFFF) {
            throw const FormatException('Lone low surrogate in JSON string');
          } else {
            buffer.writeCharCode(codeUnit);
          }
        default:
          throw FormatException('Invalid JSON escape sequence at offset $_pos');
      }
    }
    throw const FormatException('Unterminated JSON string');
  }

  int _parseHex4() {
    if (_pos + 4 > _src.length) {
      throw const FormatException('Truncated \\u escape in JSON string');
    }
    var value = 0;
    for (var i = 0; i < 4; i++) {
      final cu = _src.codeUnitAt(_pos++);
      final int digit;
      if (cu >= 0x30 && cu <= 0x39) {
        digit = cu - 0x30;
      } else if (cu >= 0x41 && cu <= 0x46) {
        digit = cu - 0x41 + 10;
      } else if (cu >= 0x61 && cu <= 0x66) {
        digit = cu - 0x61 + 10;
      } else {
        throw FormatException('Invalid hex digit in \\u escape at offset $_pos');
      }
      value = (value << 4) | digit;
    }
    return value;
  }

  int _parseInteger() {
    final start = _pos;
    if (_src.codeUnitAt(_pos) == 0x2D) {
      _pos++;
      if (_pos >= _src.length) {
        throw const FormatException('Expected digit after "-" in JSON number');
      }
    }
    final firstDigit = _src.codeUnitAt(_pos);
    if (firstDigit < 0x30 || firstDigit > 0x39) {
      throw FormatException('Invalid JSON number at offset $start');
    }
    _pos++;
    if (firstDigit == 0x30) {
      if (_pos < _src.length) {
        final next = _src.codeUnitAt(_pos);
        if (next >= 0x30 && next <= 0x39) {
          throw FormatException('Leading zero rejected in JSON number at $start');
        }
      }
    } else {
      while (_pos < _src.length) {
        final cu = _src.codeUnitAt(_pos);
        if (cu >= 0x30 && cu <= 0x39) {
          _pos++;
        } else {
          break;
        }
      }
    }
    // Reject floating-point fraction ('.') or exponent ('e' / 'E') strictly on numeric tokens.
    if (_pos < _src.length) {
      final next = _src.codeUnitAt(_pos);
      if (next == 0x2E || next == 0x65 || next == 0x45) {
        throw FormatException(
          'Zero-float JSON invariant violated: floating-point literal rejected at offset $start',
        );
      }
    }
    final token = _src.substring(start, _pos);
    final big = BigInt.parse(token);
    if (big < _minSafeBigInt || big > _maxSafeBigInt) {
      throw FormatException(
        'JCS integer out of IEEE-754 safe range +/-(2^53 - 1): $token',
      );
    }
    return big.toInt();
  }
}

Object? _deepCloneAndValidateNoFloat(Object? value) {
  if (value == null || value is bool || value is String) {
    return value;
  }
  if (value is double) {
    throw FormatException(
      'JCS zero-float invariant violated: floating-point value rejected ($value)',
    );
  }
  if (value is int) {
    if (value < JcsCanonicalizer.minSafeInt ||
        value > JcsCanonicalizer.maxSafeInt) {
      throw FormatException(
        'JCS integer out of IEEE-754 safe range +/-(2^53 - 1): $value',
      );
    }
    return value;
  }
  if (value is List<dynamic>) {
    return List<Object?>.generate(
      value.length,
      (i) => _deepCloneAndValidateNoFloat(value[i]),
      growable: true,
    );
  }
  if (value is Map<Object?, Object?>) {
    final out = <String, Object?>{};
    for (final entry in value.entries) {
      final key = entry.key;
      if (key is! String) {
        throw FormatException(
          'JCS object keys must be Strings, got ${key.runtimeType}',
        );
      }
      out[key] = _deepCloneAndValidateNoFloat(entry.value);
    }
    return out;
  }
  throw FormatException('Unsupported JSON value type: ${value.runtimeType}');
}

Map<String, Object?> _mergeRfc7396Recursive(
  Map<String, Object?> target,
  Map<String, Object?> patch,
) {
  final out = <String, Object?>{};
  for (final entry in target.entries) {
    out[entry.key] = _deepCloneAndValidateNoFloat(entry.value);
  }
  for (final entry in patch.entries) {
    final key = entry.key;
    final patchVal = entry.value;
    if (patchVal == null) {
      out.remove(key);
      continue;
    }
    final existing = out[key];
    if (patchVal is Map<Object?, Object?> &&
        existing is Map<Object?, Object?>) {
      final existingMap = <String, Object?>{
        for (final e in existing.entries) e.key as String: e.value,
      };
      final patchMap = <String, Object?>{
        for (final e in patchVal.entries) e.key as String: e.value,
      };
      out[key] = _mergeRfc7396Recursive(existingMap, patchMap);
    } else {
      out[key] = _deepCloneAndValidateNoFloat(patchVal);
    }
  }
  return out;
}

/// Security warnings derived from comparing an L3 action's displayed target
/// against its ASCII Punycode canonical target.
class L3TargetWarnings {
  const L3TargetWarnings({
    required this.hasPunycode,
    required this.hasDisplayMismatch,
    required this.hasNonAscii,
  });

  final bool hasPunycode;
  final bool hasDisplayMismatch;
  final bool hasNonAscii;

  bool get hasAnyWarning => hasPunycode || hasDisplayMismatch || hasNonAscii;
}

/// Domain-separated L3 signing payloads, verification helpers, RFC 7396 patch
/// merge, and target spoofing detectors.
abstract final class L3Crypto {
  static const String tagApproval = 'nuka-l3-approval-v1';
  static const String tagInquiry = 'nuka-l3-inquiry-v1';
  static const String tagReconcile = 'nuka-l3-reconcile-v1';

  /// Parses [raw] JSON while rejecting floating-point tokens/values,
  /// duplicate object keys, unsafe integers, and excessive nesting.
  static Object? decodeStrictNoFloatJson(String raw) {
    return _StrictNoFloatJsonParser(raw).parse();
  }

  /// Validates that [raw] is a strict JSON object with zero floating-point
  /// tokens and zero duplicate keys.
  static Map<String, Object?> decodeStrictNoFloatJsonObject(String raw) {
    final decoded = decodeStrictNoFloatJson(raw);
    if (decoded is! Map<String, Object?>) {
      throw const FormatException('Expected a JSON object');
    }
    return decoded;
  }

  /// Computes lowercase hex `SHA-256(RFC8785_JCS(value))`, rejecting floats.
  static String computeCanonicalSha256Hex(Object? value) {
    final canonical = JcsCanonicalizer.canonicalize(value);
    return NukaSha256.digestHex(Uint8List.fromList(utf8.encode(canonical)));
  }

  /// Serializes [value] into canonical RFC 8785 JCS UTF-8 bytes, rejecting floats.
  static Uint8List buildRawCanonicalJsonBytes(Object? value) {
    final canonical = JcsCanonicalizer.canonicalize(value);
    return Uint8List.fromList(utf8.encode(canonical));
  }

  /// Verifies that `SHA-256(RFC8785_JCS(decodeNoFloat(canonicalArgsJson)))`
  /// equals [expectedSha256Hex] in constant time.
  static bool verifyOriginalCanonicalArgsSha256(
    String canonicalArgsJson,
    String expectedSha256Hex,
  ) {
    if (!_hex64Pattern.hasMatch(expectedSha256Hex)) {
      return false;
    }
    try {
      final decoded = decodeStrictNoFloatJson(canonicalArgsJson);
      final actualHex = computeCanonicalSha256Hex(decoded);
      return _constantTimeEqualsAscii(
        actualHex,
        expectedSha256Hex.toLowerCase(),
      );
    } on FormatException {
      return false;
    }
  }

  /// Applies RFC 7396 JSON Merge Patch without mutating [original] or [patch],
  /// rejecting floating-point values anywhere in either structure.
  static Map<String, Object?> mergeRfc7396(
    Map<String, Object?> original,
    Map<String, Object?> patch,
  ) {
    final safeOriginal = _deepCloneAndValidateNoFloat(original)
        as Map<String, Object?>;
    final safePatch = _deepCloneAndValidateNoFloat(patch)
        as Map<String, Object?>;
    return _mergeRfc7396Recursive(safeOriginal, safePatch);
  }

  /// Builds canonical RFC 8785 JCS UTF-8 bytes for `nuka-l3-approval-v1\0`.
  static Uint8List buildApprovalSigningPayload({
    required String tenantId,
    required String actionId,
    required String deviceId,
    required String decision,
    required String toolName,
    required String dataClassification,
    required String targetAsciiPunycode,
    required String originalCanonicalArgsSha256,
    required String effectiveCanonicalArgsSha256,
    required String challengeNonce,
    required Map<String, Object?>? editedPayload,
    required String expiresAt,
    required int clientTimestamp,
  }) {
    final canonical = JcsCanonicalizer.canonicalize(<String, Object?>{
      'v': 1,
      'tenant_id': tenantId,
      'action_id': actionId,
      'device_id': deviceId,
      'decision': decision,
      'tool_name': toolName,
      'data_classification': dataClassification,
      'target_ascii_punycode': targetAsciiPunycode,
      'original_canonical_args_sha256': originalCanonicalArgsSha256,
      'effective_canonical_args_sha256': effectiveCanonicalArgsSha256,
      'challenge_nonce': challengeNonce,
      'edited_payload': editedPayload,
      'expires_at': expiresAt,
      'client_timestamp': clientTimestamp,
    });
    return Uint8List.fromList(utf8.encode(canonical));
  }

  /// Signs an L3 approval (`APPROVE`, `APPROVE_EDITED`, or `REJECT`) using
  /// `nuka-l3-approval-v1\0` and returns base64 canonical ES256 DER low-S.
  static Future<String> signApproval({
    required NukaHardwareSigner signer,
    required String tenantId,
    required String actionId,
    required String deviceId,
    required String decision,
    required String toolName,
    required String dataClassification,
    required String targetAsciiPunycode,
    required String originalCanonicalArgsSha256,
    required String effectiveCanonicalArgsSha256,
    required String challengeNonce,
    required Map<String, Object?>? editedPayload,
    required String expiresAt,
    required int clientTimestamp,
  }) async {
    final payload = buildApprovalSigningPayload(
      tenantId: tenantId,
      actionId: actionId,
      deviceId: deviceId,
      decision: decision,
      toolName: toolName,
      dataClassification: dataClassification,
      targetAsciiPunycode: targetAsciiPunycode,
      originalCanonicalArgsSha256: originalCanonicalArgsSha256,
      effectiveCanonicalArgsSha256: effectiveCanonicalArgsSha256,
      challengeNonce: challengeNonce,
      editedPayload: editedPayload,
      expiresAt: expiresAt,
      clientTimestamp: clientTimestamp,
    );
    final digest = _domainDigest(tagApproval, payload);
    final sigDer = await signer.signDigestDerLowS(digest);
    return base64Encode(sigDer);
  }

  /// Builds canonical RFC 8785 JCS UTF-8 bytes for `nuka-l3-inquiry-v1\0`.
  static Uint8List buildInquirySigningPayload({
    required String tenantId,
    required String actionId,
    required String deviceId,
    required String inquiryResponse,
    required String challengeNonce,
    required int clientTimestamp,
  }) {
    final canonical = JcsCanonicalizer.canonicalize(<String, Object?>{
      'v': 1,
      'tenant_id': tenantId,
      'action_id': actionId,
      'device_id': deviceId,
      'inquiry_response': inquiryResponse,
      'challenge_nonce': challengeNonce,
      'client_timestamp': clientTimestamp,
    });
    return Uint8List.fromList(utf8.encode(canonical));
  }

  /// Signs an L3 inquiry response (`WAITING_DATA -> PENDING_REVIEW`) using
  /// `nuka-l3-inquiry-v1\0` and returns base64 canonical ES256 DER low-S.
  static Future<String> signInquiry({
    required NukaHardwareSigner signer,
    required String tenantId,
    required String actionId,
    required String deviceId,
    required String inquiryResponse,
    required String challengeNonce,
    required int clientTimestamp,
  }) async {
    final payload = buildInquirySigningPayload(
      tenantId: tenantId,
      actionId: actionId,
      deviceId: deviceId,
      inquiryResponse: inquiryResponse,
      challengeNonce: challengeNonce,
      clientTimestamp: clientTimestamp,
    );
    final digest = _domainDigest(tagInquiry, payload);
    final sigDer = await signer.signDigestDerLowS(digest);
    return base64Encode(sigDer);
  }

  /// Builds canonical RFC 8785 JCS UTF-8 bytes for `nuka-l3-reconcile-v1\0`.
  static Uint8List buildReconcileSigningPayload({
    required String tenantId,
    required String actionId,
    required String deviceId,
    required String executionLeaseId,
    required String externalIdempotencyKey,
    required String reconciledOutcome,
    required String? evidenceNote0Pii,
    required int clientTimestamp,
  }) {
    final canonical = JcsCanonicalizer.canonicalize(<String, Object?>{
      'v': 1,
      'tenant_id': tenantId,
      'action_id': actionId,
      'device_id': deviceId,
      'execution_lease_id': executionLeaseId,
      'external_idempotency_key': externalIdempotencyKey,
      'reconciled_outcome': reconciledOutcome,
      'evidence_note_0pii': evidenceNote0Pii,
      'client_timestamp': clientTimestamp,
    });
    return Uint8List.fromList(utf8.encode(canonical));
  }

  /// Signs reconciliation of `UNKNOWN_EXTERNAL_OUTCOME` using
  /// `nuka-l3-reconcile-v1\0` and returns base64 canonical ES256 DER low-S.
  static Future<String> signReconcile({
    required NukaHardwareSigner signer,
    required String tenantId,
    required String actionId,
    required String deviceId,
    required String executionLeaseId,
    required String externalIdempotencyKey,
    required String reconciledOutcome,
    required String? evidenceNote0Pii,
    required int clientTimestamp,
  }) async {
    final payload = buildReconcileSigningPayload(
      tenantId: tenantId,
      actionId: actionId,
      deviceId: deviceId,
      executionLeaseId: executionLeaseId,
      externalIdempotencyKey: externalIdempotencyKey,
      reconciledOutcome: reconciledOutcome,
      evidenceNote0Pii: evidenceNote0Pii,
      clientTimestamp: clientTimestamp,
    );
    final digest = _domainDigest(tagReconcile, payload);
    final sigDer = await signer.signDigestDerLowS(digest);
    return base64Encode(sigDer);
  }

  /// Detects Punycode (`xn--` in either display or ASCII target), non-ASCII
  /// characters, and display/ASCII target mismatches to surface always-visible
  /// anti-spoofing warnings.
  static L3TargetWarnings detectTargetWarnings(
    String targetDisplay,
    String targetAsciiPunycode,
  ) {
    final hasPunycode = targetDisplay.toLowerCase().contains('xn--') ||
        targetAsciiPunycode.toLowerCase().contains('xn--');
    final hasNonAscii = _containsNonAscii(targetDisplay) ||
        _containsNonAscii(targetAsciiPunycode);
    final hasDisplayMismatch =
        targetDisplay.trim().toLowerCase() !=
        targetAsciiPunycode.trim().toLowerCase();
    return L3TargetWarnings(
      hasPunycode: hasPunycode,
      hasDisplayMismatch: hasDisplayMismatch,
      hasNonAscii: hasNonAscii,
    );
  }

  static bool _containsNonAscii(String value) {
    for (var i = 0; i < value.length; i++) {
      if (value.codeUnitAt(i) > 0x7F) {
        return true;
      }
    }
    return false;
  }

  /// Validates that [wakeId] is strictly an opaque `wk_*` identifier and never
  /// carries internal action table prefixes (`act_vlt_*`, `act_eph_*`).
  static bool isValidOpaqueWakeId(String wakeId) {
    if (wakeId.isEmpty) {
      return false;
    }
    if (wakeId.contains('act_vlt_') || wakeId.contains('act_eph_')) {
      return false;
    }
    return _opaqueWakeIdPattern.hasMatch(wakeId);
  }
}

/// Deduplicates and rate-limits blind push wake notifications using an injected
/// deterministic clock, bounded memory (`maxEntries`), and backward clock-jump
/// replay protection.
class WakeDeduplicator {
  WakeDeduplicator({
    this.dedupWindow = const Duration(seconds: 30),
    this.maxPerMinute = 10,
    this.maxEntries = 2048,
    DateTime Function()? clock,
  }) : _clock = clock ?? (() => DateTime.now().toUtc());

  final Duration dedupWindow;
  final int maxPerMinute;
  final int maxEntries;
  final DateTime Function() _clock;

  final Map<String, DateTime> _seenWakeIds = <String, DateTime>{};
  final List<DateTime> _acceptedAt = <DateTime>[];

  /// Returns `true` iff [wakeId] is a valid opaque `wk_*` identifier, has not
  /// been seen within [dedupWindow], and does not exceed [maxPerMinute].
  bool shouldAcceptWake({required String wakeId, String? eventClass}) {
    if (!L3Crypto.isValidOpaqueWakeId(wakeId)) {
      return false;
    }

    final now = _clock().toUtc();
    // Guard against backward clock jumps: only evict entries strictly older
    // than dedupWindow / 60s relative to `now` (never evict future timestamps).
    _seenWakeIds.removeWhere(
      (_, seenAt) => !now.isBefore(seenAt) && now.difference(seenAt) >= dedupWindow,
    );
    _acceptedAt.removeWhere(
      (acceptedTime) =>
          !now.isBefore(acceptedTime) &&
          now.difference(acceptedTime) >= const Duration(seconds: 60),
    );

    if (_seenWakeIds.containsKey(wakeId)) {
      return false;
    }
    if (_acceptedAt.length >= maxPerMinute) {
      return false;
    }

    // Enforce bounded memory by evicting the oldest entry if still at capacity.
    while (maxEntries > 0 && _seenWakeIds.length >= maxEntries) {
      _seenWakeIds.remove(_seenWakeIds.keys.first);
    }

    _seenWakeIds[wakeId] = now;
    _acceptedAt.add(now);
    return true;
  }
}
