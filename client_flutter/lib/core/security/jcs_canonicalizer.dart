// Pure-Dart RFC 8785 JSON Canonicalization Scheme (JCS) canonicalizer.
// Strictly forbids floating-point numbers (doubles, NaN, Infinity) and
// integers outside the IEEE-754 safe range +/-(2^53 - 1).

abstract final class JcsCanonicalizer {
  /// Maximum IEEE-754 exact integer magnitude: 2^53 - 1.
  static const int maxSafeInt = 9007199254740991;

  /// Minimum IEEE-754 exact integer magnitude: -(2^53 - 1).
  static const int minSafeInt = -9007199254740991;

  /// Serializes [value] into RFC 8785 canonical JSON with strict zero-float
  /// enforcement and UTF-16 code-unit object key sorting.
  static String canonicalize(Object? value) {
    final buffer = StringBuffer();
    _writeValue(value, buffer);
    return buffer.toString();
  }

  static void _writeValue(Object? value, StringBuffer buffer) {
    if (value == null) {
      buffer.write('null');
      return;
    }
    if (value is bool) {
      buffer.write(value ? 'true' : 'false');
      return;
    }
    if (value is double) {
      throw FormatException(
        'JCS zero-float invariant violated: floating-point value rejected ($value)',
      );
    }
    if (value is int) {
      if (value < minSafeInt || value > maxSafeInt) {
        throw FormatException(
          'JCS integer out of IEEE-754 safe range +/-(2^53 - 1): $value',
        );
      }
      buffer.write(value.toString());
      return;
    }
    if (value is String) {
      _writeString(value, buffer);
      return;
    }
    if (value is List<Object?>) {
      buffer.write('[');
      for (var i = 0; i < value.length; i++) {
        if (i > 0) {
          buffer.write(',');
        }
        _writeValue(value[i], buffer);
      }
      buffer.write(']');
      return;
    }
    if (value is Map<Object?, Object?>) {
      final entries = <String, Object?>{};
      for (final entry in value.entries) {
        final key = entry.key;
        if (key is! String) {
          throw FormatException(
            'JCS object keys must be Strings, got ${key.runtimeType}',
          );
        }
        entries[key] = entry.value;
      }
      final sortedKeys = entries.keys.toList(growable: false)
        ..sort(_compareUtf16CodeUnits);
      buffer.write('{');
      for (var i = 0; i < sortedKeys.length; i++) {
        if (i > 0) {
          buffer.write(',');
        }
        final key = sortedKeys[i];
        _writeString(key, buffer);
        buffer.write(':');
        _writeValue(entries[key], buffer);
      }
      buffer.write('}');
      return;
    }
    throw FormatException(
      'JCS unsupported value type: ${value.runtimeType}',
    );
  }

  /// Compares two strings strictly by UTF-16 code units (RFC 8785 §3.2.3).
  static int _compareUtf16CodeUnits(String a, String b) {
    final len = a.length < b.length ? a.length : b.length;
    for (var i = 0; i < len; i++) {
      final cuA = a.codeUnitAt(i);
      final cuB = b.codeUnitAt(i);
      if (cuA != cuB) {
        return cuA - cuB;
      }
    }
    return a.length - b.length;
  }

  static void _writeString(String value, StringBuffer buffer) {
    buffer.write('"');
    for (var i = 0; i < value.length; i++) {
      final cu = value.codeUnitAt(i);
      switch (cu) {
        case 0x22: // '"'
          buffer.write(r'\"');
        case 0x5C: // '\'
          buffer.write(r'\\');
        case 0x08: // backspace
          buffer.write(r'\b');
        case 0x0C: // form feed
          buffer.write(r'\f');
        case 0x0A: // line feed
          buffer.write(r'\n');
        case 0x0D: // carriage return
          buffer.write(r'\r');
        case 0x09: // tab
          buffer.write(r'\t');
        default:
          if (cu < 0x20) {
            buffer.write(r'\u');
            buffer.write(cu.toRadixString(16).padLeft(4, '0'));
          } else {
            buffer.writeCharCode(cu);
          }
      }
    }
    buffer.write('"');
  }
}
