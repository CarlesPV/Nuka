// Pure-Dart FIPS 180-4 SHA-256 implementation with zero external dependencies.
// Initial hash values (H0..H7) and round constants (K0..K63) are derived
// programmatically using exact BigInt integer square/cube roots over the first
// 64 prime numbers (zero floating-point error).
import 'dart:convert';
import 'dart:typed_data';

abstract final class NukaSha256 {
  static const int _mask32 = 0xFFFFFFFF;
  static final List<int> _first64Primes = _generateFirstPrimes(64);
  static final Uint32List _initialState = _computeInitialState();
  static final Uint32List _roundConstants = _computeRoundConstants();

  static List<int> _generateFirstPrimes(int count) {
    final primes = <int>[];
    var candidate = 2;
    while (primes.length < count) {
      var isPrime = true;
      for (final p in primes) {
        if (p * p > candidate) {
          break;
        }
        if (candidate % p == 0) {
          isPrime = false;
          break;
        }
      }
      if (isPrime) {
        primes.add(candidate);
      }
      candidate++;
    }
    return primes;
  }

  /// Exact integer floor square root using Newton's method on BigInt.
  static BigInt _isqrt(BigInt n) {
    if (n <= BigInt.zero) {
      return BigInt.zero;
    }
    var x = BigInt.one << ((n.bitLength + 1) >> 1);
    while (true) {
      final y = (x + (n ~/ x)) >> 1;
      if (y >= x) {
        return x;
      }
      x = y;
    }
  }

  /// Exact integer floor cube root using Newton's method on BigInt.
  static BigInt _icbrt(BigInt n) {
    if (n <= BigInt.zero) {
      return BigInt.zero;
    }
    var x = BigInt.one << ((n.bitLength + 2) ~/ 3);
    while (true) {
      final twoX = x << 1;
      final y = (twoX + (n ~/ (x * x))) ~/ BigInt.from(3);
      if (y >= x) {
        return x;
      }
      x = y;
    }
  }

  static Uint32List _computeInitialState() {
    final state = Uint32List(8);
    final mask = BigInt.from(_mask32);
    for (var i = 0; i < 8; i++) {
      final scaled = BigInt.from(_first64Primes[i]) << 64;
      state[i] = (_isqrt(scaled) & mask).toInt();
    }
    return state;
  }

  static Uint32List _computeRoundConstants() {
    final constants = Uint32List(64);
    final mask = BigInt.from(_mask32);
    for (var i = 0; i < 64; i++) {
      final scaled = BigInt.from(_first64Primes[i]) << 96;
      constants[i] = (_icbrt(scaled) & mask).toInt();
    }
    return constants;
  }

  static int _rotr(int x, int n) {
    final v = x & _mask32;
    return ((v >> n) | (v << (32 - n))) & _mask32;
  }

  /// Computes the 32-byte SHA-256 digest of [data].
  static Uint8List digest(Uint8List data) {
    final originalLength = data.length;
    final rem = (originalLength + 9) % 64;
    final padZeros = rem == 0 ? 0 : 64 - rem;
    final totalLength = originalLength + 1 + padZeros + 8;

    final padded = Uint8List(totalLength);
    padded.setRange(0, originalLength, data);
    padded[originalLength] = 0x80;

    final bitLen = BigInt.from(originalLength) * BigInt.from(8);
    final byteMask = BigInt.from(0xFF);
    for (var i = 0; i < 8; i++) {
      padded[totalLength - 1 - i] = ((bitLen >> (i * 8)) & byteMask).toInt();
    }

    var h0 = _initialState[0];
    var h1 = _initialState[1];
    var h2 = _initialState[2];
    var h3 = _initialState[3];
    var h4 = _initialState[4];
    var h5 = _initialState[5];
    var h6 = _initialState[6];
    var h7 = _initialState[7];

    final w = Uint32List(64);
    final view = ByteData.sublistView(padded);

    for (var offset = 0; offset < totalLength; offset += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = view.getUint32(offset + (i * 4), Endian.big);
      }
      for (var i = 16; i < 64; i++) {
        final w15 = w[i - 15];
        final w2 = w[i - 2];
        final s0 = _rotr(w15, 7) ^ _rotr(w15, 18) ^ (w15 >> 3);
        final s1 = _rotr(w2, 17) ^ _rotr(w2, 19) ^ (w2 >> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _mask32;
      }

      var a = h0;
      var b = h1;
      var c = h2;
      var d = h3;
      var e = h4;
      var f = h5;
      var g = h6;
      var h = h7;

      for (var i = 0; i < 64; i++) {
        final bigS1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25);
        final ch = (e & f) ^ ((~e & _mask32) & g);
        final temp1 = (h + bigS1 + ch + _roundConstants[i] + w[i]) & _mask32;
        final bigS0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22);
        final maj = (a & b) ^ (a & c) ^ (b & c);
        final temp2 = (bigS0 + maj) & _mask32;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) & _mask32;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) & _mask32;
      }

      h0 = (h0 + a) & _mask32;
      h1 = (h1 + b) & _mask32;
      h2 = (h2 + c) & _mask32;
      h3 = (h3 + d) & _mask32;
      h4 = (h4 + e) & _mask32;
      h5 = (h5 + f) & _mask32;
      h6 = (h6 + g) & _mask32;
      h7 = (h7 + h) & _mask32;
    }

    final out = Uint8List(32);
    final outView = ByteData.sublistView(out);
    outView.setUint32(0, h0, Endian.big);
    outView.setUint32(4, h1, Endian.big);
    outView.setUint32(8, h2, Endian.big);
    outView.setUint32(12, h3, Endian.big);
    outView.setUint32(16, h4, Endian.big);
    outView.setUint32(20, h5, Endian.big);
    outView.setUint32(24, h6, Endian.big);
    outView.setUint32(28, h7, Endian.big);
    return out;
  }

  /// Returns the lowercase 64-character hexadecimal SHA-256 digest of [data].
  static String digestHex(Uint8List data) {
    final hash = digest(data);
    final buffer = StringBuffer();
    for (final byte in hash) {
      buffer.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return buffer.toString();
  }

  /// Returns the standard Base64-encoded SHA-256 digest of [data].
  static String digestBase64(Uint8List data) => base64Encode(digest(data));
}
