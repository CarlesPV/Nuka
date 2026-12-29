import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/core/markdown/safe_markdown.dart';
import 'package:nuka_client/core/security/session_config.dart';
import 'package:nuka_client/core/security/sha256.dart';
import 'package:nuka_client/core/security/spki_pinning.dart';

/// Encodes a DER TLV element with definite short or long form length.
Uint8List _derTlv(int tag, List<int> content) {
  final len = content.length;
  final out = BytesBuilder(copy: false);
  out.addByte(tag);
  if (len < 0x80) {
    out.addByte(len);
  } else if (len <= 0xFF) {
    out.addByte(0x81);
    out.addByte(len);
  } else {
    out.addByte(0x82);
    out.addByte((len >> 8) & 0xFF);
    out.addByte(len & 0xFF);
  }
  out.add(content);
  return out.toBytes();
}

/// Builds a minimal structurally valid DER X.509 v3 certificate containing
/// the exact provided [spkiBytes] TLV as its SubjectPublicKeyInfo field.
({Uint8List certDer, Uint8List spkiDer}) _buildMinimalX509V3Cert() {
  // Minimal fake SubjectPublicKeyInfo TLV:
  // SEQUENCE { SEQUENCE { OID 1.2.840.10045.2.1 }, BIT STRING { 0x00, 0x04, ... } }
  final algOid = _derTlv(0x06, <int>[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
  final algId = _derTlv(0x30, algOid);
  final keyBytes = <int>[0x00, 0x04, ...List<int>.generate(64, (i) => i + 1)];
  final pubKeyBitString = _derTlv(0x03, keyBytes);
  final spkiDer = _derTlv(0x30, <int>[...algId, ...pubKeyBitString]);

  // TBS fields (RFC 5280 §4.1):
  // [0] EXPLICIT version (v3 = 2)
  final version = _derTlv(0xA0, _derTlv(0x02, <int>[0x02]));
  // serialNumber
  final serial = _derTlv(0x02, <int>[0x01]);
  // signature AlgorithmIdentifier
  final sigAlg = _derTlv(0x30, _derTlv(0x06, <int>[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]));
  // issuer Name (empty SEQUENCE)
  final issuer = _derTlv(0x30, const <int>[]);
  // validity SEQUENCE { UTCTime, UTCTime }
  final notBefore = _derTlv(0x17, utf8.encode('260101000000Z'));
  final notAfter = _derTlv(0x17, utf8.encode('360101000000Z'));
  final validity = _derTlv(0x30, <int>[...notBefore, ...notAfter]);
  // subject Name (empty SEQUENCE)
  final subject = _derTlv(0x30, const <int>[]);

  final tbsCert = _derTlv(0x30, <int>[
    ...version,
    ...serial,
    ...sigAlg,
    ...issuer,
    ...validity,
    ...subject,
    ...spkiDer,
  ]);
  final certSigAlg = _derTlv(0x30, _derTlv(0x06, <int>[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]));
  final certSigValue = _derTlv(0x03, <int>[0x00, 0x01, 0x02, 0x03]);
  final certDer = _derTlv(0x30, <int>[...tbsCert, ...certSigAlg, ...certSigValue]);

  return (certDer: certDer, spkiDer: spkiDer);
}

void main() {
  group('NukaSha256 (FIPS 180-4 vectors)', () {
    test('matches standard NIST SHA-256 test vectors', () {
      expect(
        NukaSha256.digestHex(Uint8List(0)),
        equals('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
      );
      expect(
        NukaSha256.digestHex(Uint8List.fromList(utf8.encode('abc'))),
        equals('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'),
      );
      expect(
        NukaSha256.digestHex(
          Uint8List.fromList(
            utf8.encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
          ),
        ),
        equals('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'),
      );
      final thousandAs = Uint8List.fromList(List<int>.filled(1000, 0x61));
      expect(
        NukaSha256.digestHex(thousandAs),
        equals('41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3'),
      );
    });
  });

  group('SPKI extraction and pinning', () {
    test('extractSpkiDerFromX509Der extracts exact SubjectPublicKeyInfo TLV', () {
      final fixture = _buildMinimalX509V3Cert();
      final extracted = extractSpkiDerFromX509Der(fixture.certDer);
      expect(extracted, equals(fixture.spkiDer));
    });

    test('SpkiPinVerifier accepts primary/backup match and fails closed on mismatch or bad DER', () {
      final fixture = _buildMinimalX509V3Cert();
      final realHash = NukaSha256.digestHex(fixture.spkiDer);
      final otherHash = '0' * 64;
      final thirdHash = 'f' * 64;

      final primaryVerifier = SpkiPinVerifier(
        SpkiPinConfig(primarySha256Hex: realHash, backupSha256Hex: otherHash),
      );
      expect(primaryVerifier.verifyCertificateDer(fixture.certDer), isTrue);

      final backupVerifier = SpkiPinVerifier(
        SpkiPinConfig(primarySha256Hex: otherHash, backupSha256Hex: realHash),
      );
      expect(backupVerifier.verifyCertificateDer(fixture.certDer), isTrue);

      final mismatchVerifier = SpkiPinVerifier(
        SpkiPinConfig(primarySha256Hex: otherHash, backupSha256Hex: thirdHash),
      );
      expect(mismatchVerifier.verifyCertificateDer(fixture.certDer), isFalse);

      // Truncated / corrupted DER must fail closed (false or FormatException).
      final truncated = fixture.certDer.sublist(0, 12);
      expect(primaryVerifier.verifyCertificateDer(truncated), isFalse);
      expect(
        () => extractSpkiDerFromX509Der(truncated),
        throwsFormatException,
      );
      expect(primaryVerifier.verifyCertificateDer(Uint8List(0)), isFalse);
      expect(
        () => extractSpkiDerFromX509Der(Uint8List.fromList(<int>[0xFF, 0x05, 0x01])),
        throwsFormatException,
      );
    });

    test('SpkiPinConfig rejects invalid SHA-256 hex pin lengths and characters', () {
      expect(
        () => SpkiPinConfig(primarySha256Hex: 'abcd'),
        throwsFormatException,
      );
      expect(
        () => SpkiPinConfig(primarySha256Hex: 'z' * 64),
        throwsFormatException,
      );
      expect(
        () => SpkiPinConfig(
          primarySha256Hex: 'a' * 64,
          backupSha256Hex: '1234',
        ),
        throwsFormatException,
      );
    });
  });

  group('NukaSessionConfig', () {
    test('toString never leaks bearerToken', () {
      const secret = 'v4.public.super-secret-token-value-12345';
      final config = NukaSessionConfig(
        baseUri: Uri.parse('http://127.0.0.1:8080'),
        bearerToken: secret,
      );
      final rendered = config.toString();
      expect(rendered, isNot(contains(secret)));
      expect(rendered, isNot(contains('super-secret-token-value-12345')));
    });
  });

  group('Safe markdown and <think> stripping', () {
    test('stripThinkingBlocks removes closed, case-insensitive, multi, and unclosed blocks', () {
      expect(
        stripThinkingBlocks('<think>secret</think>Visible'),
        equals('Visible'),
      );
      expect(
        stripThinkingBlocks('<THINK attr="1">secret</THINK>Hello'),
        equals('Hello'),
      );
      expect(
        stripThinkingBlocks('A<think>one</think>B<think>two</think>C'),
        equals('ABC'),
      );
      // Fail-closed: unclosed <think> drops everything after the opening tag.
      expect(
        stripThinkingBlocks('Safe prefix <think>secret tail never shown'),
        equals('Safe prefix '),
      );
      expect(
        stripThinkingBlocks('Plain text without thinking tags.'),
        equals('Plain text without thinking tags.'),
      );
    });

    test('sanitizeMarkdownLinkUrl allows safe schemes only and blocks dangerous URLs', () {
      expect(
        sanitizeMarkdownLinkUrl('https://example.com/a?b=1'),
        equals('https://example.com/a?b=1'),
      );
      expect(
        sanitizeMarkdownLinkUrl('http://localhost:8080'),
        equals('http://localhost:8080'),
      );
      expect(
        sanitizeMarkdownLinkUrl('mailto:support@example.com'),
        equals('mailto:support@example.com'),
      );

      expect(sanitizeMarkdownLinkUrl('javascript:alert(1)'), isNull);
      expect(sanitizeMarkdownLinkUrl('JAVASCRIPT:alert(1)'), isNull);
      expect(sanitizeMarkdownLinkUrl('data:text/html,<script>alert(1)</script>'), isNull);
      expect(sanitizeMarkdownLinkUrl('file:///etc/passwd'), isNull);
      expect(sanitizeMarkdownLinkUrl('//evil.example/x'), isNull);
      expect(sanitizeMarkdownLinkUrl('vbscript:msgbox(1)'), isNull);
      expect(sanitizeMarkdownLinkUrl('https://example.com/\nheader'), isNull);
      expect(sanitizeMarkdownLinkUrl('https://example.com/\x00null'), isNull);
    });

    testWidgets('SafeMarkdownView renders formatted markdown, strips <think>, escapes HTML, drops bad links', (
      tester,
    ) async {
      const sample = '''
<think>internal chain of thought secret</think>
# Heading One

Paragraph with **bold**, *italic*, and `inline_code`.

```dart
final x = 1;
```

- bullet item
1. ordered item

> quoted line

Safe link: [docs](https://example.com/docs)
Bad links: [click](javascript:alert(1)) [x](data:text/html,hi) [y](file:///etc/passwd)
Raw HTML: <script>alert(1)</script> <img src=x onerror=alert(1)>
''';

      final blocks = parseSafeMarkdown(sample);
      expect(blocks, isNotEmpty);

      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: SafeMarkdownView(source: sample),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Must strip <think> completely.
      expect(find.textContaining('internal chain of thought secret'), findsNothing);

      // Must render core markdown elements.
      expect(find.textContaining('Heading One'), findsWidgets);
      expect(find.textContaining('bold'), findsWidgets);
      expect(find.textContaining('italic'), findsWidgets);
      expect(find.textContaining('inline_code'), findsWidgets);
      expect(find.textContaining('final x = 1;'), findsWidgets);
      expect(find.textContaining('bullet item'), findsWidgets);
      expect(find.textContaining('ordered item'), findsWidgets);
      expect(find.textContaining('quoted line'), findsWidgets);

      // Raw HTML is rendered as harmless literal escaped text.
      expect(find.textContaining('<script>alert(1)</script>'), findsWidgets);
      expect(find.textContaining('<img src=x onerror=alert(1)>'), findsWidgets);

      // Safe link keeps URL; dangerous schemes do NOT produce tappable handlers.
      final allInkWells = tester.widgetList<InkWell>(find.byType(InkWell)).toList();
      final allSemantics = tester.widgetList<Semantics>(find.byType(Semantics)).toList();
      final hasBadLinkAction = allSemantics.any((s) {
        final label = s.properties.label ?? '';
        return label.contains('javascript:') ||
            label.contains('data:text/html') ||
            label.contains('file:///');
      });
      expect(hasBadLinkAction, isFalse);

      // Safe link widget exists or clickable label exists; dangerous links are not GestureDetectors.
      expect(allInkWells.length, lessThanOrEqualTo(1));
      expect(tester.takeException(), isNull);
    });

    test('SEC-2B-03: strips nested, oversized-tag, and fullwidth <think> variants fail-closed', () {
      expect(
        stripThinkingBlocks('<think>outer <think>inner</think> SECRET</think>Visible'),
        equals('Visible'),
      );

      final longAttrs = 'a' * 600;
      final oversizedResult = stripThinkingBlocks('Safe <think a="$longAttrs">SECRET</think>tail');
      expect(oversizedResult, isNot(contains('SECRET')));
      expect(oversizedResult, equals('Safe '));

      const fullwidth =
          '\uFF1C\uFF54\uFF48\uFF49\uFF4E\uFF4B\uFF1Esecret\uFF1C/\uFF54\uFF48\uFF49\uFF4E\uFF4B\uFF1EVisible';
      expect(stripThinkingBlocks(fullwidth), equals('Visible'));
    });

    test('SEC-2B-04: rejects mailto params/multi, userinfo, bidi override, and C1 control chars', () {
      expect(sanitizeMarkdownLinkUrl('mailto:a@example.com?cc=evil@example.org'), isNull);
      expect(sanitizeMarkdownLinkUrl('mailto:a@example.com,b@example.net'), isNull);
      expect(sanitizeMarkdownLinkUrl('mailto:a@example.com%0d%0aBcc:x'), isNull);
      expect(sanitizeMarkdownLinkUrl('https://user@evil.example/'), isNull);
      expect(sanitizeMarkdownLinkUrl('https://example.com/\u202Etxt'), isNull);
      expect(sanitizeMarkdownLinkUrl('https://example.com/\u0085x'), isNull);
    });

    test('SEC-2B-07: adversarial repeated "[" input parses in linear time (< 500 ms)', () {
      final adversarial = '[' * 20000;
      final sw = Stopwatch()..start();
      final blocks = parseSafeMarkdown(adversarial);
      sw.stop();

      expect(blocks, isNotEmpty);
      expect(
        sw.elapsedMilliseconds,
        lessThan(500),
        reason: 'Expected linear O(N) parse, took ${sw.elapsedMilliseconds} ms',
      );
    });
  });
}
