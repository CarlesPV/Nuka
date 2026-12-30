import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/api/nuka_api_client.dart';
import 'package:nuka_client/core/api/nuka_api_repository.dart';
import 'package:nuka_client/core/security/jcs_canonicalizer.dart';
import 'package:nuka_client/core/security/pairing_crypto.dart';
import 'package:nuka_client/core/security/session_config.dart';
import 'package:nuka_client/core/security/sha256.dart';
import 'package:nuka_client/core/theme/nuka_theme.dart';
import 'package:nuka_client/features/system_audit/device_management_card.dart';
import 'package:nuka_client/features/system_audit/devices_controller.dart';
import 'package:nuka_client/l10n/app_localizations.dart';

// ---------------------------------------------------------------------------
// Independent byte-level test vector helpers mirroring Rust nuka-infra-common
// ---------------------------------------------------------------------------

final BigInt _p256OrderN = BigInt.parse(
  'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
  radix: 16,
);
final BigInt _p256HalfN = _p256OrderN >> 1;

Uint8List _bigIntToFixed32(BigInt value) {
  final out = Uint8List(32);
  var tmp = value;
  for (var i = 31; i >= 0; i--) {
    out[i] = (tmp & BigInt.from(0xFF)).toInt();
    tmp >>= 8;
  }
  return out;
}

Uint8List _u32Be(int value) {
  final bd = ByteData(4)..setUint32(0, value, Endian.big);
  return bd.buffer.asUint8List();
}

Uint8List _refLpEncode(List<int> bytes) {
  final out = BytesBuilder(copy: false);
  out.add(_u32Be(bytes.length));
  out.add(bytes);
  return out.toBytes();
}

Uint8List _refDomainDigest(String tagWithoutNul, List<int> body) {
  final out = BytesBuilder(copy: false);
  out.add(utf8.encode(tagWithoutNul));
  out.addByte(0x00);
  out.add(body);
  return NukaSha256.digest(out.toBytes());
}

Uint8List _refAttestPayload({
  required String tenantId,
  required String serverUrl,
  required int authEpoch,
  required String bootstrapToken,
}) {
  final out = BytesBuilder(copy: false);
  out.add(utf8.encode('nuka-attest-v1'));
  out.addByte(0x00);
  out.add(_refLpEncode(utf8.encode(tenantId)));
  out.add(_refLpEncode(utf8.encode(serverUrl)));
  out.add(_u32Be(authEpoch));
  out.add(_refLpEncode(utf8.encode(bootstrapToken)));
  return out.toBytes();
}

Uint8List _refPairPayload({
  required String tenantId,
  required String serverUrl,
  required int authEpoch,
  required String bootstrapToken,
  required Uint8List devicePubkeySpkiDer,
}) {
  final out = BytesBuilder(copy: false);
  out.add(utf8.encode('nuka-pair-v1'));
  out.addByte(0x00);
  out.add(_refLpEncode(utf8.encode(tenantId)));
  out.add(_refLpEncode(utf8.encode(serverUrl)));
  out.add(_u32Be(authEpoch));
  out.add(_refLpEncode(utf8.encode(bootstrapToken)));
  out.add(_refLpEncode(devicePubkeySpkiDer));
  return out.toBytes();
}

String _refDeriveSasCode6({
  required String tenantId,
  required String bootstrapToken,
  required String spkiSha256Primary,
  required Uint8List pasetoPubkey,
  required Uint8List auditPubkey,
  required Uint8List deviceSpkiDer,
}) {
  final body = BytesBuilder(copy: false);
  body.add(_refLpEncode(utf8.encode(tenantId)));
  body.add(_refLpEncode(utf8.encode(bootstrapToken)));
  body.add(_refLpEncode(utf8.encode(spkiSha256Primary)));
  body.add(_refLpEncode(pasetoPubkey));
  body.add(_refLpEncode(auditPubkey));
  body.add(_refLpEncode(deviceSpkiDer));
  final digest = _refDomainDigest('nuka-sas-v1', body.toBytes());
  final num = ByteData.sublistView(digest).getUint32(0, Endian.big) % 1000000;
  return num.toString().padLeft(6, '0');
}

Uint8List _refConfirmSasPayload({
  required String deviceId,
  required String bootstrapToken,
  required String sasCode6,
  required String serverConfirmOtp,
}) {
  final out = BytesBuilder(copy: false);
  out.add(utf8.encode('nuka-confirm-sas-v1'));
  out.addByte(0x00);
  out.add(_refLpEncode(utf8.encode(deviceId)));
  out.add(_refLpEncode(utf8.encode(bootstrapToken)));
  out.add(_refLpEncode(utf8.encode(sasCode6)));
  out.add(_refLpEncode(utf8.encode(serverConfirmOtp)));
  return out.toBytes();
}

Map<String, dynamic> _sampleQrJson({
  String spkiPrimary =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  String spkiBackup =
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  String bootstrapToken = 'bt_00000000000000000000000000000000',
  String pasetoPub = 'zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMw=',
  String auditPub = '3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d0=',
}) {
  return <String, dynamic>{
    'v': 1,
    'tenant_id': 'tnt_alpha',
    'server_url': 'https://nuka.local:8443',
    'spki_sha256_primary': spkiPrimary,
    'spki_sha256_backup': spkiBackup,
    'bootstrap_token': bootstrapToken,
    'server_ed25519_paseto_pubkey': pasetoPub,
    'server_ed25519_audit_pubkey': auditPub,
    'auth_epoch': 1,
    'audit_key_epoch': 1,
  };
}

Map<String, dynamic> _sampleDeviceSummaryJson({
  String deviceId = 'dev_01',
  String pairingState = 'ACTIVE',
  bool hostSpkiConfirmed = true,
  String? revokedAt,
}) {
  return <String, dynamic>{
    'device_id': deviceId,
    'user_id': 'usr_owner',
    'pairing_state': pairingState,
    'hardware_attestation_tier': 'TEE',
    'crl_verification_status': 'VERIFIED_OFFLINE_CRL',
    'host_spki_confirmed': hostSpkiConfirmed,
    'revoked_at': revokedAt,
  };
}

void _expectStrictDtoRoundTrip({
  required String name,
  required Map<String, dynamic> sample,
  required dynamic Function(Map<String, dynamic>) fromJson,
  required Map<String, dynamic> Function(dynamic) toJson,
  List<String> optionalKeys = const <String>[],
}) {
  final dto = fromJson(sample);
  final out = toJson(dto);
  expect(out, equals(sample), reason: '$name round-trip mismatch');

  if (sample.containsKey('v')) {
    expect(out['v'], equals(1));
    final badV = Map<String, dynamic>.from(sample)..['v'] = 2;
    expect(
      () => fromJson(badV),
      throwsFormatException,
      reason: '$name must reject v != 1',
    );
  }

  for (final key in sample.keys) {
    if (optionalKeys.contains(key)) {
      continue;
    }
    final missing = Map<String, dynamic>.from(sample)..remove(key);
    expect(
      () => fromJson(missing),
      throwsFormatException,
      reason: '$name must reject missing required field "$key"',
    );
  }

  final extra = Map<String, dynamic>.from(sample)..['unknown_field'] = 'nope';
  expect(
    () => fromJson(extra),
    throwsFormatException,
    reason: '$name must reject unknown fields',
  );
}

Map<String, dynamic> _loadOpenApiSchemas() {
  final parentPath = File('../contracts/openapi.v1.json');
  final localPath = File('contracts/openapi.v1.json');
  final file = parentPath.existsSync() ? parentPath : localPath;
  final spec = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
  return (spec['components'] as Map<String, dynamic>)['schemas']
      as Map<String, dynamic>;
}

Future<void> _pumpFrames(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

Widget _buildDeviceCardHost({
  required ProviderContainer container,
  required Locale locale,
  MediaQueryData? mediaQuery,
}) {
  final app = MaterialApp(
    theme: NukaTheme.light(),
    darkTheme: NukaTheme.dark(),
    locale: locale,
    supportedLocales: const <Locale>[Locale('es'), Locale('en')],
    localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
      AppLocalizations.delegate,
      GlobalMaterialLocalizations.delegate,
      GlobalWidgetsLocalizations.delegate,
      GlobalCupertinoLocalizations.delegate,
    ],
    home: const Scaffold(
      body: SingleChildScrollView(
        padding: EdgeInsets.all(16),
        child: DeviceManagementCard(),
      ),
    ),
  );
  final child = mediaQuery != null
      ? MediaQuery(data: mediaQuery, child: app)
      : app;
  return UncontrolledProviderScope(container: container, child: child);
}

void main() {
  // -------------------------------------------------------------------------
  // 1. RFC 8785 JCS Canonicalizer (0-float invariant)
  // -------------------------------------------------------------------------
  group('JcsCanonicalizer (RFC 8785, zero floats)', () {
    test('canonicalizes nested objects with UTF-16 code-unit key order, primitives, escaping, and arrays', () {
      final input = <String, Object?>{
        'b': 1,
        'a': <String, Object?>{
          '\uE000': true,
          '\uFFFF': false,
          '\u{1F600}': null,
          'Z': 0,
          'a': -42,
        },
        'arr': <Object?>[
          'line1\nline2\t"q"\\s\x08\x0C\x01',
          9007199254740991,
          -9007199254740991,
          <Object?>[],
          <String, Object?>{},
        ],
      };

      // RFC 8785 section 3.2.3 sorts keys by UTF-16 code units:
      // 'Z' (0x005A) < 'a' (0x0061) < U+1F600 (0xD83D 0xDE00) < U+E000 (0xE000) < U+FFFF (0xFFFF).
      final canonical = JcsCanonicalizer.canonicalize(input);
      expect(
        canonical,
        equals(
          '{"a":{"Z":0,"a":-42,"\u{1F600}":null,"\uE000":true,"\uFFFF":false},'
          '"arr":["line1\\nline2\\t\\"q\\"\\\\s\\b\\f\\u0001",'
          '9007199254740991,-9007199254740991,[],{}],"b":1}',
        ),
      );
    });

    test('strictly rejects doubles, NaN, and Infinity at root, nested object, and inside arrays', () {
      const badValues = <Object?>[
        1.5,
        1.0,
        double.nan,
        double.infinity,
        double.negativeInfinity,
        <String, Object?>{'amt': 1.5},
        <String, Object?>{
          'nested': <String, Object?>{'x': 1.0},
        },
        <Object?>[1, 2.5],
        <String, Object?>{
          'items': <Object?>[
            <String, Object?>{'bad': double.infinity},
          ],
        },
      ];

      for (final value in badValues) {
        expect(
          () => JcsCanonicalizer.canonicalize(value),
          throwsFormatException,
          reason: 'Expected FormatException for float value: $value',
        );
      }
    });

    test('rejects integers outside IEEE-754 safe range +/-(2^53 - 1)', () {
      expect(
        () => JcsCanonicalizer.canonicalize(9007199254740992),
        throwsFormatException,
      );
      expect(
        () => JcsCanonicalizer.canonicalize(-9007199254740992),
        throwsFormatException,
      );
      expect(
        () => JcsCanonicalizer.canonicalize(<String, Object?>{
          'ts': 9007199254740992,
        }),
        throwsFormatException,
      );
    });
  });

  // -------------------------------------------------------------------------
  // 2. PairingCrypto, DER low-S normalization, and SoftwareTestP256Signer
  // -------------------------------------------------------------------------
  group('PairingCrypto (byte-level vectors matching Rust nuka-infra-common)', () {
    test('lpEncode matches exact u32_be(len) || bytes vector', () {
      expect(
        PairingCrypto.lpEncode(Uint8List.fromList(utf8.encode('abc'))),
        equals(Uint8List.fromList(<int>[0, 0, 0, 3, 97, 98, 99])),
      );
      expect(
        PairingCrypto.lpEncode(Uint8List(0)),
        equals(Uint8List.fromList(<int>[0, 0, 0, 0])),
      );
    });

    test('buildAttestPayload, buildPairPayload, and buildConfirmSasPayload match Rust byte vectors', () {
      final spki = Uint8List.fromList(List<int>.generate(12, (i) => i + 1));

      expect(
        PairingCrypto.buildAttestPayload(
          tenantId: 'tnt_a',
          serverUrl: 'https://nuka.example',
          authEpoch: 7,
          bootstrapToken: 'tok_1',
        ),
        equals(
          _refAttestPayload(
            tenantId: 'tnt_a',
            serverUrl: 'https://nuka.example',
            authEpoch: 7,
            bootstrapToken: 'tok_1',
          ),
        ),
      );

      expect(
        PairingCrypto.buildPairPayload(
          tenantId: 'tnt_a',
          serverUrl: 'https://nuka.example',
          authEpoch: 7,
          bootstrapToken: 'tok_1',
          devicePubkeySpkiDer: spki,
        ),
        equals(
          _refPairPayload(
            tenantId: 'tnt_a',
            serverUrl: 'https://nuka.example',
            authEpoch: 7,
            bootstrapToken: 'tok_1',
            devicePubkeySpkiDer: spki,
          ),
        ),
      );

      expect(
        PairingCrypto.buildConfirmSasPayload(
          deviceId: 'dev_1',
          bootstrapToken: 'tok_1',
          sasCode6: '042199',
          serverConfirmOtp: '12345678',
        ),
        equals(
          _refConfirmSasPayload(
            deviceId: 'dev_1',
            bootstrapToken: 'tok_1',
            sasCode6: '042199',
            serverConfirmOtp: '12345678',
          ),
        ),
      );
    });

    test('deriveSasCode6 matches exact Rust vector, is 6 ASCII digits, and binds SPKI + audit pubkey', () {
      final pasetoPub = Uint8List.fromList(utf8.encode('p_pub'));
      final auditPub1 = Uint8List.fromList(utf8.encode('a_pub_1'));
      final auditPub2 = Uint8List.fromList(utf8.encode('a_pub_2'));
      final devSpki = Uint8List.fromList(utf8.encode('dev'));

      final sas1 = PairingCrypto.deriveSasCode6(
        tenantId: 'tnt_a',
        bootstrapToken: 'tok',
        spkiSha256Primary: 'spki_1',
        pasetoPubkey: pasetoPub,
        auditPubkey: auditPub1,
        deviceSpkiDer: devSpki,
      );
      final expectedSas1 = _refDeriveSasCode6(
        tenantId: 'tnt_a',
        bootstrapToken: 'tok',
        spkiSha256Primary: 'spki_1',
        pasetoPubkey: pasetoPub,
        auditPubkey: auditPub1,
        deviceSpkiDer: devSpki,
      );
      final sas1Repeat = PairingCrypto.deriveSasCode6(
        tenantId: 'tnt_a',
        bootstrapToken: 'tok',
        spkiSha256Primary: 'spki_1',
        pasetoPubkey: pasetoPub,
        auditPubkey: auditPub1,
        deviceSpkiDer: devSpki,
      );
      final sasDiffSpki = PairingCrypto.deriveSasCode6(
        tenantId: 'tnt_a',
        bootstrapToken: 'tok',
        spkiSha256Primary: 'spki_2',
        pasetoPubkey: pasetoPub,
        auditPubkey: auditPub1,
        deviceSpkiDer: devSpki,
      );
      final sasDiffAudit = PairingCrypto.deriveSasCode6(
        tenantId: 'tnt_a',
        bootstrapToken: 'tok',
        spkiSha256Primary: 'spki_1',
        pasetoPubkey: pasetoPub,
        auditPubkey: auditPub2,
        deviceSpkiDer: devSpki,
      );

      expect(sas1, equals(expectedSas1));
      expect(sas1Repeat, equals(sas1));
      expect(RegExp(r'^\d{6}$').hasMatch(sas1), isTrue);
      expect(sasDiffSpki, isNot(equals(sas1)));
      expect(sasDiffAudit, isNot(equals(sas1)));
    });

    test('buildRefreshPopDigest and buildRotateKeyDigest match domain-tagged JCS SHA-256 vectors', () {
      const refreshHash =
          '5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a';
      final refreshDigest = PairingCrypto.buildRefreshPopDigest(
        tenantId: 'tnt_a',
        deviceId: 'dev_1',
        sessionId: 'ses_1',
        refreshTokenSha256Hex: refreshHash,
        clientTimestamp: 1700000000,
      );
      final expectedRefreshCanonical = JcsCanonicalizer.canonicalize(
        <String, Object?>{
          'v': 1,
          'tenant_id': 'tnt_a',
          'device_id': 'dev_1',
          'session_id': 'ses_1',
          'refresh_token_sha256_hex': refreshHash,
          'client_timestamp': 1700000000,
        },
      );
      expect(
        refreshDigest,
        equals(
          _refDomainDigest(
            'nuka-refresh-pop-v1',
            utf8.encode(expectedRefreshCanonical),
          ),
        ),
      );

      const oldSpkiHash =
          '1111111111111111111111111111111111111111111111111111111111111111';
      const newSpkiHash =
          '2222222222222222222222222222222222222222222222222222222222222222';
      final rotateDigest = PairingCrypto.buildRotateKeyDigest(
        tenantId: 'tnt_a',
        deviceId: 'dev_1',
        oldPubkeySpkiSha256: oldSpkiHash,
        newPubkeySpkiSha256: newSpkiHash,
        clientTimestamp: 1798200000,
      );
      final expectedRotateCanonical = JcsCanonicalizer.canonicalize(
        <String, Object?>{
          'v': 1,
          'tenant_id': 'tnt_a',
          'device_id': 'dev_1',
          'old_pubkey_spki_sha256': oldSpkiHash,
          'new_pubkey_spki_sha256': newSpkiHash,
          'attestation_challenge_hex': '',
          'client_timestamp': 1798200000,
        },
      );
      expect(
        rotateDigest,
        equals(
          _refDomainDigest(
            'nuka-rotate-key-v1',
            utf8.encode(expectedRotateCanonical),
          ),
        ),
      );

      final rotateDigestWithChallenge = PairingCrypto.buildRotateKeyDigest(
        tenantId: 'tnt_a',
        deviceId: 'dev_1',
        oldPubkeySpkiSha256: oldSpkiHash,
        newPubkeySpkiSha256: newSpkiHash,
        attestationChallengeHex: 'deadbeef',
        clientTimestamp: 1798200000,
      );
      expect(rotateDigestWithChallenge, isNot(equals(rotateDigest)));
    });

    test('normalizeP1363ToDerLowS matches Rust n-1 vector, enforces low-S boundaries, and rejects invalid inputs', () {
      // Exact vector from core/nuka-infra-common/tests/step3_crypto_tdd.rs:
      // r = 1, s = n - 1 -> normalized low-S DER [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01].
      final nMinus1 = _bigIntToFixed32(_p256OrderN - BigInt.one);
      final p1363HighS = Uint8List(64)
        ..[31] = 1
        ..setRange(32, 64, nMinus1);
      final normalized = PairingCrypto.normalizeP1363ToDerLowS(p1363HighS);
      expect(
        normalized,
        equals(
          Uint8List.fromList(<int>[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
        ),
      );
      expect(PairingCrypto.isCanonicalDerLowS(normalized), isTrue);

      // Exact high-S DER rejected by isCanonicalDerLowS.
      final highSDer = Uint8List.fromList(<int>[
        0x30,
        0x25,
        0x02,
        0x01,
        0x01,
        0x02,
        0x20,
        ...nMinus1,
      ]);
      expect(PairingCrypto.isCanonicalDerLowS(highSDer), isFalse);

      // Non-canonical leading zero padding rejected.
      final paddedDer = Uint8List.fromList(
        <int>[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01],
      );
      expect(PairingCrypto.isCanonicalDerLowS(paddedDer), isFalse);

      // Trailing garbage rejected.
      final trailingDer = Uint8List.fromList(<int>[...normalized, 0x00]);
      expect(PairingCrypto.isCanonicalDerLowS(trailingDer), isFalse);

      // Boundary s == n/2 remains unchanged; s == n/2 + 1 normalizes to n/2.
      final p1363Half = Uint8List(64)
        ..[31] = 1
        ..setRange(32, 64, _bigIntToFixed32(_p256HalfN));
      final p1363HalfPlus1 = Uint8List(64)
        ..[31] = 1
        ..setRange(32, 64, _bigIntToFixed32(_p256HalfN + BigInt.one));
      final derHalf = PairingCrypto.normalizeP1363ToDerLowS(p1363Half);
      final derHalfPlus1 = PairingCrypto.normalizeP1363ToDerLowS(p1363HalfPlus1);
      expect(derHalfPlus1, equals(derHalf));
      expect(PairingCrypto.isCanonicalDerLowS(derHalf), isTrue);

      // Reject wrong length.
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(Uint8List(0)),
        throwsFormatException,
      );
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(Uint8List(63)),
        throwsFormatException,
      );
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(Uint8List(65)),
        throwsFormatException,
      );

      // Reject zero r or zero s.
      final zeroR = Uint8List(64)..[63] = 1;
      final zeroS = Uint8List(64)..[31] = 1;
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(zeroR),
        throwsFormatException,
      );
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(zeroS),
        throwsFormatException,
      );

      // Reject r >= n or s >= n.
      final nBytes = _bigIntToFixed32(_p256OrderN);
      final badR = Uint8List(64)
        ..setRange(0, 32, nBytes)
        ..[63] = 1;
      final badS = Uint8List(64)
        ..[31] = 1
        ..setRange(32, 64, nBytes);
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(badR),
        throwsFormatException,
      );
      expect(
        () => PairingCrypto.normalizeP1363ToDerLowS(badS),
        throwsFormatException,
      );
    });

    test('SoftwareTestP256Signer outputs 91-byte uncompressed SPKI DER and verifiable low-S DER signatures', () async {
      final seed = Uint8List.fromList(List<int>.generate(32, (i) => i + 0x11));
      final NukaHardwareSigner signer = SoftwareTestP256Signer.fromSeed(seed);
      final spki = await signer.getPublicKeySpkiDer();

      // Standard P-256 uncompressed SubjectPublicKeyInfo DER is exactly 91 bytes.
      expect(spki.length, equals(91));
      expect(
        spki.sublist(0, 27),
        equals(
          Uint8List.fromList(<int>[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
            0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01,
            0x07, 0x03, 0x42, 0x00, 0x04,
          ]),
        ),
      );

      for (var i = 0; i < 8; i++) {
        final digest = NukaSha256.digest(
          Uint8List.fromList(utf8.encode('es256-test-message-$i')),
        );
        final sig = await signer.signDigestDerLowS(digest);
        expect(PairingCrypto.isCanonicalDerLowS(sig), isTrue);
        expect(
          PairingCrypto.verifyEs256DerLowS(
            pubkeySpkiDer: spki,
            digest: digest,
            signatureDer: sig,
          ),
          isTrue,
        );

        final tamperedDigest = Uint8List.fromList(digest)..[0] ^= 0x01;
        expect(
          PairingCrypto.verifyEs256DerLowS(
            pubkeySpkiDer: spki,
            digest: tamperedDigest,
            signatureDer: sig,
          ),
          isFalse,
        );
      }

      // Wrong public key fails verification.
      final otherSeed = Uint8List.fromList(List<int>.filled(32, 0x22));
      final otherSigner = SoftwareTestP256Signer.fromSeed(otherSeed);
      final otherSpki = await otherSigner.getPublicKeySpkiDer();
      final digest = NukaSha256.digest(Uint8List.fromList(utf8.encode('msg')));
      final sig = await signer.signDigestDerLowS(digest);
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: otherSpki,
          digest: digest,
          signatureDer: sig,
        ),
        isFalse,
      );
    });

    test('SoftwareTestP256Signer.prepareKeyRotation derives distinct keypair and respects abort/commit', () async {
      final seed = Uint8List.fromList(List<int>.generate(32, (i) => i + 0x41));
      final signer = SoftwareTestP256Signer.fromSeed(seed);
      final initialSpki = await signer.getPublicKeySpkiDer();
      final digest = NukaSha256.digest(Uint8List.fromList(utf8.encode('rot')));

      // Abort must leave the active keypair unchanged and invalidate staged key.
      final aborted = await signer.prepareKeyRotation();
      expect(aborted.newPublicKeySpkiDer, isNot(equals(initialSpki)));
      final abortedInSig = await aborted.signWithIncomingKey(digest);
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: aborted.newPublicKeySpkiDer,
          digest: digest,
          signatureDer: abortedInSig,
        ),
        isTrue,
      );
      await aborted.abort();
      expect(await signer.getPublicKeySpkiDer(), equals(initialSpki));
      expect(() => aborted.signWithIncomingKey(digest), throwsStateError);
      expect(() => aborted.commit(), throwsStateError);

      // Commit replaces the active keypair with the staged incoming keypair.
      final staged = await signer.prepareKeyRotation();
      final newSpki = staged.newPublicKeySpkiDer;
      expect(newSpki, isNot(equals(initialSpki)));
      final outSig = await signer.signDigestDerLowS(digest);
      final inSig = await staged.signWithIncomingKey(digest);
      expect(outSig, isNot(equals(inSig)));
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: initialSpki,
          digest: digest,
          signatureDer: outSig,
        ),
        isTrue,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: newSpki,
          digest: digest,
          signatureDer: inSig,
        ),
        isTrue,
      );
      await staged.commit();
      expect(await signer.getPublicKeySpkiDer(), equals(newSpki));
      final postCommitSig = await signer.signDigestDerLowS(digest);
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: newSpki,
          digest: digest,
          signatureDer: postCommitSig,
        ),
        isTrue,
      );
    });
  });

  // -------------------------------------------------------------------------
  // 3. OpenAPI 3.1 Auth & Device DTOs + NukaSessionConfig redaction
  // -------------------------------------------------------------------------
  group('Auth & Device DTOs (strict v == 1 and unknown-field rejection)', () {
    late Map<String, dynamic> schemas;

    setUpAll(() {
      schemas = _loadOpenApiSchemas();
    });

    test('PairingQrPayloadDto parses v1 QR with optional expires_at, rejects unknown fields, and strictly forbids server_confirm_otp', () {
      final sample = _sampleQrJson();
      _expectStrictDtoRoundTrip(
        name: 'PairingQrPayloadDto',
        sample: sample,
        fromJson: PairingQrPayloadDto.fromJson,
        toJson: (d) => (d as PairingQrPayloadDto).toJson(),
      );

      final withExpiresAt = Map<String, dynamic>.from(sample)
        ..['expires_at'] = '2026-12-30T10:00:00Z';
      _expectStrictDtoRoundTrip(
        name: 'PairingQrPayloadDto (with expires_at)',
        sample: withExpiresAt,
        fromJson: PairingQrPayloadDto.fromJson,
        toJson: (d) => (d as PairingQrPayloadDto).toJson(),
        optionalKeys: const <String>['expires_at'],
      );
      expect(
        PairingQrPayloadDto.fromJson(withExpiresAt).expiresAt,
        equals('2026-12-30T10:00:00Z'),
      );

      // Security invariant: OTP must NEVER appear inside the QR payload.
      final withOtp = Map<String, dynamic>.from(sample)
        ..['server_confirm_otp'] = '12345678';
      expect(
        () => PairingQrPayloadDto.fromJson(withOtp),
        throwsFormatException,
      );
    });

    test('all auth/device DTOs enforce strict round-trip, v == 1, required fields, and zero extra fields', () {
      final refreshReq = <String, dynamic>{
        'v': 1,
        'device_id': 'dev_01',
        'refresh_token': 'rt_opaque_01',
        'client_timestamp': 1700000000,
        'client_signature_es256': 'MEUCIG==',
      };
      expect(schemas['AuthRefreshRequest'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'AuthRefreshRequestDto',
        sample: refreshReq,
        fromJson: AuthRefreshRequestDto.fromJson,
        toJson: (d) => (d as AuthRefreshRequestDto).toJson(),
      );

      final refreshResp = <String, dynamic>{
        'v': 1,
        'access_token_paseto': 'v4.public.access_01',
        'refresh_token': 'rt_opaque_02',
        'expires_in_secs': 900,
        'auth_epoch': 1,
      };
      expect(schemas['AuthRefreshResponse'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'AuthRefreshResponseDto',
        sample: refreshResp,
        fromJson: AuthRefreshResponseDto.fromJson,
        toJson: (d) => (d as AuthRefreshResponseDto).toJson(),
      );

      final pairReq = <String, dynamic>{
        'v': 1,
        'bootstrap_token': 'bt_01',
        'device_pubkey_spki_b64': 'MFkw',
        'attestation_chain_b64': <String>['MIIB'],
        'pop_signature_es256': 'MEUC',
        'device_label': 'Pixel 8',
        'server_url': 'https://nuka.local:8443',
      };
      expect(schemas['DevicePairRequest'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'DevicePairRequestDto',
        sample: pairReq,
        fromJson: DevicePairRequestDto.fromJson,
        toJson: (d) => (d as DevicePairRequestDto).toJson(),
        optionalKeys: const <String>['server_url'],
      );

      final confirmReq = <String, dynamic>{
        'v': 1,
        'bootstrap_token': 'bt_01',
        'sas_code_6': '042199',
        'server_confirm_otp': '12345678',
        'pop_signature_es256': 'MEUC',
      };
      expect(schemas['DeviceConfirmSasRequest'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'DeviceConfirmSasRequestDto',
        sample: confirmReq,
        fromJson: DeviceConfirmSasRequestDto.fromJson,
        toJson: (d) => (d as DeviceConfirmSasRequestDto).toJson(),
      );

      final deviceSummary = _sampleDeviceSummaryJson();
      expect(schemas['DeviceSummaryDto'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'DeviceSummaryDto',
        sample: deviceSummary,
        fromJson: DeviceSummaryDto.fromJson,
        toJson: (d) => (d as DeviceSummaryDto).toJson(),
        optionalKeys: const <String>['revoked_at'],
      );

      final confirmResp = <String, dynamic>{
        ...deviceSummary,
        'access_token_paseto': 'v4.public.paired_access',
        'refresh_token': 'rt_paired_01',
        'session_id': 'ses_paired_01',
        'expires_in_secs': 900,
        'auth_epoch': 1,
      };
      _expectStrictDtoRoundTrip(
        name: 'DeviceConfirmSasResponseDto',
        sample: confirmResp,
        fromJson: DeviceConfirmSasResponseDto.fromJson,
        toJson: (d) => (d as DeviceConfirmSasResponseDto).toJson(),
        optionalKeys: const <String>['revoked_at'],
      );

      final rotateReq = <String, dynamic>{
        'v': 1,
        'new_device_pubkey_spki_b64': 'MFkwNew',
        'attestation_chain_b64': <String>['MIIBNew'],
        'outgoing_signature_es256': 'MEUCOut',
        'incoming_signature_es256': 'MEUCIn',
        'client_timestamp': 1700000000,
      };
      expect(schemas['DeviceRotateKeyRequest'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'DeviceRotateKeyRequestDto',
        sample: rotateReq,
        fromJson: DeviceRotateKeyRequestDto.fromJson,
        toJson: (d) => (d as DeviceRotateKeyRequestDto).toJson(),
      );

      final revokeReq = <String, dynamic>{
        'v': 1,
        'reason_code': 'user_requested',
      };
      expect(schemas['DeviceRevokeRequest'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'DeviceRevokeRequestDto',
        sample: revokeReq,
        fromJson: DeviceRevokeRequestDto.fromJson,
        toJson: (d) => (d as DeviceRevokeRequestDto).toJson(),
      );

      expect(
        DeviceRevokeRequestDto.allowedReasonCodes,
        equals(const <String>{
          'user_lost_device',
          'compromised',
          'device_replaced',
          'admin_policy',
          'user_requested',
          'key_rotation_failure',
        }),
      );
      for (final badReason in const <String>['user_revoked', 'arbitrary', '']) {
        expect(
          () => DeviceRevokeRequestDto(v: 1, reasonCode: badReason),
          throwsFormatException,
        );
        expect(
          () => DeviceRevokeRequestDto.fromJson(<String, dynamic>{
            'v': 1,
            'reason_code': badReason,
          }),
          throwsFormatException,
        );
      }

      final listResp = <String, dynamic>{
        'v': 1,
        'devices': <Map<String, dynamic>>[deviceSummary],
        'next_cursor': null,
      };
      expect(schemas['DeviceListResponse'], isNotNull);
      _expectStrictDtoRoundTrip(
        name: 'DeviceListResponseDto',
        sample: listResp,
        fromJson: DeviceListResponseDto.fromJson,
        toJson: (d) => (d as DeviceListResponseDto).toJson(),
        optionalKeys: const <String>['next_cursor'],
      );
    });

    test('NukaSessionConfig.toString redacts both bearerToken and refreshToken', () {
      const accessSecret = 'v4.public.super-secret-access-token';
      const refreshSecret = 'rt-super-secret-refresh-token-99999';
      final config = NukaSessionConfig(
        baseUri: Uri.parse('http://127.0.0.1:8080'),
        bearerToken: accessSecret,
        refreshToken: refreshSecret,
      );
      final rendered = config.toString();
      expect(rendered, isNot(contains(accessSecret)));
      expect(rendered, isNot(contains(refreshSecret)));
    });
  });

  // -------------------------------------------------------------------------
  // 4. HttpNukaApiClient auth & device methods over loopback HttpServer
  // -------------------------------------------------------------------------
  group('HttpNukaApiClient auth & device endpoints (loopback)', () {
    late HttpServer server;
    late HttpServer redirectTarget;
    late List<Map<String, dynamic>> recorded;
    HttpOverrides? savedHttpOverrides;
    bool returnRedirect = false;
    bool redirectTargetHit = false;

    setUp(() async {
      savedHttpOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      recorded = <Map<String, dynamic>>[];
      returnRedirect = false;
      redirectTargetHit = false;

      redirectTarget = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      unawaited(() async {
        await for (final req in redirectTarget) {
          redirectTargetHit = true;
          await utf8.decoder.bind(req).join();
          req.response.headers.contentType = ContentType.json;
          req.response.write('{"v":1,"status":"ok"}');
          await req.response.close();
        }
      }());

      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      unawaited(() async {
        await for (final req in server) {
          final body = await utf8.decoder.bind(req).join();
          recorded.add(<String, dynamic>{
            'method': req.method,
            'path': req.uri.path,
            'auth': req.headers.value(HttpHeaders.authorizationHeader),
            'idempotencyKey': req.headers.value('idempotency-key'),
            'body': body,
          });

          if (returnRedirect) {
            req.response.statusCode = HttpStatus.found;
            req.response.headers.set(
              HttpHeaders.locationHeader,
              'http://127.0.0.1:${redirectTarget.port}/leak',
            );
            await req.response.close();
            continue;
          }

          req.response.headers.contentType = ContentType.json;
          switch (req.uri.path) {
            case '/api/v1/devices/pair':
              req.response.write(
                jsonEncode(
                  _sampleDeviceSummaryJson(
                    deviceId: 'dev_new',
                    pairingState: 'PENDING_SAS_CONFIRMATION',
                    hostSpkiConfirmed: false,
                  ),
                ),
              );
            case '/api/v1/devices/dev_new/confirm-sas':
              req.response.write(
                jsonEncode(<String, dynamic>{
                  ..._sampleDeviceSummaryJson(deviceId: 'dev_new'),
                  'access_token_paseto': 'v4.public.new_access',
                  'refresh_token': 'rt_new_01',
                  'session_id': 'ses_new_01',
                  'expires_in_secs': 900,
                  'auth_epoch': 1,
                }),
              );
            case '/api/v1/auth/refresh':
              req.response.write(
                jsonEncode(<String, dynamic>{
                  'v': 1,
                  'access_token_paseto': 'v4.public.refreshed_access',
                  'refresh_token': 'rt_new_02',
                  'expires_in_secs': 900,
                  'auth_epoch': 2,
                }),
              );
            case '/api/v1/devices':
              req.response.write(
                jsonEncode(<String, dynamic>{
                  'v': 1,
                  'devices': <Map<String, dynamic>>[
                    _sampleDeviceSummaryJson(deviceId: 'dev_01'),
                  ],
                  'next_cursor': null,
                }),
              );
            case '/api/v1/devices/dev_01/revoke':
              req.response.write(
                jsonEncode(<String, dynamic>{'v': 1, 'status': 'ok'}),
              );
            case '/api/v1/devices/dev_01/rotate-key':
              req.response.write(
                jsonEncode(_sampleDeviceSummaryJson(deviceId: 'dev_01')),
              );
            default:
              req.response.statusCode = HttpStatus.notFound;
              req.response.write(
                jsonEncode(<String, dynamic>{
                  'type': 'about:blank',
                  'title': 'Not Found',
                  'status': 404,
                  'detail': 'Unknown route',
                  'trace_id': 'tr_404',
                }),
              );
          }
          await req.response.close();
        }
      }());
    });

    tearDown(() async {
      HttpOverrides.global = savedHttpOverrides;
      await server.close(force: true);
      await redirectTarget.close(force: true);
    });

    test('pairDevice, confirmDeviceSas, and refreshAuth omit Authorization header and parse strict DTOs', () async {
      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
          bearerToken: 'should-not-be-sent',
        ),
      );
      addTearDown(client.dispose);

      final paired = await client.pairDevice(
        const DevicePairRequestDto(
          v: 1,
          bootstrapToken: 'bt_01',
          devicePubkeySpkiB64: 'MFkw',
          attestationChainB64: <String>['MIIB'],
          popSignatureEs256: 'MEUC',
          deviceLabel: 'Work Phone',
        ),
      );
      expect(paired.deviceId, equals('dev_new'));
      expect(paired.pairingState, equals('PENDING_SAS_CONFIRMATION'));
      expect(paired.hostSpkiConfirmed, isFalse);

      final confirmed = await client.confirmDeviceSas(
        'dev_new',
        const DeviceConfirmSasRequestDto(
          v: 1,
          bootstrapToken: 'bt_01',
          sasCode6: '042199',
          serverConfirmOtp: '12345678',
          popSignatureEs256: 'MEUC',
        ),
      );
      expect(confirmed.device.pairingState, equals('ACTIVE'));
      expect(confirmed.accessTokenPaseto, equals('v4.public.new_access'));
      expect(confirmed.refreshToken, equals('rt_new_01'));

      final refreshed = await client.refreshAuth(
        const AuthRefreshRequestDto(
          v: 1,
          deviceId: 'dev_new',
          refreshToken: 'rt_new_01',
          clientTimestamp: 1700000000,
          clientSignatureEs256: 'MEUC',
        ),
      );
      expect(refreshed.accessTokenPaseto, equals('v4.public.refreshed_access'));
      expect(refreshed.authEpoch, equals(2));

      expect(recorded, hasLength(3));
      for (final req in recorded) {
        expect(req['auth'], isNull);
        expect(
          (req['idempotencyKey'] as String?)?.isNotEmpty,
          isTrue,
          reason: '${req['path']} must include Idempotency-Key',
        );
      }

      // Reject 302 redirects fail-closed on unauthenticated auth/pairing endpoints.
      returnRedirect = true;
      await expectLater(
        client.pairDevice(
          const DevicePairRequestDto(
            v: 1,
            bootstrapToken: 'bt_02',
            devicePubkeySpkiB64: 'MFkw',
            attestationChainB64: <String>['MIIB'],
            popSignatureEs256: 'MEUC',
            deviceLabel: 'Work Phone',
          ),
        ),
        throwsA(isA<NukaApiException>()),
      );
      await expectLater(
        client.confirmDeviceSas(
          'dev_new',
          const DeviceConfirmSasRequestDto(
            v: 1,
            bootstrapToken: 'bt_02',
            sasCode6: '042199',
            serverConfirmOtp: '12345678',
            popSignatureEs256: 'MEUC',
          ),
        ),
        throwsA(isA<NukaApiException>()),
      );
      await expectLater(
        client.refreshAuth(
          const AuthRefreshRequestDto(
            v: 1,
            deviceId: 'dev_new',
            refreshToken: 'rt_new_02',
            clientTimestamp: 1700000000,
            clientSignatureEs256: 'MEUC',
          ),
        ),
        throwsA(isA<NukaApiException>()),
      );
      expect(redirectTargetHit, isFalse);
    });

    test('listDevices, revokeDevice, and rotateDeviceKey send Bearer auth and Idempotency-Key on mutations', () async {
      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
          bearerToken: 'bearer-auth-xyz',
        ),
      );
      addTearDown(client.dispose);

      final list = await client.listDevices();
      expect(list.devices, hasLength(1));
      expect(list.devices.first.deviceId, equals('dev_01'));

      final rotated = await client.rotateDeviceKey(
        'dev_01',
        const DeviceRotateKeyRequestDto(
          v: 1,
          newDevicePubkeySpkiB64: 'MFkwNew',
          attestationChainB64: <String>['MIIBNew'],
          outgoingSignatureEs256: 'MEUCOut',
          incomingSignatureEs256: 'MEUCIn',
          clientTimestamp: 1700000000,
        ),
      );
      expect(rotated.deviceId, equals('dev_01'));

      final revoked = await client.revokeDevice(
        'dev_01',
        DeviceRevokeRequestDto(v: 1, reasonCode: 'user_requested'),
      );
      expect(revoked.status, equals('ok'));

      expect(recorded, hasLength(3));
      for (final req in recorded) {
        expect(req['auth'], equals('Bearer bearer-auth-xyz'));
      }
      expect((recorded[1]['idempotencyKey'] as String?)?.isNotEmpty, isTrue);
      expect((recorded[2]['idempotencyKey'] as String?)?.isNotEmpty, isTrue);

      // Invalid path segments fail closed.
      for (final badId in const <String>['..', '', 'a/b']) {
        await expectLater(
          () => client.confirmDeviceSas(
            badId,
            const DeviceConfirmSasRequestDto(
              v: 1,
              bootstrapToken: 'bt_01',
              sasCode6: '000000',
              serverConfirmOtp: '12345678',
              popSignatureEs256: 'MEUC',
            ),
          ),
          throwsA(anyOf(isA<FormatException>(), isA<ArgumentError>())),
        );
        await expectLater(
          () => client.revokeDevice(
            badId,
            DeviceRevokeRequestDto(v: 1, reasonCode: 'user_requested'),
          ),
          throwsA(anyOf(isA<FormatException>(), isA<ArgumentError>())),
        );
        await expectLater(
          () => client.rotateDeviceKey(
            badId,
            const DeviceRotateKeyRequestDto(
              v: 1,
              newDevicePubkeySpkiB64: 'MFkw',
              attestationChainB64: <String>[],
              outgoingSignatureEs256: 'a',
              incomingSignatureEs256: 'b',
              clientTimestamp: 1700000000,
            ),
          ),
          throwsA(anyOf(isA<FormatException>(), isA<ArgumentError>())),
        );
      }
    });
  });

  // -------------------------------------------------------------------------
  // 5. DevicesController & DeviceManagementCard widget tests (ES & EN, A11y)
  // -------------------------------------------------------------------------
  group('DevicesController & DeviceManagementCard (ES/EN, flow, A11y, 200% scale)', () {
    for (final locale in const <Locale>[Locale('es'), Locale('en')]) {
      testWidgets('pairs via QR -> SAS -> 8-digit OTP updating session, rotates key, and revokes only after dialog (${locale.languageCode})', (
        tester,
      ) async {
        final handle = tester.ensureSemantics();
        try {
          tester.view.devicePixelRatio = 1.0;
          tester.view.physicalSize = const Size(390, 1200);
          addTearDown(tester.view.reset);

          final repo = InMemoryNukaApiRepository(
            initialDevices: const <DeviceSummaryDto>[
              DeviceSummaryDto(
                deviceId: 'dev_existing',
                userId: 'usr_owner',
                pairingState: 'ACTIVE',
                hardwareAttestationTier: 'TEE',
                crlVerificationStatus: 'VERIFIED_OFFLINE_CRL',
                hostSpkiConfirmed: true,
              ),
            ],
          );
          final signer = SoftwareTestP256Signer.fromSeed(
            Uint8List.fromList(List<int>.filled(32, 0x33)),
          );
          final container = ProviderContainer(
            overrides: [
              nukaApiRepositoryProvider.overrideWithValue(repo),
              hardwareSignerProvider.overrideWithValue(signer),
            ],
          );
          addTearDown(container.dispose);

          await tester.pumpWidget(
            _buildDeviceCardHost(container: container, locale: locale),
          );
          await _pumpFrames(tester);

          // Existing paired device renders cleanly.
          expect(find.textContaining('dev_existing'), findsOneWidget);

          // Step 1: Enter QR payload JSON and initiate pairing.
          final qrJson = jsonEncode(_sampleQrJson());
          final qrField = find.byKey(const ValueKey('device_qr_input'));
          expect(qrField, findsOneWidget);
          final qrTextField = tester.widget<TextField>(qrField);
          expect(qrTextField.autocorrect, isFalse);
          expect(qrTextField.enableSuggestions, isFalse);
          expect(qrTextField.enableIMEPersonalizedLearning, isFalse);
          await tester.enterText(qrField, qrJson);
          await tester.tap(find.byKey(const ValueKey('device_pair_button')));
          await _pumpFrames(tester);

          // Step 2: 6-digit SAS code is displayed.
          final sasTextWidget = tester.widget<Text>(
            find.byKey(const ValueKey('device_sas_code')),
          );
          final sasValue = sasTextWidget.data ?? '';
          expect(RegExp(r'^\d{6}$').hasMatch(sasValue), isTrue);

          // Step 3: Enter 8-digit OTP and confirm SAS -> updates sessionConfigProvider (incl. tenantId).
          final otpField = find.byKey(const ValueKey('device_otp_input'));
          final otpTextField = tester.widget<TextField>(otpField);
          expect(otpTextField.autocorrect, isFalse);
          expect(otpTextField.enableSuggestions, isFalse);
          expect(otpTextField.enableIMEPersonalizedLearning, isFalse);
          await tester.enterText(otpField, '87654321');
          await tester.tap(
            find.byKey(const ValueKey('device_confirm_sas_button')),
          );
          await _pumpFrames(tester);

          final updatedSession = container.read(sessionConfigProvider);
          expect(updatedSession, isNotNull);
          expect(updatedSession!.bearerToken, isNotEmpty);
          expect(updatedSession.refreshToken, isNotNull);
          expect(updatedSession.refreshToken, isNotEmpty);
          expect(updatedSession.tenantId, equals('tnt_alpha'));

          // Step 4: Rotate device key.
          final rotateBtn = find.byKey(
            const ValueKey('device_rotate_key_dev_existing'),
          );
          expect(rotateBtn, findsOneWidget);
          await tester.tap(rotateBtn);
          await _pumpFrames(tester);
          expect(
            container.read(devicesControllerProvider).lastRotatedDeviceId,
            equals('dev_existing'),
          );

          // Step 5: Revoke device requires explicit confirmation dialog.
          final revokeBtn = find.byKey(
            const ValueKey('device_revoke_dev_existing'),
          );
          expect(revokeBtn, findsOneWidget);
          await tester.tap(revokeBtn);
          await _pumpFrames(tester);
          expect(find.byType(AlertDialog), findsOneWidget);

          // Cancel must NOT revoke.
          await tester.tap(
            find.byKey(const ValueKey('device_revoke_cancel_button')),
          );
          await _pumpFrames(tester);
          expect(find.textContaining('dev_existing'), findsOneWidget);

          // Confirm revokes the device.
          await tester.tap(revokeBtn);
          await _pumpFrames(tester);
          await tester.tap(
            find.byKey(const ValueKey('device_revoke_confirm_button')),
          );
          await _pumpFrames(tester);
          expect(
            container.read(devicesControllerProvider).devices.any(
                  (d) => d.deviceId == 'dev_existing' && d.pairingState == 'ACTIVE',
                ),
            isFalse,
          );

          // Accessibility guidelines in locale.
          await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
          await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
          await expectLater(tester, meetsGuideline(textContrastGuideline));
        } finally {
          handle.dispose();
        }
      });

      testWidgets('renders cleanly at 200% TextScaler without overflow (${locale.languageCode})', (
        tester,
      ) async {
        tester.view.devicePixelRatio = 1.0;
        tester.view.physicalSize = const Size(390, 844);
        addTearDown(tester.view.reset);

        final repo = InMemoryNukaApiRepository(
          initialDevices: const <DeviceSummaryDto>[
            DeviceSummaryDto(
              deviceId: 'dev_scale_test',
              userId: 'usr_owner',
              pairingState: 'ACTIVE',
              hardwareAttestationTier: 'STRONGBOX',
              crlVerificationStatus: 'VERIFIED_OFFLINE_CRL',
              hostSpkiConfirmed: true,
            ),
          ],
        );
        final container = ProviderContainer(
          overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        await tester.pumpWidget(
          _buildDeviceCardHost(
            container: container,
            locale: locale,
            mediaQuery: const MediaQueryData(
              size: Size(390, 844),
              textScaler: TextScaler.linear(2.0),
            ),
          ),
        );
        await _pumpFrames(tester);

        expect(
          tester.takeException(),
          isNull,
          reason:
              'Overflow in DeviceManagementCard at 200% (${locale.languageCode})',
        );
      });
    }

    test('Gate 3A regression: rotateDeviceKey requires tenantId, sends dual distinct ES256 sigs, aborts on failure, and revoke defaults to user_requested', () async {
      final spy = _SpyNukaApiRepository(
        initialDevices: const <DeviceSummaryDto>[
          DeviceSummaryDto(
            deviceId: 'dev_rot',
            userId: 'usr_owner',
            pairingState: 'ACTIVE',
            hardwareAttestationTier: 'TEE',
            crlVerificationStatus: 'VERIFIED_OFFLINE_CRL',
            hostSpkiConfirmed: true,
          ),
        ],
      );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x55)),
      );
      final oldSpki = await signer.getPublicKeySpkiDer();

      final container = ProviderContainer(
        overrides: [
          nukaApiRepositoryProvider.overrideWithValue(spy),
          hardwareSignerProvider.overrideWithValue(signer),
        ],
      );
      addTearDown(container.dispose);

      // Wait for initial device list load before testing actions.
      container.read(devicesControllerProvider);
      await Future<void>.delayed(Duration.zero);

      // Fail closed without tenantId.
      final noTenantOk = await container
          .read(devicesControllerProvider.notifier)
          .rotateDeviceKey('dev_rot', clientTimestamp: 1798200000);
      expect(noTenantOk, isFalse);
      expect(
        container.read(devicesControllerProvider).errorCode,
        equals(DevicesErrorCode.pairingRequired),
      );
      expect(spy.lastRotateRequest, isNull);

      // Set sessionConfig with tenantId and trigger server failure -> must abort staged key.
      container.read(sessionConfigProvider.notifier).setConfig(
            NukaSessionConfig(
              baseUri: Uri.parse('https://nuka.local:8443'),
              bearerToken: 'tok',
              tenantId: 'tnt_rot',
            ),
          );
      spy.rotateException = const NukaApiException(
        statusCode: 409,
        message: 'SECRET_SERVER_DETAIL_DO_NOT_LEAK',
      );
      final failedOk = await container
          .read(devicesControllerProvider.notifier)
          .rotateDeviceKey('dev_rot', clientTimestamp: 1798200000);
      expect(failedOk, isFalse);
      expect(
        container.read(devicesControllerProvider).errorCode,
        equals(DevicesErrorCode.conflict),
      );
      expect(await signer.getPublicKeySpkiDer(), equals(oldSpki));

      // Now succeed -> outgoing & incoming signatures must be distinct and verify against old & new SPKI.
      spy.rotateException = null;
      final ok = await container
          .read(devicesControllerProvider.notifier)
          .rotateDeviceKey(
            'dev_rot',
            clientTimestamp: 1798200001,
            attestationChallengeHex: 'aabbccdd',
          );
      expect(ok, isTrue);
      final req = spy.lastRotateRequest!;
      final newSpki = base64Decode(req.newDevicePubkeySpkiB64);
      expect(newSpki, isNot(equals(oldSpki)));
      expect(await signer.getPublicKeySpkiDer(), equals(newSpki));
      expect(req.outgoingSignatureEs256, isNot(equals(req.incomingSignatureEs256)));

      final expectedDigest = PairingCrypto.buildRotateKeyDigest(
        tenantId: 'tnt_rot',
        deviceId: 'dev_rot',
        oldPubkeySpkiSha256: NukaSha256.digestHex(oldSpki),
        newPubkeySpkiSha256: NukaSha256.digestHex(newSpki),
        attestationChallengeHex: 'aabbccdd',
        clientTimestamp: 1798200001,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: oldSpki,
          digest: expectedDigest,
          signatureDer: base64Decode(req.outgoingSignatureEs256),
        ),
        isTrue,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: newSpki,
          digest: expectedDigest,
          signatureDer: base64Decode(req.incomingSignatureEs256),
        ),
        isTrue,
      );

      // Default revokeDevice reasonCode must be 'user_requested'.
      final revoked = await container
          .read(devicesControllerProvider.notifier)
          .revokeDevice('dev_rot');
      expect(revoked, isTrue);
      expect(spy.lastRevokeRequest?.reasonCode, equals('user_requested'));
    });

    test('Gate 3A regression: pairing uses ephemeral pinned client targeting QR serverUrl/pins and disposes it, ignoring stale sessionConfig', () async {
      final staleRepo = _SpyNukaApiRepository();
      final ephemeralRepo = _SpyNukaApiRepository();
      PairingQrPayloadDto? factoryQr;
      var factoryCalls = 0;

      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x66)),
      );
      final container = ProviderContainer(
        overrides: [
          nukaApiRepositoryProvider.overrideWithValue(staleRepo),
          hardwareSignerProvider.overrideWithValue(signer),
          pairingRepositoryFactoryProvider.overrideWithValue((qr) {
            factoryCalls++;
            factoryQr = qr;
            return ephemeralRepo;
          }),
        ],
      );
      addTearDown(container.dispose);

      // Seed an unrelated prior session config pointing at a different server.
      container.read(sessionConfigProvider.notifier).setConfig(
            NukaSessionConfig(
              baseUri: Uri.parse('https://old.example:9443'),
              bearerToken: 'stale-token',
              tenantId: 'tnt_old',
            ),
          );

      final qr = _sampleQrJson(
        spkiPrimary:
            '1111111111111111111111111111111111111111111111111111111111111111',
        spkiBackup:
            '2222222222222222222222222222222222222222222222222222222222222222',
      )..['server_url'] = 'https://new-paired.example:8443';

      final paired = await container
          .read(devicesControllerProvider.notifier)
          .startPairingFromQr(jsonEncode(qr));
      expect(paired, isTrue);
      expect(factoryCalls, equals(1));
      expect(factoryQr?.serverUrl, equals('https://new-paired.example:8443'));
      expect(
        factoryQr?.spkiSha256Primary,
        equals(
          '1111111111111111111111111111111111111111111111111111111111111111',
        ),
      );
      expect(
        factoryQr?.spkiSha256Backup,
        equals(
          '2222222222222222222222222222222222222222222222222222222222222222',
        ),
      );
      expect(ephemeralRepo.lastPairRequest?.serverUrl,
          equals('https://new-paired.example:8443'));
      expect(staleRepo.lastPairRequest, isNull);
      expect(ephemeralRepo.disposeCount, equals(1));

      final confirmed = await container
          .read(devicesControllerProvider.notifier)
          .confirmSas('12345678');
      expect(confirmed, isTrue);
      expect(factoryCalls, equals(2));
      expect(ephemeralRepo.disposeCount, equals(2));
      final updated = container.read(sessionConfigProvider);
      expect(updated?.baseUri.toString(),
          equals('https://new-paired.example:8443'));
      expect(updated?.tenantId, equals('tnt_alpha'));
    });

    test('Gate 3A regression: default pairingRepositoryFactory rejects non-loopback cleartext HTTP fail-closed', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      unawaited(() async {
        await for (final req in server) {
          req.response.headers.contentType = ContentType.json;
          req.response.write('{"v":1,"devices":[],"next_cursor":null}');
          await req.response.close();
        }
      }());

      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x77)),
      );
      final container = ProviderContainer(
        overrides: [hardwareSignerProvider.overrideWithValue(signer)],
      );
      addTearDown(container.dispose);

      // Force real HttpNukaApiRepository (not InMemoryNukaApiRepository).
      container.read(sessionConfigProvider.notifier).setConfig(
            NukaSessionConfig(
              baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
              bearerToken: 'test-token',
            ),
          );
      final badQr = _sampleQrJson()..['server_url'] = 'http://evil.example:8443';
      final ok = await container
          .read(devicesControllerProvider.notifier)
          .startPairingFromQr(jsonEncode(badQr));
      expect(ok, isFalse);
      expect(
        container.read(devicesControllerProvider).errorCode,
        equals(DevicesErrorCode.invalidQr),
      );
    });

    testWidgets('Gate 3A regression: UI maps error codes to localized strings and never leaks raw server detail', (
      tester,
    ) async {
      const secretDetail = 'RAW_SERVER_DETAIL_SENTINEL_999';
      final spy = _SpyNukaApiRepository()
        ..pairException = const NukaApiException(
          statusCode: 429,
          message: secretDetail,
        );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x88)),
      );
      final container = ProviderContainer(
        overrides: [
          nukaApiRepositoryProvider.overrideWithValue(spy),
          hardwareSignerProvider.overrideWithValue(signer),
        ],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        _buildDeviceCardHost(container: container, locale: const Locale('en')),
      );
      await _pumpFrames(tester);

      await tester.enterText(
        find.byKey(const ValueKey('device_qr_input')),
        jsonEncode(_sampleQrJson()),
      );
      await tester.tap(find.byKey(const ValueKey('device_pair_button')));
      await _pumpFrames(tester);

      expect(
        container.read(devicesControllerProvider).errorCode,
        equals(DevicesErrorCode.rateLimited),
      );
      expect(find.byKey(const ValueKey('device_error_banner')), findsOneWidget);
      expect(find.textContaining(secretDetail), findsNothing);
      expect(
        find.text('Too many attempts. Please wait a moment and try again.'),
        findsOneWidget,
      );
    });

    test('R-1 cross-layer parity: Base64 Rust PairingQrPayload derives exact Rust sas_code_6 vector', () async {
      // Exact serialized Rust PairingQrPayload with standard Base64 32-byte Ed25519 pubkeys.
      final qrJson = _sampleQrJson(
        pasetoPub: 'zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMw=',
        auditPub: '3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d0=',
      )..['expires_at'] = '2026-12-30T10:01:00Z';

      final parsed = PairingQrPayloadDto.fromJson(qrJson);
      final pasetoBytes = Uint8List.fromList(
        base64Decode(parsed.serverEd25519PasetoPubkey),
      );
      final auditBytes = Uint8List.fromList(
        base64Decode(parsed.serverEd25519AuditPubkey),
      );
      expect(pasetoBytes.length, equals(32));
      expect(auditBytes.length, equals(32));

      // Exact Rust derive_sas_code_6 vector for [0x11; 91] device SPKI DER.
      final sasVector = PairingCrypto.deriveSasCode6(
        tenantId: parsed.tenantId,
        bootstrapToken: parsed.bootstrapToken,
        spkiSha256Primary: parsed.spkiSha256Primary,
        pasetoPubkey: pasetoBytes,
        auditPubkey: auditBytes,
        deviceSpkiDer: Uint8List.fromList(List<int>.filled(91, 0x11)),
      );
      expect(sasVector, equals('607381'));

      // Non-Base64 (hex) pubkey in QR must fail closed inside DevicesController.
      final spy = _SpyNukaApiRepository();
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x42)),
      );
      final container = ProviderContainer(
        overrides: [
          nukaApiRepositoryProvider.overrideWithValue(spy),
          hardwareSignerProvider.overrideWithValue(signer),
        ],
      );
      addTearDown(container.dispose);

      final hexQr = _sampleQrJson(
        pasetoPub:
            'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
      );
      final badOk = await container
          .read(devicesControllerProvider.notifier)
          .startPairingFromQr(jsonEncode(hexQr));
      expect(badOk, isFalse);
      expect(
        container.read(devicesControllerProvider).errorCode,
        equals(DevicesErrorCode.invalidQr),
      );
    });
  });
}

class _SpyNukaApiRepository extends InMemoryNukaApiRepository {
  _SpyNukaApiRepository({super.initialDevices});

  DevicePairRequestDto? lastPairRequest;
  DeviceRotateKeyRequestDto? lastRotateRequest;
  DeviceRevokeRequestDto? lastRevokeRequest;
  NukaApiException? pairException;
  NukaApiException? rotateException;
  int disposeCount = 0;

  @override
  Future<DeviceSummaryDto> pairDevice(DevicePairRequestDto request) async {
    lastPairRequest = request;
    final err = pairException;
    if (err != null) {
      throw err;
    }
    return super.pairDevice(request);
  }

  @override
  Future<DeviceSummaryDto> rotateDeviceKey(
    String deviceId,
    DeviceRotateKeyRequestDto request,
  ) async {
    lastRotateRequest = request;
    final err = rotateException;
    if (err != null) {
      throw err;
    }
    return super.rotateDeviceKey(deviceId, request);
  }

  @override
  Future<GenericOkResponseDto> revokeDevice(
    String deviceId,
    DeviceRevokeRequestDto request,
  ) async {
    lastRevokeRequest = request;
    return super.revokeDevice(deviceId, request);
  }

  @override
  void dispose() {
    disposeCount++;
    super.dispose();
  }
}
