import 'dart:convert';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter/foundation.dart'
    show TargetPlatform, debugDefaultTargetPlatformOverride;
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/api/nuka_api_client.dart';
import 'package:nuka_client/core/api/nuka_api_repository.dart';
import 'package:nuka_client/core/security/flag_secure_channel.dart';
import 'package:nuka_client/core/security/jcs_canonicalizer.dart';
import 'package:nuka_client/core/security/l3_crypto.dart';
import 'package:nuka_client/core/security/pairing_crypto.dart';
import 'package:nuka_client/core/security/session_config.dart';
import 'package:nuka_client/core/security/sha256.dart';
import 'package:nuka_client/core/theme/nuka_theme.dart';
import 'package:nuka_client/features/approvals_inbox/approvals_controller.dart';
import 'package:nuka_client/features/approvals_inbox/approvals_inbox_page.dart';
import 'package:nuka_client/l10n/app_localizations.dart';

// ---------------------------------------------------------------------------
// Deterministic test helpers (zero network, zero wall-clock nondeterminism)
// ---------------------------------------------------------------------------

final DateTime _fixedNowUtc = DateTime.utc(2026, 12, 30, 12, 0, 0);
const int _fixedNowEpochSecs = 1798632000; // 2026-12-30T12:00:00Z
const String _fixedNowIso = '2026-12-30T12:00:00Z';
const String _futureExpiresIso = '2026-12-30T12:15:00Z';
const String _sampleNonceB64 = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';

final RegExp _bannedCharsPattern = RegExp(
  r'[\u2014\u2013\u2713\u{1F300}-\u{1FAFF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]',
  unicode: true,
);

Uint8List _refDomainDigest(String tagWithoutNul, List<int> body) {
  final out = BytesBuilder(copy: false)
    ..add(utf8.encode(tagWithoutNul))
    ..addByte(0x00)
    ..add(body);
  return NukaSha256.digest(out.toBytes());
}

String _canonicalSha256Hex(Object? value) {
  final canonical = JcsCanonicalizer.canonicalize(value);
  return NukaSha256.digestHex(Uint8List.fromList(utf8.encode(canonical)));
}

Map<String, Object?> _sampleCalendarArgs() => <String, Object?>{
      'attendees': <Object?>['cliente@empresa.es'],
      'duration_min': 45,
      'notes': 'Confirmamos agenda y puntos pendientes.',
      'start_utc': '2026-12-31T10:00:00Z',
      'summary': 'Revision Presupuesto Q1',
    };

Map<String, Object?> _sampleEditableFields() => <String, Object?>{
      'notes': <String, Object?>{
        'max_len': 1000,
        'pattern': r'^[^\r\n]+$',
        'type': 'string',
      },
      'summary': <String, Object?>{
        'max_len': 120,
        'pattern': r'^[^\r\n]+$',
        'type': 'string',
      },
    };

L3ActionSummaryDto _buildAction({
  String actionId = 'act_eph_01JFX9K2M4',
  String wakeId = 'wk_01JFX9K2M4Z8Q',
  String toolName = 'calendar.send_invite',
  String status = 'PENDING_REVIEW',
  String challengeNonce = _sampleNonceB64,
  String targetDisplay = 'cliente@empresa.es',
  String targetAsciiPunycode = 'cliente@empresa.es',
  Map<String, Object?>? canonicalArgs,
  String? overrideOriginalSha256Hex,
  Map<String, Object?>? editableFields,
  String? aiInquiry,
  String? executionLeaseId,
  String? externalIdempotencyKey,
  bool isTainted = true,
  String? dataClassification = 'TERCEROS',
  String? expiresAt = _futureExpiresIso,
}) {
  final args = canonicalArgs ?? _sampleCalendarArgs();
  final argsJson = JcsCanonicalizer.canonicalize(args);
  final hashHex = overrideOriginalSha256Hex ??
      NukaSha256.digestHex(Uint8List.fromList(utf8.encode(argsJson)));
  final editable = editableFields ?? _sampleEditableFields();

  return L3ActionSummaryDto(
    actionId: actionId,
    toolName: toolName,
    status: status,
    challengeNonce: challengeNonce,
    createdAt: _fixedNowIso,
    wakeId: wakeId,
    sourceModule: 'pack-personal',
    dataClassification: dataClassification,
    riskLevel: 'L3',
    targetDisplay: targetDisplay,
    targetAsciiPunycode: targetAsciiPunycode,
    originalCanonicalArgsSha256: hashHex,
    canonicalArgsJson: argsJson,
    editableFieldsJson: JcsCanonicalizer.canonicalize(editable),
    aiInquiry: aiInquiry,
    executionLeaseId: executionLeaseId,
    externalIdempotencyKey: externalIdempotencyKey,
    expiresAt: expiresAt,
    serverNow: _fixedNowIso,
    isTainted: isTainted,
  );
}

class _FakeClock {
  _FakeClock(this._now);
  DateTime _now;

  DateTime call() => _now;

  void advance(Duration delta) {
    _now = _now.add(delta);
  }
}

class _SpyApprovalsRepository extends InMemoryNukaApiRepository {
  _SpyApprovalsRepository({super.initialL3Actions});

  final List<L3ResolveRequestDto> resolveCalls = <L3ResolveRequestDto>[];
  final List<L3InquiryResponseRequestDto> inquiryCalls =
      <L3InquiryResponseRequestDto>[];
  final List<L3ReconcileRequestDto> reconcileCalls = <L3ReconcileRequestDto>[];
  final List<DevicePushEndpointRequestDto> pushCalls =
      <DevicePushEndpointRequestDto>[];

  NukaApiException? resolveException;
  NukaApiException? inquiryException;
  NukaApiException? reconcileException;

  @override
  Future<L3ActionStatusResponseDto> resolveL3Action(
    String actionId,
    L3ResolveRequestDto request,
  ) async {
    resolveCalls.add(request);
    final exc = resolveException;
    if (exc != null) {
      throw exc;
    }
    return super.resolveL3Action(actionId, request);
  }

  @override
  Future<L3ActionStatusResponseDto> respondL3Inquiry(
    String actionId,
    L3InquiryResponseRequestDto request,
  ) async {
    inquiryCalls.add(request);
    final exc = inquiryException;
    if (exc != null) {
      throw exc;
    }
    return super.respondL3Inquiry(actionId, request);
  }

  @override
  Future<L3ActionStatusResponseDto> reconcileL3Action(
    String actionId,
    L3ReconcileRequestDto request,
  ) async {
    reconcileCalls.add(request);
    final exc = reconcileException;
    if (exc != null) {
      throw exc;
    }
    return super.reconcileL3Action(actionId, request);
  }

  @override
  Future<GenericOkResponseDto> registerPushEndpoint(
    String deviceId,
    DevicePushEndpointRequestDto request,
  ) async {
    pushCalls.add(request);
    return super.registerPushEndpoint(deviceId, request);
  }
}

Future<void> _pumpFrames(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

Widget _buildApprovalsHost({
  required ProviderContainer container,
  required Locale locale,
  FlagSecureChannel flagSecureChannel = const FlagSecureChannel(),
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
    home: Scaffold(
      body: ApprovalsInboxPage(flagSecureChannel: flagSecureChannel),
    ),
  );
  final child = mediaQuery != null
      ? MediaQuery(data: mediaQuery, child: app)
      : app;
  return UncontrolledProviderScope(container: container, child: child);
}

List<String> _collectVisibleTexts(WidgetTester tester) {
  final out = <String>[];
  for (final element in find.byType(Text).evaluate()) {
    final widget = element.widget as Text;
    if (widget.data != null) {
      out.add(widget.data!);
    }
  }
  return out;
}

void main() {
  // -------------------------------------------------------------------------
  // 1. L3 & Push DTOs (strict v == 1, unknown-field rejection, zero floats)
  // -------------------------------------------------------------------------
  group('L3 & Push DTOs (v1, strict keys, zero floats)', () {
    test('L3ActionSummaryDto round-trips minimal and rich payloads and rejects unknown fields or floats', () {
      final minimalJson = <String, dynamic>{
        'action_id': 'act_vlt_01',
        'tool_name': 'calendar.send_invite',
        'status': 'PENDING_REVIEW',
        'challenge_nonce': _sampleNonceB64,
        'created_at': _fixedNowIso,
      };
      final minimal = L3ActionSummaryDto.fromJson(minimalJson);
      expect(minimal.actionId, equals('act_vlt_01'));
      expect(minimal.status, equals('PENDING_REVIEW'));
      expect(minimal.toJson()['action_id'], equals('act_vlt_01'));

      final rich = _buildAction();
      final richJson = rich.toJson();
      final reparsed = L3ActionSummaryDto.fromJson(richJson);
      expect(
        reparsed.originalCanonicalArgsSha256,
        equals(rich.originalCanonicalArgsSha256),
      );
      expect(reparsed.targetAsciiPunycode, equals('cliente@empresa.es'));

      // Unknown field rejected.
      final extra = Map<String, dynamic>.from(minimalJson)
        ..['unexpected_field'] = 'nope';
      expect(() => L3ActionSummaryDto.fromJson(extra), throwsFormatException);

      // Float rejected in canonical_args_json.
      final withFloat = Map<String, dynamic>.from(minimalJson)
        ..['canonical_args_json'] = '{"amount": 12.5}';
      expect(
        () => L3ActionSummaryDto.fromJson(withFloat),
        throwsFormatException,
      );
    });

    test('L3ActionListResponseDto enforces v == 1, rejects unknown fields, and round-trips next_cursor', () {
      final valid = <String, dynamic>{
        'v': 1,
        'actions': <dynamic>[_buildAction().toJson()],
        'next_cursor': 'cur_02',
      };
      final dto = L3ActionListResponseDto.fromJson(valid);
      expect(dto.v, equals(1));
      expect(dto.actions, hasLength(1));
      expect(dto.nextCursor, equals('cur_02'));
      expect(dto.toJson()['next_cursor'], equals('cur_02'));

      expect(
        () => L3ActionListResponseDto.fromJson(
          Map<String, dynamic>.from(valid)..['v'] = 2,
        ),
        throwsFormatException,
      );
      expect(
        () => L3ActionListResponseDto.fromJson(
          Map<String, dynamic>.from(valid)..['v'] = 1.0,
        ),
        throwsFormatException,
      );
      expect(
        () => L3ActionListResponseDto.fromJson(
          Map<String, dynamic>.from(valid)..['extra'] = true,
        ),
        throwsFormatException,
      );
    });

    test('L3ResolveRequestDto, L3InquiryResponseRequestDto, L3ReconcileRequestDto enforce v == 1, zero floats, and strict keys', () {
      final resolveJson = <String, dynamic>{
        'v': 1,
        'action_id': 'act_eph_01',
        'decision': 'APPROVE_EDITED',
        'edited_patch_json': '{"notes":"Updated"}',
        'challenge_nonce': _sampleNonceB64,
        'client_timestamp': _fixedNowEpochSecs,
        'client_signature_es256': 'MEUCBase64Sig',
      };
      final resolve = L3ResolveRequestDto.fromJson(resolveJson);
      expect(resolve.toJson(), equals(resolveJson));
      expect(
        () => L3ResolveRequestDto.fromJson(
          Map<String, dynamic>.from(resolveJson)..['client_timestamp'] = 123.5,
        ),
        throwsFormatException,
      );
      expect(
        () => L3ResolveRequestDto.fromJson(
          Map<String, dynamic>.from(resolveJson)..['v'] = 0,
        ),
        throwsFormatException,
      );
      expect(
        () => L3ResolveRequestDto.fromJson(
          Map<String, dynamic>.from(resolveJson)..['evil'] = 1,
        ),
        throwsFormatException,
      );

      final inquiryJson = <String, dynamic>{
        'v': 1,
        'action_id': 'act_eph_02',
        'inquiry_response': 'Enviar solo al equipo financiero.',
        'challenge_nonce': _sampleNonceB64,
        'client_timestamp': _fixedNowEpochSecs,
        'client_signature_es256': 'MEUCInquirySig',
      };
      final inquiry = L3InquiryResponseRequestDto.fromJson(inquiryJson);
      expect(inquiry.toJson(), equals(inquiryJson));
      expect(
        () => L3InquiryResponseRequestDto.fromJson(
          Map<String, dynamic>.from(inquiryJson)..['v'] = 2,
        ),
        throwsFormatException,
      );
      expect(
        () => L3InquiryResponseRequestDto.fromJson(
          Map<String, dynamic>.from(inquiryJson)..['extra'] = 'x',
        ),
        throwsFormatException,
      );
      expect(
        () => L3InquiryResponseRequestDto.fromJson(
          Map<String, dynamic>.from(inquiryJson)..['client_timestamp'] = 1.25,
        ),
        throwsFormatException,
      );

      final reconcileJson = <String, dynamic>{
        'v': 1,
        'action_id': 'act_eph_03',
        'reconciled_outcome': 'CONFIRMED_NOT_EXECUTED',
        'evidence_note_0pii': 'checked_sent_folder_empty',
        'client_timestamp': _fixedNowEpochSecs,
        'client_signature_es256': 'MEUCReconcileSig',
      };
      final reconcile = L3ReconcileRequestDto.fromJson(reconcileJson);
      expect(reconcile.toJson(), equals(reconcileJson));
      expect(
        () => L3ReconcileRequestDto.fromJson(
          Map<String, dynamic>.from(reconcileJson)..['v'] = 3,
        ),
        throwsFormatException,
      );
      expect(
        () => L3ReconcileRequestDto.fromJson(
          Map<String, dynamic>.from(reconcileJson)..['extra'] = 'y',
        ),
        throwsFormatException,
      );
      expect(
        () => L3ReconcileRequestDto.fromJson(
          Map<String, dynamic>.from(reconcileJson)..['client_timestamp'] = 9.9,
        ),
        throwsFormatException,
      );
    });

    test('L3ActionStatusResponseDto and DevicePushEndpointRequestDto enforce v == 1, strict keys, and zero floats', () {
      final statusJson = <String, dynamic>{
        'v': 1,
        'action_id': 'act_eph_01',
        'status': 'EXECUTING_L3',
        'trace_id': 'trc_01JFX',
      };
      final status = L3ActionStatusResponseDto.fromJson(statusJson);
      expect(status.toJson(), equals(statusJson));
      expect(
        () => L3ActionStatusResponseDto.fromJson(
          Map<String, dynamic>.from(statusJson)..['v'] = 2,
        ),
        throwsFormatException,
      );
      expect(
        () => L3ActionStatusResponseDto.fromJson(
          Map<String, dynamic>.from(statusJson)..['extra'] = 1,
        ),
        throwsFormatException,
      );

      final pushJson = <String, dynamic>{
        'v': 1,
        'provider': 'unifiedpush_ntfy',
        'endpoint_url': 'https://ntfy.local.wg/up_topic_01',
      };
      final push = DevicePushEndpointRequestDto.fromJson(pushJson);
      expect(push.toJson(), equals(pushJson));
      expect(
        () => DevicePushEndpointRequestDto.fromJson(
          Map<String, dynamic>.from(pushJson)..['v'] = 2,
        ),
        throwsFormatException,
      );
      expect(
        () => DevicePushEndpointRequestDto.fromJson(
          Map<String, dynamic>.from(pushJson)..['v'] = 1.5,
        ),
        throwsFormatException,
      );
      expect(
        () => DevicePushEndpointRequestDto.fromJson(
          Map<String, dynamic>.from(pushJson)..['extra'] = 'nope',
        ),
        throwsFormatException,
      );
    });

    test('OpenAPI 1:1 parity: deserializes full nuka-server L3ActionListResponse and L3ActionStatusResponse payloads', () {
      final fullListJson = <String, dynamic>{
        'v': 1,
        'next_cursor': 'cur_next',
        'actions': <dynamic>[
          <String, dynamic>{
            'action_id': 'act_eph_full',
            'tool_name': 'calendar.send_invite',
            'status': 'UNKNOWN_EXTERNAL_OUTCOME',
            'challenge_nonce': _sampleNonceB64,
            'created_at': _fixedNowIso,
            'wake_id': 'wk_full_01',
            'source_module': 'pack-personal',
            'data_classification': 'TERCEROS',
            'risk_level': 'L3',
            'is_tainted': true,
            'target_display': 'cliente@empresa.example',
            'target_ascii_punycode': 'cliente@empresa.example',
            'original_canonical_args_sha256': 'a' * 64,
            'effective_canonical_args_sha256': 'b' * 64,
            'canonical_args_json': '{"ok":true,"count":2,"note":null}',
            'editable_fields_json': '{"count":{"type":"integer"}}',
            'ai_inquiry': 'Confirmar destinatario?',
            'inquiry_response': 'Confirmado.',
            'decision': 'APPROVE_EDITED',
            'execution_lease_id': 'lease_full',
            'external_idempotency_key': 'idem_full',
            'reconciled_outcome': 'CONFIRMED_NOT_EXECUTED',
            'expires_at': _futureExpiresIso,
            'server_now': _fixedNowIso,
          },
        ],
      };
      final listDto = L3ActionListResponseDto.fromJson(fullListJson);
      expect(listDto.actions, hasLength(1));
      final a = listDto.actions.first;
      expect(a.aiInquiry, equals('Confirmar destinatario?'));
      expect(a.inquiryResponse, equals('Confirmado.'));
      expect(a.effectiveCanonicalArgsSha256, equals('b' * 64));
      expect(a.decision, equals('APPROVE_EDITED'));
      expect(a.reconciledOutcome, equals('CONFIRMED_NOT_EXECUTED'));
      expect(a.executionLeaseId, equals('lease_full'));
      expect(a.externalIdempotencyKey, equals('idem_full'));
      expect(listDto.toJson(), equals(fullListJson));

      final fullStatusJson = <String, dynamic>{
        'v': 1,
        'action_id': 'act_eph_full',
        'status': 'PENDING_REVIEW',
        'trace_id': 'trc_full',
        'challenge_nonce': 'rotated_nonce',
        'execution_lease_id': 'lease_full',
        'external_idempotency_key': 'idem_full',
        'decision': 'APPROVE',
        'reconciled_outcome': 'CONFIRMED_EXECUTED',
      };
      final statusDto = L3ActionStatusResponseDto.fromJson(fullStatusJson);
      expect(statusDto.toJson(), equals(fullStatusJson));
    });
  });

  // -------------------------------------------------------------------------
  // 2. L3Crypto & WakeDeduplicator
  // -------------------------------------------------------------------------
  group('L3Crypto (JCS, RFC 7396, ES256 DER low-S, Punycode, WakeDeduplicator)', () {
    test('verifyOriginalCanonicalArgsSha256 accepts valid match and rejects tampered, float, or mismatch', () {
      final args = _sampleCalendarArgs();
      final canonicalJson = JcsCanonicalizer.canonicalize(args);
      final expectedHex = _canonicalSha256Hex(args);

      expect(
        L3Crypto.verifyOriginalCanonicalArgsSha256(canonicalJson, expectedHex),
        isTrue,
      );
      expect(
        L3Crypto.verifyOriginalCanonicalArgsSha256(
          canonicalJson,
          '0' * 64,
        ),
        isFalse,
      );
      final tampered = JcsCanonicalizer.canonicalize(
        Map<String, Object?>.from(args)..['summary'] = 'Tampered',
      );
      expect(
        L3Crypto.verifyOriginalCanonicalArgsSha256(tampered, expectedHex),
        isFalse,
      );
      expect(
        L3Crypto.verifyOriginalCanonicalArgsSha256(
          '{"amount":10.5}',
          NukaSha256.digestHex(Uint8List.fromList(utf8.encode('{"amount":10.5}'))),
        ),
        isFalse,
      );
      expect(
        L3Crypto.verifyOriginalCanonicalArgsSha256('not-json', expectedHex),
        isFalse,
      );
    });

    test('mergeRfc7396 performs recursive object merge, deletes null keys, and rejects floats', () {
      final original = <String, Object?>{
        'summary': 'Original',
        'notes': 'Keep me',
        'meta': <String, Object?>{
          'room': 'A1',
          'obsolete': 'remove-me',
          'priority': 2,
        },
      };
      final patch = <String, Object?>{
        'notes': 'Updated',
        'meta': <String, Object?>{
          'obsolete': null,
          'priority': 1,
        },
      };
      final merged = L3Crypto.mergeRfc7396(original, patch);
      expect(
        merged,
        equals(<String, Object?>{
          'summary': 'Original',
          'notes': 'Updated',
          'meta': <String, Object?>{
            'room': 'A1',
            'priority': 1,
          },
        }),
      );
      // Original must remain unmutated.
      expect(original['notes'], equals('Keep me'));
      expect((original['meta'] as Map<String, Object?>)['obsolete'], equals('remove-me'));

      // Float rejected in original or patch.
      expect(
        () => L3Crypto.mergeRfc7396(original, <String, Object?>{'ratio': 0.5}),
        throwsFormatException,
      );
      expect(
        () => L3Crypto.mergeRfc7396(<String, Object?>{'ratio': 1.5}, patch),
        throwsFormatException,
      );
    });

    test('computeCanonicalSha256Hex matches SHA-256(JCS(value)) and rejects floats', () {
      final sample = <String, Object?>{
        'z': 1,
        'a': <Object?>['x', true, null, 42],
      };
      expect(
        L3Crypto.computeCanonicalSha256Hex(sample),
        equals(_canonicalSha256Hex(sample)),
      );
      expect(
        () => L3Crypto.computeCanonicalSha256Hex(<String, Object?>{'f': 3.14}),
        throwsFormatException,
      );
    });

    test('signApproval, signInquiry, signReconcile produce verified canonical ES256 DER low-S signatures with exact domain tags', () async {
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x27)),
      );
      final spki = await signer.getPublicKeySpkiDer();
      final originalSha = _canonicalSha256Hex(_sampleCalendarArgs());

      // Approval (nuka-l3-approval-v1\0)
      final approvalPayload = L3Crypto.buildApprovalSigningPayload(
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_01',
        deviceId: 'dev_01',
        decision: 'APPROVE',
        toolName: 'calendar.send_invite',
        dataClassification: 'TERCEROS',
        targetAsciiPunycode: 'cliente@empresa.es',
        originalCanonicalArgsSha256: originalSha,
        effectiveCanonicalArgsSha256: originalSha,
        challengeNonce: _sampleNonceB64,
        editedPayload: null,
        expiresAt: _futureExpiresIso,
        clientTimestamp: _fixedNowEpochSecs,
      );
      final approvalSigB64 = await L3Crypto.signApproval(
        signer: signer,
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_01',
        deviceId: 'dev_01',
        decision: 'APPROVE',
        toolName: 'calendar.send_invite',
        dataClassification: 'TERCEROS',
        targetAsciiPunycode: 'cliente@empresa.es',
        originalCanonicalArgsSha256: originalSha,
        effectiveCanonicalArgsSha256: originalSha,
        challengeNonce: _sampleNonceB64,
        editedPayload: null,
        expiresAt: _futureExpiresIso,
        clientTimestamp: _fixedNowEpochSecs,
      );
      final approvalDigest = _refDomainDigest(
        'nuka-l3-approval-v1',
        approvalPayload,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: approvalDigest,
          signatureDer: Uint8List.fromList(base64Decode(approvalSigB64)),
        ),
        isTrue,
      );
      // Cross-domain tag must fail verification.
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: _refDomainDigest('nuka-l3-inquiry-v1', approvalPayload),
          signatureDer: Uint8List.fromList(base64Decode(approvalSigB64)),
        ),
        isFalse,
      );

      // Inquiry (nuka-l3-inquiry-v1\0)
      final inquiryPayload = L3Crypto.buildInquirySigningPayload(
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_02',
        deviceId: 'dev_01',
        inquiryResponse: 'Confirmado para las 10:00.',
        challengeNonce: _sampleNonceB64,
        clientTimestamp: _fixedNowEpochSecs,
      );
      final inquirySigB64 = await L3Crypto.signInquiry(
        signer: signer,
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_02',
        deviceId: 'dev_01',
        inquiryResponse: 'Confirmado para las 10:00.',
        challengeNonce: _sampleNonceB64,
        clientTimestamp: _fixedNowEpochSecs,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: _refDomainDigest('nuka-l3-inquiry-v1', inquiryPayload),
          signatureDer: Uint8List.fromList(base64Decode(inquirySigB64)),
        ),
        isTrue,
      );

      // Reconcile (nuka-l3-reconcile-v1\0)
      final reconcilePayload = L3Crypto.buildReconcileSigningPayload(
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_03',
        deviceId: 'dev_01',
        executionLeaseId: 'lease_01',
        externalIdempotencyKey: 'idem_01',
        reconciledOutcome: 'CONFIRMED_EXECUTED',
        evidenceNote0Pii: 'provider_receipt_ok',
        clientTimestamp: _fixedNowEpochSecs,
      );
      final reconcileSigB64 = await L3Crypto.signReconcile(
        signer: signer,
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_03',
        deviceId: 'dev_01',
        executionLeaseId: 'lease_01',
        externalIdempotencyKey: 'idem_01',
        reconciledOutcome: 'CONFIRMED_EXECUTED',
        evidenceNote0Pii: 'provider_receipt_ok',
        clientTimestamp: _fixedNowEpochSecs,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: _refDomainDigest('nuka-l3-reconcile-v1', reconcilePayload),
          signatureDer: Uint8List.fromList(base64Decode(reconcileSigB64)),
        ),
        isTrue,
      );
    });

    test('buildApprovalSigningPayload matches Rust build_l3_approval_signing_payload byte-for-byte', () {
      final jcsBytes = L3Crypto.buildApprovalSigningPayload(
        tenantId: 'tnt_a',
        actionId: 'act_vlt_01',
        deviceId: 'dev_hw_1',
        decision: 'APPROVE',
        toolName: 'calendar.send_invite',
        dataClassification: 'PERSONAL',
        targetAsciiPunycode: 'cliente@empresa.test',
        originalCanonicalArgsSha256: 'a' * 64,
        effectiveCanonicalArgsSha256: 'a' * 64,
        challengeNonce: 'nonce_b64_32b',
        editedPayload: null,
        expiresAt: '2026-12-26T12:00:00Z',
        clientTimestamp: 1798200000,
      );
      expect(
        NukaSha256.digestHex(jcsBytes),
        equals(
          '1f542f248dfbbf147083c221cd576e702d27ab169bfa07813c24e8d7427da4cb',
        ),
      );
      final domainBytes = BytesBuilder(copy: false)
        ..add(utf8.encode('nuka-l3-approval-v1'))
        ..addByte(0x00)
        ..add(jcsBytes);
      expect(
        NukaSha256.digestHex(domainBytes.toBytes()),
        equals(
          '8399d31d58106f25a9b90f0e650611d06492e36a3d66e202ad9e5f442ecf96df',
        ),
      );
    });

    test('decodeStrictNoFloatJson allows booleans/null/integers and rejects floats and duplicate keys', () {
      const validComplex =
          '{"flag":true,"off":false,"empty":null,"n":42,"arr":[1,true,false,null],"nested":{"k":"true false 1.5 e3"}}';
      final decoded = L3Crypto.decodeStrictNoFloatJsonObject(validComplex);
      expect(decoded['flag'], isTrue);
      expect(decoded['off'], isFalse);
      expect(decoded['empty'], isNull);
      expect(decoded['n'], equals(42));
      final validSha = _canonicalSha256Hex(decoded);
      expect(
        L3Crypto.verifyOriginalCanonicalArgsSha256(validComplex, validSha),
        isTrue,
      );

      for (final badFloat in const <String>[
        '{"x":1.5}',
        '{"x":1e3}',
        '{"x":0.0}',
        '{"x":-2E-1}',
      ]) {
        expect(
          () => L3Crypto.decodeStrictNoFloatJson(badFloat),
          throwsFormatException,
          reason: 'Should reject float literal in $badFloat',
        );
      }

      // Duplicate object keys must fail closed (matching Rust UniqueKeyValue).
      expect(
        () => L3Crypto.decodeStrictNoFloatJson('{"a":1,"a":2}'),
        throwsFormatException,
      );
      expect(
        () => L3Crypto.decodeStrictNoFloatJson('{"nested":{"k":true,"k":false}}'),
        throwsFormatException,
      );
    });

    test('detectTargetWarnings flags xn-- Punycode and display/ASCII mismatch', () {
      final clean = L3Crypto.detectTargetWarnings(
        'cliente@empresa.example',
        'cliente@empresa.example',
      );
      expect(clean.hasPunycode, isFalse);
      expect(clean.hasDisplayMismatch, isFalse);
      expect(clean.hasAnyWarning, isFalse);

      final puny = L3Crypto.detectTargetWarnings(
        'soporte@b\u0430nco.example',
        'soporte@xn--bnco-q4d.example',
      );
      expect(puny.hasPunycode, isTrue);
      expect(puny.hasDisplayMismatch, isTrue);
      expect(puny.hasAnyWarning, isTrue);

      final punyDisplay = L3Crypto.detectTargetWarnings(
        'soporte@xn--bnco-q4d.example',
        'soporte@banco.example',
      );
      expect(punyDisplay.hasPunycode, isTrue);
      expect(punyDisplay.hasDisplayMismatch, isTrue);

      final asciiMismatch = L3Crypto.detectTargetWarnings(
        'factura@empresa.example',
        'factura@other-domain.example',
      );
      expect(asciiMismatch.hasPunycode, isFalse);
      expect(asciiMismatch.hasDisplayMismatch, isTrue);
      expect(asciiMismatch.hasAnyWarning, isTrue);
    });

    test('WakeDeduplicator accepts opaque wk_*, rejects act_vlt_/act_eph_, deduplicates, and rate-limits storms', () {
      final clock = _FakeClock(_fixedNowUtc);
      final dedup = WakeDeduplicator(
        dedupWindow: const Duration(seconds: 30),
        maxPerMinute: 3,
        clock: clock.call,
      );

      // Rejects internal table prefixes (zero TERCEROS leakage invariant).
      expect(dedup.shouldAcceptWake(wakeId: 'act_vlt_01ABC'), isFalse);
      expect(dedup.shouldAcceptWake(wakeId: 'act_eph_01ABC'), isFalse);
      expect(dedup.shouldAcceptWake(wakeId: ''), isFalse);
      expect(dedup.shouldAcceptWake(wakeId: 'random_id'), isFalse);

      // Accepts first opaque wk_*, deduplicates repeat inside window.
      expect(dedup.shouldAcceptWake(wakeId: 'wk_01', eventClass: 'l3'), isTrue);
      clock.advance(const Duration(seconds: 10));
      expect(dedup.shouldAcceptWake(wakeId: 'wk_01', eventClass: 'l3'), isFalse);

      // Accepts up to maxPerMinute = 3, then rate-limits 4th.
      expect(dedup.shouldAcceptWake(wakeId: 'wk_02', eventClass: 'l3'), isTrue);
      expect(
        dedup.shouldAcceptWake(wakeId: 'wk_03', eventClass: 'l3_inquiry'),
        isTrue,
      );
      expect(dedup.shouldAcceptWake(wakeId: 'wk_04', eventClass: 'l3'), isFalse);

      // Backward clock jump must NOT bypass dedup or rate limiting.
      clock.advance(const Duration(seconds: -60));
      expect(dedup.shouldAcceptWake(wakeId: 'wk_01', eventClass: 'l3'), isFalse);
      expect(dedup.shouldAcceptWake(wakeId: 'wk_05', eventClass: 'l3'), isFalse);

      // Forward past original window allows replay and new wakes.
      clock.advance(const Duration(seconds: 121));
      expect(dedup.shouldAcceptWake(wakeId: 'wk_01', eventClass: 'l3'), isTrue);
    });

    test('WakeDeduplicator enforces maxEntries capacity cap', () {
      final clock = _FakeClock(_fixedNowUtc);
      final dedup = WakeDeduplicator(
        dedupWindow: const Duration(hours: 1),
        maxPerMinute: 100,
        maxEntries: 2,
        clock: clock.call,
      );
      expect(dedup.shouldAcceptWake(wakeId: 'wk_a'), isTrue);
      expect(dedup.shouldAcceptWake(wakeId: 'wk_b'), isTrue);
      expect(dedup.shouldAcceptWake(wakeId: 'wk_c'), isTrue);
      // wk_a was evicted as oldest when wk_c entered capacity-2 cache.
      expect(dedup.shouldAcceptWake(wakeId: 'wk_b'), isFalse);
      expect(dedup.shouldAcceptWake(wakeId: 'wk_a'), isTrue);
    });
  });

  // -------------------------------------------------------------------------
  // 3. ApprovalsController (riverpod state transitions & ES256 signing)
  // -------------------------------------------------------------------------
  group('ApprovalsController', () {
    ProviderContainer buildContainer({
      required _SpyApprovalsRepository repo,
      required SoftwareTestP256Signer signer,
      required _FakeClock clock,
    }) {
      final container = ProviderContainer(
        overrides: [
          nukaApiRepositoryProvider.overrideWithValue(repo),
          hardwareSignerProvider.overrideWithValue(signer),
          approvalsClockProvider.overrideWithValue(clock.call),
        ],
      );
      container.read(sessionConfigProvider.notifier).setConfig(
            NukaSessionConfig(
              baseUri: Uri.parse('http://127.0.0.1:8443'),
              bearerToken: 'test-token',
              tenantId: 'tnt_alpha',
              deviceId: 'dev_01',
            ),
          );
      return container;
    }

    test('refuses to approve an action whose original_canonical_args_sha256 fails local verification', () async {
      final tampered = _buildAction(
        actionId: 'act_eph_bad_hash',
        overrideOriginalSha256Hex: 'f' * 64,
      );
      final repo = _SpyApprovalsRepository(
        initialL3Actions: <L3ActionSummaryDto>[tampered],
      );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x41)),
      );
      final clock = _FakeClock(_fixedNowUtc);
      final container = buildContainer(repo: repo, signer: signer, clock: clock);
      addTearDown(container.dispose);

      await container.read(approvalsControllerProvider.notifier).loadActions();
      final ok = await container
          .read(approvalsControllerProvider.notifier)
          .approveAction('act_eph_bad_hash');

      expect(ok, isFalse);
      expect(
        container.read(approvalsControllerProvider).errorCode,
        equals(ApprovalsErrorCode.integrityMismatch),
      );
      expect(repo.resolveCalls, isEmpty);
    });

    test('approves (APPROVE), edits & approves (APPROVE_EDITED with RFC 7396), and rejects (REJECT with ES256 signature)', () async {
      final a1 = _buildAction(actionId: 'act_eph_approve');
      final a2 = _buildAction(actionId: 'act_eph_edit');
      final a3 = _buildAction(actionId: 'act_eph_reject');
      final repo = _SpyApprovalsRepository(
        initialL3Actions: <L3ActionSummaryDto>[a1, a2, a3],
      );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x52)),
      );
      final spki = await signer.getPublicKeySpkiDer();
      final clock = _FakeClock(_fixedNowUtc);
      final container = buildContainer(repo: repo, signer: signer, clock: clock);
      addTearDown(container.dispose);

      final notifier = container.read(approvalsControllerProvider.notifier);
      await notifier.loadActions();

      // APPROVE
      expect(await notifier.approveAction('act_eph_approve'), isTrue);
      expect(repo.resolveCalls, hasLength(1));
      final r1 = repo.resolveCalls[0];
      expect(r1.decision, equals('APPROVE'));
      expect(r1.editedPatchJson, isNull);
      expect(r1.clientTimestamp, equals(_fixedNowEpochSecs));
      expect(base64Decode(r1.clientSignatureEs256), isNotEmpty);

      // APPROVE_EDITED with RFC 7396 patch
      final patch = <String, Object?>{'notes': 'Agenda revisada.'};
      expect(
        await notifier.approveAction('act_eph_edit', editedPatch: patch),
        isTrue,
      );
      expect(repo.resolveCalls, hasLength(2));
      final r2 = repo.resolveCalls[1];
      expect(r2.decision, equals('APPROVE_EDITED'));
      final expectedMerged = L3Crypto.mergeRfc7396(_sampleCalendarArgs(), patch);
      final expectedEffectiveHex = _canonicalSha256Hex(expectedMerged);
      final r2Payload = L3Crypto.buildApprovalSigningPayload(
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_edit',
        deviceId: 'dev_01',
        decision: 'APPROVE_EDITED',
        toolName: a2.toolName,
        dataClassification: a2.dataClassification!,
        targetAsciiPunycode: a2.targetAsciiPunycode!,
        originalCanonicalArgsSha256: a2.originalCanonicalArgsSha256!,
        effectiveCanonicalArgsSha256: expectedEffectiveHex,
        challengeNonce: a2.challengeNonce,
        editedPayload: patch,
        expiresAt: a2.expiresAt!,
        clientTimestamp: _fixedNowEpochSecs,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: _refDomainDigest('nuka-l3-approval-v1', r2Payload),
          signatureDer: Uint8List.fromList(base64Decode(r2.clientSignatureEs256)),
        ),
        isTrue,
      );

      // REJECT must also be ES256-signed (uniform non-repudiation invariant).
      expect(await notifier.rejectAction('act_eph_reject'), isTrue);
      expect(repo.resolveCalls, hasLength(3));
      final r3 = repo.resolveCalls[2];
      expect(r3.decision, equals('REJECT'));
      final r3Payload = L3Crypto.buildApprovalSigningPayload(
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_reject',
        deviceId: 'dev_01',
        decision: 'REJECT',
        toolName: a3.toolName,
        dataClassification: a3.dataClassification!,
        targetAsciiPunycode: a3.targetAsciiPunycode!,
        originalCanonicalArgsSha256: a3.originalCanonicalArgsSha256!,
        effectiveCanonicalArgsSha256: a3.originalCanonicalArgsSha256!,
        challengeNonce: a3.challengeNonce,
        editedPayload: null,
        expiresAt: a3.expiresAt!,
        clientTimestamp: _fixedNowEpochSecs,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: _refDomainDigest('nuka-l3-approval-v1', r3Payload),
          signatureDer: Uint8List.fromList(base64Decode(r3.clientSignatureEs256)),
        ),
        isTrue,
      );
    });

    test('responds to WAITING_DATA inquiry updating action to PENDING_REVIEW with rotated nonce', () async {
      final waiting = _buildAction(
        actionId: 'act_eph_inq',
        status: 'WAITING_DATA',
        aiInquiry: 'Confirmar destinatario exacto?',
      );
      final repo = _SpyApprovalsRepository(
        initialL3Actions: <L3ActionSummaryDto>[waiting],
      );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x63)),
      );
      final clock = _FakeClock(_fixedNowUtc);
      final container = buildContainer(repo: repo, signer: signer, clock: clock);
      addTearDown(container.dispose);

      final notifier = container.read(approvalsControllerProvider.notifier);
      await notifier.loadActions();

      final ok = await notifier.respondInquiry(
        'act_eph_inq',
        'Si, enviar a cliente@empresa.es',
      );
      expect(ok, isTrue);
      expect(repo.inquiryCalls, hasLength(1));
      expect(
        repo.inquiryCalls.first.inquiryResponse,
        equals('Si, enviar a cliente@empresa.es'),
      );

      final updated = container
          .read(approvalsControllerProvider)
          .actions
          .firstWhere((a) => a.actionId == 'act_eph_inq');
      expect(updated.status, equals('PENDING_REVIEW'));
      expect(updated.challengeNonce, isNot(equals(_sampleNonceB64)));
    });

    test('reconciles UNKNOWN_EXTERNAL_OUTCOME with CONFIRMED_EXECUTED and CONFIRMED_NOT_EXECUTED', () async {
      final u1 = _buildAction(
        actionId: 'act_eph_unk_exec',
        status: 'UNKNOWN_EXTERNAL_OUTCOME',
        executionLeaseId: 'lease_01',
        externalIdempotencyKey: 'idem_01',
      );
      final u2 = _buildAction(
        actionId: 'act_eph_unk_not_exec',
        status: 'UNKNOWN_EXTERNAL_OUTCOME',
        executionLeaseId: 'lease_02',
        externalIdempotencyKey: 'idem_02',
      );
      final repo = _SpyApprovalsRepository(
        initialL3Actions: <L3ActionSummaryDto>[u1, u2],
      );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x74)),
      );
      final clock = _FakeClock(_fixedNowUtc);
      final container = buildContainer(repo: repo, signer: signer, clock: clock);
      addTearDown(container.dispose);

      final notifier = container.read(approvalsControllerProvider.notifier);
      await notifier.loadActions();

      expect(
        await notifier.reconcileAction(
          'act_eph_unk_exec',
          outcome: 'CONFIRMED_EXECUTED',
          evidenceNote0Pii: 'provider_ok',
        ),
        isTrue,
      );
      expect(
        await notifier.reconcileAction(
          'act_eph_unk_not_exec',
          outcome: 'CONFIRMED_NOT_EXECUTED',
          evidenceNote0Pii: 'not_sent',
        ),
        isTrue,
      );
      expect(repo.reconcileCalls, hasLength(2));
      expect(repo.reconcileCalls[0].reconciledOutcome, equals('CONFIRMED_EXECUTED'));
      expect(
        repo.reconcileCalls[1].reconciledOutcome,
        equals('CONFIRMED_NOT_EXECUTED'),
      );
    });

    test('surfaces HTTP 422 as ApprovalsErrorCode.unprocessableEdit without mutating signed state', () async {
      final action = _buildAction(actionId: 'act_eph_422');
      final repo = _SpyApprovalsRepository(
        initialL3Actions: <L3ActionSummaryDto>[action],
      )..resolveException = const NukaApiException(
          statusCode: 422,
          message: 'RAW_SERVER_422_SENTINEL',
        );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0x85)),
      );
      final clock = _FakeClock(_fixedNowUtc);
      final container = buildContainer(repo: repo, signer: signer, clock: clock);
      addTearDown(container.dispose);

      final notifier = container.read(approvalsControllerProvider.notifier);
      await notifier.loadActions();

      final ok = await notifier.approveAction(
        'act_eph_422',
        editedPatch: <String, Object?>{'summary': 'bad\r\ninjected'},
      );
      expect(ok, isFalse);
      final state = container.read(approvalsControllerProvider);
      expect(state.errorCode, equals(ApprovalsErrorCode.unprocessableEdit));
      final retained = state.actions.firstWhere((a) => a.actionId == 'act_eph_422');
      expect(retained.status, equals('PENDING_REVIEW'));
      expect(retained.challengeNonce, equals(_sampleNonceB64));
      expect(retained.canonicalArgsJson, equals(action.canonicalArgsJson));
    });

    test('preserves UTF-8 Spanish characters in editedPatchJson and fails closed on missing signing metadata', () async {
      final utf8Action = _buildAction(actionId: 'act_eph_utf8');
      final missingMeta = _buildAction(
        actionId: 'act_eph_nometa',
        dataClassification: null,
        expiresAt: null,
      );
      final repo = _SpyApprovalsRepository(
        initialL3Actions: <L3ActionSummaryDto>[utf8Action, missingMeta],
      );
      final signer = SoftwareTestP256Signer.fromSeed(
        Uint8List.fromList(List<int>.filled(32, 0xA7)),
      );
      final spki = await signer.getPublicKeySpkiDer();
      final clock = _FakeClock(_fixedNowUtc);
      final container = buildContainer(repo: repo, signer: signer, clock: clock);
      addTearDown(container.dispose);

      final notifier = container.read(approvalsControllerProvider.notifier);
      await notifier.loadActions();

      // Missing signing metadata must fail closed without calling resolve.
      expect(await notifier.approveAction('act_eph_nometa'), isFalse);
      expect(
        container.read(approvalsControllerProvider).errorCode,
        equals(ApprovalsErrorCode.integrityMismatch),
      );
      expect(await notifier.rejectAction('act_eph_nometa'), isFalse);
      expect(
        container.read(approvalsControllerProvider).errorCode,
        equals(ApprovalsErrorCode.integrityMismatch),
      );
      expect(repo.resolveCalls, isEmpty);

      // UTF-8 Spanish edit must not suffer Latin-1 mojibake.
      final patch = <String, Object?>{'notes': 'Revisión mañana: áéíóúñ'};
      expect(
        await notifier.approveAction('act_eph_utf8', editedPatch: patch),
        isTrue,
      );
      expect(repo.resolveCalls, hasLength(1));
      final call = repo.resolveCalls.first;
      expect(call.editedPatchJson, equals('{"notes":"Revisión mañana: áéíóúñ"}'));
      final expectedMerged = L3Crypto.mergeRfc7396(_sampleCalendarArgs(), patch);
      final expectedEffectiveHex = _canonicalSha256Hex(expectedMerged);
      final payload = L3Crypto.buildApprovalSigningPayload(
        tenantId: 'tnt_alpha',
        actionId: 'act_eph_utf8',
        deviceId: 'dev_01',
        decision: 'APPROVE_EDITED',
        toolName: utf8Action.toolName,
        dataClassification: utf8Action.dataClassification!,
        targetAsciiPunycode: utf8Action.targetAsciiPunycode!,
        originalCanonicalArgsSha256: utf8Action.originalCanonicalArgsSha256!,
        effectiveCanonicalArgsSha256: expectedEffectiveHex,
        challengeNonce: utf8Action.challengeNonce,
        editedPayload: patch,
        expiresAt: utf8Action.expiresAt!,
        clientTimestamp: _fixedNowEpochSecs,
      );
      expect(
        PairingCrypto.verifyEs256DerLowS(
          pubkeySpkiDer: spki,
          digest: _refDomainDigest('nuka-l3-approval-v1', payload),
          signatureDer: Uint8List.fromList(
            base64Decode(call.clientSignatureEs256),
          ),
        ),
        isTrue,
      );
    });
  });

  // -------------------------------------------------------------------------
  // 4. Widget, FLAG_SECURE, Localization (ES/EN), and Accessibility
  // -------------------------------------------------------------------------
  group('ApprovalsInboxPage widget, FLAG_SECURE, ES/EN, and A11y', () {
    testWidgets('enables FLAG_SECURE on mount and disables on dispose', (tester) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      final calls = <bool>[];
      const channel = MethodChannel(FlagSecureChannel.channelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        if (call.method == 'setFlagSecure') {
          final args = call.arguments as Map<dynamic, dynamic>;
          calls.add(args['enabled'] as bool);
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
        debugDefaultTargetPlatformOverride = null;
      });

      final container = ProviderContainer(
        overrides: [
          nukaApiRepositoryProvider.overrideWithValue(
            InMemoryNukaApiRepository(),
          ),
          approvalsClockProvider.overrideWithValue(() => _fixedNowUtc),
        ],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        _buildApprovalsHost(container: container, locale: const Locale('es')),
      );
      await _pumpFrames(tester);
      expect(calls, equals(<bool>[true]));

      // Unmount widget to trigger dispose().
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
      expect(calls, equals(<bool>[true, false]));
    });

    for (final locale in const <Locale>[Locale('es'), Locale('en')]) {
      testWidgets('renders empty state cleanly with zero banned characters (${locale.languageCode})', (
        tester,
      ) async {
        final handle = tester.ensureSemantics();
        try {
          final container = ProviderContainer(
            overrides: [
              nukaApiRepositoryProvider.overrideWithValue(
                InMemoryNukaApiRepository(),
              ),
              approvalsClockProvider.overrideWithValue(() => _fixedNowUtc),
            ],
          );
          addTearDown(container.dispose);

          await tester.pumpWidget(
            _buildApprovalsHost(container: container, locale: locale),
          );
          await _pumpFrames(tester);

          expect(find.byKey(const ValueKey('approvals_empty_state')), findsOneWidget);
          for (final text in _collectVisibleTexts(tester)) {
            expect(
              _bannedCharsPattern.hasMatch(text),
              isFalse,
              reason: 'Banned Unicode/emoji character in "$text"',
            );
          }
          await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
        } finally {
          handle.dispose();
        }
      });

      testWidgets('renders PENDING_REVIEW (Punycode + edit + hash mismatch disable), WAITING_DATA inquiry, and UNKNOWN_EXTERNAL_OUTCOME reconcile (${locale.languageCode})', (
        tester,
      ) async {
        final handle = tester.ensureSemantics();
        try {
          tester.view.devicePixelRatio = 1.0;
          tester.view.physicalSize = const Size(420, 1600);
          addTearDown(tester.view.reset);

          final punyAction = _buildAction(
            actionId: 'act_puny',
            targetDisplay: 'soporte@b\u0430nco.example',
            targetAsciiPunycode: 'soporte@xn--bnco-q4d.example',
          );
          final badHashAction = _buildAction(
            actionId: 'act_bad_hash',
            overrideOriginalSha256Hex: 'a' * 64,
          );
          final waitingAction = _buildAction(
            actionId: 'act_waiting',
            status: 'WAITING_DATA',
            aiInquiry: 'Indica el destinatario exacto.',
          );
          final unknownAction = _buildAction(
            actionId: 'act_unknown',
            status: 'UNKNOWN_EXTERNAL_OUTCOME',
          );

          final repo = _SpyApprovalsRepository(
            initialL3Actions: <L3ActionSummaryDto>[
              punyAction,
              badHashAction,
              waitingAction,
              unknownAction,
            ],
          );
          final signer = SoftwareTestP256Signer.fromSeed(
            Uint8List.fromList(List<int>.filled(32, 0x96)),
          );
          final container = ProviderContainer(
            overrides: [
              nukaApiRepositoryProvider.overrideWithValue(repo),
              hardwareSignerProvider.overrideWithValue(signer),
              approvalsClockProvider.overrideWithValue(() => _fixedNowUtc),
            ],
          );
          addTearDown(container.dispose);

          await tester.pumpWidget(
            _buildApprovalsHost(container: container, locale: locale),
          );
          await _pumpFrames(tester);

          // Punycode warning badge + editable field for APPROVE_EDITED.
          expect(
            find.byKey(const ValueKey('approval_punycode_warning_act_puny')),
            findsOneWidget,
          );
          expect(
            find.byKey(const ValueKey('approval_edit_field_act_puny_summary')),
            findsOneWidget,
          );

          // Integrity mismatch disables Approve button.
          expect(
            find.byKey(const ValueKey('approval_integrity_error_act_bad_hash')),
            findsOneWidget,
          );
          final disabledApproveFinder = find.byKey(
            const ValueKey('approval_approve_button_act_bad_hash'),
          );
          expect(disabledApproveFinder, findsOneWidget);
          final disabledBtn = tester.widget<ButtonStyleButton>(
            disabledApproveFinder,
          );
          expect(disabledBtn.onPressed, isNull);

          // WAITING_DATA inquiry input & submit button.
          expect(
            find.byKey(const ValueKey('approval_inquiry_input_act_waiting')),
            findsOneWidget,
          );
          expect(
            find.byKey(const ValueKey('approval_inquiry_submit_act_waiting')),
            findsOneWidget,
          );

          // UNKNOWN_EXTERNAL_OUTCOME reconcile buttons.
          expect(
            find.byKey(
              const ValueKey('approval_reconcile_executed_act_unknown'),
            ),
            findsOneWidget,
          );
          expect(
            find.byKey(
              const ValueKey('approval_reconcile_not_executed_act_unknown'),
            ),
            findsOneWidget,
          );

          // Zero banned Unicode characters / emojis in rendered UI strings.
          for (final text in _collectVisibleTexts(tester)) {
            expect(
              _bannedCharsPattern.hasMatch(text),
              isFalse,
              reason: 'Banned Unicode/emoji character in "$text"',
            );
          }

          await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
          await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
        } finally {
          handle.dispose();
        }
      });
    }
  });
}
