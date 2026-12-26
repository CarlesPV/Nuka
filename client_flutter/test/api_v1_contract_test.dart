import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';

Map<String, dynamic> _loadOpenApiSpec() {
  final parentPath = File('../contracts/openapi.v1.json');
  final localPath = File('contracts/openapi.v1.json');
  final file = parentPath.existsSync() ? parentPath : localPath;
  if (!file.existsSync()) {
    throw StateError(
      'Missing frozen OpenAPI spec at ${parentPath.path} or ${localPath.path}',
    );
  }
  return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
}

Map<String, dynamic> _sampleSeal() => {
  'tenant_id': 'tnt_parity',
  'epoch_id': 1,
  'seal_reason': 'GENESIS',
  'prev_seal_hash': '0' * 64,
  'last_purged_audit_id': 0,
  'last_purged_entry_mac': '0' * 64,
  'audit_key_epoch': 1,
  'sealed_at': '2026-12-26T00:00:00Z',
  'server_sig_ed25519': 'AAAA',
};

Map<String, dynamic> _sampleCheckpoint() => {
  'max_id': 1,
  'epoch_id': 1,
  'audit_key_epoch': 1,
  'entry_mac': 'a' * 64,
  'server_sig_ed25519': 'BBBB',
};

void _expectSchemaParity({
  required String schemaName,
  required Map<String, dynamic> schemas,
  required Map<String, dynamic> sampleJson,
  required dynamic Function(Map<String, dynamic>) fromJson,
  required Map<String, dynamic> Function(dynamic) toJson,
}) {
  final schema = schemas[schemaName] as Map<String, dynamic>?;
  expect(schema, isNotNull, reason: 'Missing schema $schemaName in openapi.v1.json');

  final properties = (schema!['properties'] as Map<String, dynamic>).keys.toSet();
  final requiredFields = (schema['required'] as List<dynamic>? ?? const <dynamic>[])
      .cast<String>()
      .toSet();

  // Round-trip parity and exact field set.
  final dto = fromJson(sampleJson);
  final roundTripped = toJson(dto);
  expect(
    roundTripped.keys.toSet(),
    equals(properties),
    reason: '$schemaName toJson keys must match OpenAPI properties',
  );
  expect(roundTripped, equals(sampleJson), reason: '$schemaName round-trip mismatch');

  if (sampleJson.containsKey('v')) {
    expect(roundTripped['v'], equals(1));
    final badVersion = Map<String, dynamic>.from(sampleJson)..['v'] = 2;
    expect(
      () => fromJson(badVersion),
      throwsFormatException,
      reason: '$schemaName must reject v != 1',
    );
  }

  // Negative check: removing any required field must throw FormatException.
  for (final reqKey in requiredFields) {
    final missing = Map<String, dynamic>.from(sampleJson)..remove(reqKey);
    expect(
      () => fromJson(missing),
      throwsFormatException,
      reason: '$schemaName must reject missing required field "$reqKey"',
    );
  }

  // Negative check: unknown extra field must throw FormatException.
  final withExtra = Map<String, dynamic>.from(sampleJson)..['unexpected_extra'] = 'x';
  expect(
    () => fromJson(withExtra),
    throwsFormatException,
    reason: '$schemaName must reject unknown fields',
  );
}

void main() {
  late Map<String, dynamic> spec;
  late Map<String, dynamic> schemas;

  setUpAll(() {
    spec = _loadOpenApiSpec();
    schemas = (spec['components'] as Map<String, dynamic>)['schemas'] as Map<String, dynamic>;
  });

  test('frozen OpenAPI spec is 3.1.0 and marks required F0 endpoints implemented', () {
    expect(spec['openapi'], equals('3.1.0'));
    expect((spec['info'] as Map<String, dynamic>)['version'], equals('5.4.0'));

    final paths = spec['paths'] as Map<String, dynamic>;
    const f0Ops = <(String, String)>[
      ('/healthz', 'get'),
      ('/readyz', 'get'),
      ('/api/v1/audit/epochs', 'get'),
      ('/api/v1/audit/dr-challenge', 'post'),
      ('/api/v1/audit/dr-ack', 'post'),
    ];
    for (final (path, method) in f0Ops) {
      final pathItem = paths[path] as Map<String, dynamic>?;
      expect(pathItem, isNotNull, reason: 'Missing F0 path $path');
      final op = pathItem![method] as Map<String, dynamic>?;
      expect(op, isNotNull, reason: 'Missing F0 method $method on $path');
      expect(op!['x-nuka-phase'], equals('F0'));
      expect(op['x-nuka-status'], equals('implemented'));
    }
  });

  test('all mirrored Dart DTOs maintain exact OpenAPI 3.1 schema parity', () {
    _expectSchemaParity(
      schemaName: 'ProblemDetails',
      schemas: schemas,
      sampleJson: {
        'type': 'https://nuka.local/problems/unauthorized',
        'title': 'Unauthorized',
        'status': 401,
        'detail': 'missing bearer token',
        'trace_id': 'tr_0000000000000001',
      },
      fromJson: ProblemDetailsDto.fromJson,
      toJson: (d) => (d as ProblemDetailsDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'HealthzResponse',
      schemas: schemas,
      sampleJson: {
        'v': 1,
        'status': 'ok',
        'version': '5.4.0',
        'sku': 'sku-personal',
      },
      fromJson: HealthzResponseDto.fromJson,
      toJson: (d) => (d as HealthzResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'ReadyzResponse',
      schemas: schemas,
      sampleJson: {
        'v': 1,
        'status': 'ready',
        'vault_ready': true,
        'ephemeral_ready': true,
        'audit_epoch_id': 1,
      },
      fromJson: ReadyzResponseDto.fromJson,
      toJson: (d) => (d as ReadyzResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'AuditSealDto',
      schemas: schemas,
      sampleJson: _sampleSeal(),
      fromJson: AuditSealDto.fromJson,
      toJson: (d) => (d as AuditSealDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'AuditCheckpointDto',
      schemas: schemas,
      sampleJson: _sampleCheckpoint(),
      fromJson: AuditCheckpointDto.fromJson,
      toJson: (d) => (d as AuditCheckpointDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'AuditEpochsResponse',
      schemas: schemas,
      sampleJson: {
        'v': 1,
        'seals': [_sampleSeal()],
        'next_cursor': null,
        'audit_checkpoint': _sampleCheckpoint(),
      },
      fromJson: AuditEpochsResponseDto.fromJson,
      toJson: (d) => (d as AuditEpochsResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'DrChallengeRequest',
      schemas: schemas,
      sampleJson: {'client_prev_known_epoch': 1},
      fromJson: DrChallengeRequestDto.fromJson,
      toJson: (d) => (d as DrChallengeRequestDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'DrChallengeResponse',
      schemas: schemas,
      sampleJson: {
        'v': 1,
        'tenant_id': 'tnt_parity',
        'restored_epoch_id': 1,
        'client_prev_known_epoch': 1,
        'new_epoch_id': 2,
        'dr_challenge_nonce': 'f' * 64,
        'expires_at': '2026-12-26T00:05:00Z',
      },
      fromJson: DrChallengeResponseDto.fromJson,
      toJson: (d) => (d as DrChallengeResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'DrAckRequest',
      schemas: schemas,
      sampleJson: {
        'v': 1,
        'tenant_id': 'tnt_parity',
        'restored_epoch_id': 1,
        'client_prev_known_epoch': 1,
        'new_epoch_id': 2,
        'dr_challenge_nonce': 'f' * 64,
        'client_timestamp': 1798200000,
        'client_signature_es256': 'MEQCIA==',
      },
      fromJson: DrAckRequestDto.fromJson,
      toJson: (d) => (d as DrAckRequestDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'DrAckResponse',
      schemas: schemas,
      sampleJson: {
        'v': 1,
        'seal': _sampleSeal(),
        'audit_checkpoint': _sampleCheckpoint(),
      },
      fromJson: DrAckResponseDto.fromJson,
      toJson: (d) => (d as DrAckResponseDto).toJson(),
    );
  });

  test('Dart DTOs enforce HTTP status and epoch numeric bounds', () {
    final baseProblem = <String, dynamic>{
      'type': 'https://nuka.local/problems/unauthorized',
      'title': 'Unauthorized',
      'status': 401,
      'detail': 'missing bearer token',
      'trace_id': 'tr_0000000000000001',
    };
    for (final badStatus in <int>[0, 99, 600]) {
      expect(
        () => ProblemDetailsDto.fromJson({...baseProblem, 'status': badStatus}),
        throwsFormatException,
      );
    }

    expect(
      () => ReadyzResponseDto.fromJson({
        'v': 1,
        'status': 'ready',
        'vault_ready': true,
        'ephemeral_ready': true,
        'audit_epoch_id': 0,
      }),
      throwsFormatException,
    );

    expect(
      () => AuditSealDto.fromJson({..._sampleSeal(), 'epoch_id': 0}),
      throwsFormatException,
    );
    expect(
      () => AuditSealDto.fromJson({..._sampleSeal(), 'last_purged_audit_id': -1}),
      throwsFormatException,
    );
    expect(
      () => AuditSealDto.fromJson({..._sampleSeal(), 'audit_key_epoch': -1}),
      throwsFormatException,
    );
    expect(
      () => AuditSealDto.fromJson({
        ..._sampleSeal(),
        'audit_key_epoch': 0x100000000,
      }),
      throwsFormatException,
    );

    expect(
      () => AuditCheckpointDto.fromJson({..._sampleCheckpoint(), 'max_id': -1}),
      throwsFormatException,
    );
    expect(
      () => AuditCheckpointDto.fromJson({..._sampleCheckpoint(), 'epoch_id': 0}),
      throwsFormatException,
    );
    expect(
      () => AuditCheckpointDto.fromJson({
        ..._sampleCheckpoint(),
        'audit_key_epoch': 0x100000000,
      }),
      throwsFormatException,
    );

    expect(
      () => DrChallengeRequestDto.fromJson({'client_prev_known_epoch': -1}),
      throwsFormatException,
    );

    final baseChal = <String, dynamic>{
      'v': 1,
      'tenant_id': 'tnt_parity',
      'restored_epoch_id': 1,
      'client_prev_known_epoch': 1,
      'new_epoch_id': 2,
      'dr_challenge_nonce': 'f' * 64,
      'expires_at': '2026-12-26T00:05:00Z',
    };
    expect(
      () => DrChallengeResponseDto.fromJson({...baseChal, 'restored_epoch_id': 0}),
      throwsFormatException,
    );
    expect(
      () => DrChallengeResponseDto.fromJson({
        ...baseChal,
        'client_prev_known_epoch': -1,
      }),
      throwsFormatException,
    );
    expect(
      () => DrChallengeResponseDto.fromJson({...baseChal, 'new_epoch_id': 0}),
      throwsFormatException,
    );

    final baseAck = <String, dynamic>{
      'v': 1,
      'tenant_id': 'tnt_parity',
      'restored_epoch_id': 1,
      'client_prev_known_epoch': 1,
      'new_epoch_id': 2,
      'dr_challenge_nonce': 'f' * 64,
      'client_timestamp': 1798200000,
      'client_signature_es256': 'MEQCIA==',
    };
    expect(
      () => DrAckRequestDto.fromJson({...baseAck, 'restored_epoch_id': 0}),
      throwsFormatException,
    );
    expect(
      () => DrAckRequestDto.fromJson({...baseAck, 'client_prev_known_epoch': -1}),
      throwsFormatException,
    );
    expect(
      () => DrAckRequestDto.fromJson({...baseAck, 'new_epoch_id': 0}),
      throwsFormatException,
    );
  });
}
