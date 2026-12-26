// Mirrored Dart DTOs matching frozen `contracts/openapi.v1.json` (Nuka v5.4.0).
// Pure Dart with zero external dependencies. All DTOs enforce strict v == 1,
// required field presence, exact type checking, and unknown-field rejection.

void _validateKeys(
  Map<String, dynamic> json,
  Set<String> allowedKeys,
  Set<String> requiredKeys,
  String schemaName,
) {
  for (final key in json.keys) {
    if (!allowedKeys.contains(key)) {
      throw FormatException('$schemaName: unexpected field "$key"');
    }
  }
  for (final req in requiredKeys) {
    if (!json.containsKey(req)) {
      throw FormatException('$schemaName: missing required field "$req"');
    }
  }
}

int _requireV1(Map<String, dynamic> json, String schemaName) {
  final value = json['v'];
  if (value is! int || value != 1) {
    throw FormatException('$schemaName: field "v" must be integer 1');
  }
  return value;
}

String _requireString(Map<String, dynamic> json, String key, String schemaName) {
  final value = json[key];
  if (value is! String) {
    throw FormatException('$schemaName: field "$key" must be a String');
  }
  return value;
}

int _requireInt(
  Map<String, dynamic> json,
  String key,
  String schemaName, {
  int? min,
  int? max,
}) {
  final value = json[key];
  if (value is! int) {
    throw FormatException('$schemaName: field "$key" must be an int');
  }
  if (min != null && value < min) {
    throw FormatException('$schemaName: field "$key" must be >= $min');
  }
  if (max != null && value > max) {
    throw FormatException('$schemaName: field "$key" must be <= $max');
  }
  return value;
}

int? _optionalNullableInt(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  if (!json.containsKey(key) || json[key] == null) {
    return null;
  }
  final value = json[key];
  if (value is! int) {
    throw FormatException('$schemaName: field "$key" must be an int or null');
  }
  return value;
}

bool _requireBool(Map<String, dynamic> json, String key, String schemaName) {
  final value = json[key];
  if (value is! bool) {
    throw FormatException('$schemaName: field "$key" must be a bool');
  }
  return value;
}

Map<String, dynamic> _requireObject(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  final value = json[key];
  if (value is! Map<String, dynamic>) {
    throw FormatException('$schemaName: field "$key" must be a JSON object');
  }
  return value;
}

List<Map<String, dynamic>> _requireObjectList(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  final value = json[key];
  if (value is! List<dynamic>) {
    throw FormatException('$schemaName: field "$key" must be a JSON list');
  }
  final out = <Map<String, dynamic>>[];
  for (final item in value) {
    if (item is! Map<String, dynamic>) {
      throw FormatException(
        '$schemaName: field "$key" elements must be JSON objects',
      );
    }
    out.add(item);
  }
  return out;
}

class ProblemDetailsDto {
  const ProblemDetailsDto({
    required this.type,
    required this.title,
    required this.status,
    required this.detail,
    required this.traceId,
  });

  factory ProblemDetailsDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'ProblemDetails';
    const keys = <String>{'type', 'title', 'status', 'detail', 'trace_id'};
    _validateKeys(json, keys, keys, schemaName);
    return ProblemDetailsDto(
      type: _requireString(json, 'type', schemaName),
      title: _requireString(json, 'title', schemaName),
      status: _requireInt(json, 'status', schemaName, min: 100, max: 599),
      detail: _requireString(json, 'detail', schemaName),
      traceId: _requireString(json, 'trace_id', schemaName),
    );
  }

  final String type;
  final String title;
  final int status;
  final String detail;
  final String traceId;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'type': type,
        'title': title,
        'status': status,
        'detail': detail,
        'trace_id': traceId,
      };
}

class HealthzResponseDto {
  const HealthzResponseDto({
    required this.v,
    required this.status,
    required this.version,
    required this.sku,
  });

  factory HealthzResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'HealthzResponse';
    const keys = <String>{'v', 'status', 'version', 'sku'};
    _validateKeys(json, keys, keys, schemaName);
    return HealthzResponseDto(
      v: _requireV1(json, schemaName),
      status: _requireString(json, 'status', schemaName),
      version: _requireString(json, 'version', schemaName),
      sku: _requireString(json, 'sku', schemaName),
    );
  }

  final int v;
  final String status;
  final String version;
  final String sku;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'status': status,
        'version': version,
        'sku': sku,
      };
}

class ReadyzResponseDto {
  const ReadyzResponseDto({
    required this.v,
    required this.status,
    required this.vaultReady,
    required this.ephemeralReady,
    required this.auditEpochId,
  });

  factory ReadyzResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'ReadyzResponse';
    const keys = <String>{
      'v',
      'status',
      'vault_ready',
      'ephemeral_ready',
      'audit_epoch_id',
    };
    _validateKeys(json, keys, keys, schemaName);
    return ReadyzResponseDto(
      v: _requireV1(json, schemaName),
      status: _requireString(json, 'status', schemaName),
      vaultReady: _requireBool(json, 'vault_ready', schemaName),
      ephemeralReady: _requireBool(json, 'ephemeral_ready', schemaName),
      auditEpochId: _requireInt(json, 'audit_epoch_id', schemaName, min: 1),
    );
  }

  final int v;
  final String status;
  final bool vaultReady;
  final bool ephemeralReady;
  final int auditEpochId;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'status': status,
        'vault_ready': vaultReady,
        'ephemeral_ready': ephemeralReady,
        'audit_epoch_id': auditEpochId,
      };
}

class AuditSealDto {
  const AuditSealDto({
    required this.tenantId,
    required this.epochId,
    required this.sealReason,
    required this.prevSealHash,
    required this.lastPurgedAuditId,
    required this.lastPurgedEntryMac,
    required this.auditKeyEpoch,
    required this.sealedAt,
    required this.serverSigEd25519,
  });

  factory AuditSealDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AuditSealDto';
    const keys = <String>{
      'tenant_id',
      'epoch_id',
      'seal_reason',
      'prev_seal_hash',
      'last_purged_audit_id',
      'last_purged_entry_mac',
      'audit_key_epoch',
      'sealed_at',
      'server_sig_ed25519',
    };
    _validateKeys(json, keys, keys, schemaName);
    return AuditSealDto(
      tenantId: _requireString(json, 'tenant_id', schemaName),
      epochId: _requireInt(json, 'epoch_id', schemaName, min: 1),
      sealReason: _requireString(json, 'seal_reason', schemaName),
      prevSealHash: _requireString(json, 'prev_seal_hash', schemaName),
      lastPurgedAuditId: _requireInt(
        json,
        'last_purged_audit_id',
        schemaName,
        min: 0,
      ),
      lastPurgedEntryMac: _requireString(json, 'last_purged_entry_mac', schemaName),
      auditKeyEpoch: _requireInt(
        json,
        'audit_key_epoch',
        schemaName,
        min: 0,
        max: 0xFFFFFFFF,
      ),
      sealedAt: _requireString(json, 'sealed_at', schemaName),
      serverSigEd25519: _requireString(json, 'server_sig_ed25519', schemaName),
    );
  }

  final String tenantId;
  final int epochId;
  final String sealReason;
  final String prevSealHash;
  final int lastPurgedAuditId;
  final String lastPurgedEntryMac;
  final int auditKeyEpoch;
  final String sealedAt;
  final String serverSigEd25519;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'tenant_id': tenantId,
        'epoch_id': epochId,
        'seal_reason': sealReason,
        'prev_seal_hash': prevSealHash,
        'last_purged_audit_id': lastPurgedAuditId,
        'last_purged_entry_mac': lastPurgedEntryMac,
        'audit_key_epoch': auditKeyEpoch,
        'sealed_at': sealedAt,
        'server_sig_ed25519': serverSigEd25519,
      };
}

class AuditCheckpointDto {
  const AuditCheckpointDto({
    required this.maxId,
    required this.epochId,
    required this.auditKeyEpoch,
    required this.entryMac,
    required this.serverSigEd25519,
  });

  factory AuditCheckpointDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AuditCheckpointDto';
    const keys = <String>{
      'max_id',
      'epoch_id',
      'audit_key_epoch',
      'entry_mac',
      'server_sig_ed25519',
    };
    _validateKeys(json, keys, keys, schemaName);
    return AuditCheckpointDto(
      maxId: _requireInt(json, 'max_id', schemaName, min: 0),
      epochId: _requireInt(json, 'epoch_id', schemaName, min: 1),
      auditKeyEpoch: _requireInt(
        json,
        'audit_key_epoch',
        schemaName,
        min: 0,
        max: 0xFFFFFFFF,
      ),
      entryMac: _requireString(json, 'entry_mac', schemaName),
      serverSigEd25519: _requireString(json, 'server_sig_ed25519', schemaName),
    );
  }

  final int maxId;
  final int epochId;
  final int auditKeyEpoch;
  final String entryMac;
  final String serverSigEd25519;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'max_id': maxId,
        'epoch_id': epochId,
        'audit_key_epoch': auditKeyEpoch,
        'entry_mac': entryMac,
        'server_sig_ed25519': serverSigEd25519,
      };
}

class AuditEpochsResponseDto {
  const AuditEpochsResponseDto({
    required this.v,
    required this.seals,
    required this.auditCheckpoint,
    this.nextCursor,
  });

  factory AuditEpochsResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AuditEpochsResponse';
    const allowed = <String>{'v', 'seals', 'next_cursor', 'audit_checkpoint'};
    const required = <String>{'v', 'seals', 'audit_checkpoint'};
    _validateKeys(json, allowed, required, schemaName);
    final sealsRaw = _requireObjectList(json, 'seals', schemaName);
    final checkpointRaw = _requireObject(json, 'audit_checkpoint', schemaName);
    return AuditEpochsResponseDto(
      v: _requireV1(json, schemaName),
      seals: sealsRaw.map(AuditSealDto.fromJson).toList(growable: false),
      nextCursor: _optionalNullableInt(json, 'next_cursor', schemaName),
      auditCheckpoint: AuditCheckpointDto.fromJson(checkpointRaw),
    );
  }

  final int v;
  final List<AuditSealDto> seals;
  final int? nextCursor;
  final AuditCheckpointDto auditCheckpoint;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'seals': seals.map((s) => s.toJson()).toList(growable: false),
        'next_cursor': nextCursor,
        'audit_checkpoint': auditCheckpoint.toJson(),
      };
}

class DrChallengeRequestDto {
  const DrChallengeRequestDto({
    required this.clientPrevKnownEpoch,
  });

  factory DrChallengeRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DrChallengeRequest';
    const keys = <String>{'client_prev_known_epoch'};
    _validateKeys(json, keys, keys, schemaName);
    return DrChallengeRequestDto(
      clientPrevKnownEpoch: _requireInt(
        json,
        'client_prev_known_epoch',
        schemaName,
        min: 0,
      ),
    );
  }

  final int clientPrevKnownEpoch;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'client_prev_known_epoch': clientPrevKnownEpoch,
      };
}

class DrChallengeResponseDto {
  const DrChallengeResponseDto({
    required this.v,
    required this.tenantId,
    required this.restoredEpochId,
    required this.clientPrevKnownEpoch,
    required this.newEpochId,
    required this.drChallengeNonce,
    required this.expiresAt,
  });

  factory DrChallengeResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DrChallengeResponse';
    const keys = <String>{
      'v',
      'tenant_id',
      'restored_epoch_id',
      'client_prev_known_epoch',
      'new_epoch_id',
      'dr_challenge_nonce',
      'expires_at',
    };
    _validateKeys(json, keys, keys, schemaName);
    return DrChallengeResponseDto(
      v: _requireV1(json, schemaName),
      tenantId: _requireString(json, 'tenant_id', schemaName),
      restoredEpochId: _requireInt(json, 'restored_epoch_id', schemaName, min: 1),
      clientPrevKnownEpoch: _requireInt(
        json,
        'client_prev_known_epoch',
        schemaName,
        min: 0,
      ),
      newEpochId: _requireInt(json, 'new_epoch_id', schemaName, min: 1),
      drChallengeNonce: _requireString(json, 'dr_challenge_nonce', schemaName),
      expiresAt: _requireString(json, 'expires_at', schemaName),
    );
  }

  final int v;
  final String tenantId;
  final int restoredEpochId;
  final int clientPrevKnownEpoch;
  final int newEpochId;
  final String drChallengeNonce;
  final String expiresAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'tenant_id': tenantId,
        'restored_epoch_id': restoredEpochId,
        'client_prev_known_epoch': clientPrevKnownEpoch,
        'new_epoch_id': newEpochId,
        'dr_challenge_nonce': drChallengeNonce,
        'expires_at': expiresAt,
      };
}

class DrAckRequestDto {
  const DrAckRequestDto({
    required this.v,
    required this.tenantId,
    required this.restoredEpochId,
    required this.clientPrevKnownEpoch,
    required this.newEpochId,
    required this.drChallengeNonce,
    required this.clientTimestamp,
    required this.clientSignatureEs256,
  });

  factory DrAckRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DrAckRequest';
    const keys = <String>{
      'v',
      'tenant_id',
      'restored_epoch_id',
      'client_prev_known_epoch',
      'new_epoch_id',
      'dr_challenge_nonce',
      'client_timestamp',
      'client_signature_es256',
    };
    _validateKeys(json, keys, keys, schemaName);
    return DrAckRequestDto(
      v: _requireV1(json, schemaName),
      tenantId: _requireString(json, 'tenant_id', schemaName),
      restoredEpochId: _requireInt(json, 'restored_epoch_id', schemaName, min: 1),
      clientPrevKnownEpoch: _requireInt(
        json,
        'client_prev_known_epoch',
        schemaName,
        min: 0,
      ),
      newEpochId: _requireInt(json, 'new_epoch_id', schemaName, min: 1),
      drChallengeNonce: _requireString(json, 'dr_challenge_nonce', schemaName),
      clientTimestamp: _requireInt(json, 'client_timestamp', schemaName),
      clientSignatureEs256:
          _requireString(json, 'client_signature_es256', schemaName),
    );
  }

  final int v;
  final String tenantId;
  final int restoredEpochId;
  final int clientPrevKnownEpoch;
  final int newEpochId;
  final String drChallengeNonce;
  final int clientTimestamp;
  final String clientSignatureEs256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'tenant_id': tenantId,
        'restored_epoch_id': restoredEpochId,
        'client_prev_known_epoch': clientPrevKnownEpoch,
        'new_epoch_id': newEpochId,
        'dr_challenge_nonce': drChallengeNonce,
        'client_timestamp': clientTimestamp,
        'client_signature_es256': clientSignatureEs256,
      };
}

class DrAckResponseDto {
  const DrAckResponseDto({
    required this.v,
    required this.seal,
    required this.auditCheckpoint,
  });

  factory DrAckResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DrAckResponse';
    const keys = <String>{'v', 'seal', 'audit_checkpoint'};
    _validateKeys(json, keys, keys, schemaName);
    return DrAckResponseDto(
      v: _requireV1(json, schemaName),
      seal: AuditSealDto.fromJson(_requireObject(json, 'seal', schemaName)),
      auditCheckpoint: AuditCheckpointDto.fromJson(
        _requireObject(json, 'audit_checkpoint', schemaName),
      ),
    );
  }

  final int v;
  final AuditSealDto seal;
  final AuditCheckpointDto auditCheckpoint;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'seal': seal.toJson(),
        'audit_checkpoint': auditCheckpoint.toJson(),
      };
}
