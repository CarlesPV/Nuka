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

// ============================================================================
// F1A Step 2B DTOs (exact parity with frozen `contracts/openapi.v1.json`).
// ============================================================================

String? _optionalNullableString(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  if (!json.containsKey(key) || json[key] == null) {
    return null;
  }
  final value = json[key];
  if (value is! String) {
    throw FormatException('$schemaName: field "$key" must be a String or null');
  }
  return value;
}

List<String> _requireStringList(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  final value = json[key];
  if (value is! List<dynamic>) {
    throw FormatException('$schemaName: field "$key" must be a JSON list');
  }
  final out = <String>[];
  for (final item in value) {
    if (item is! String) {
      throw FormatException(
        '$schemaName: field "$key" elements must be Strings',
      );
    }
    out.add(item);
  }
  return List<String>.unmodifiable(out);
}

class SupportedLanguageDto {
  const SupportedLanguageDto({
    required this.code,
    required this.sttSla,
    required this.ttsNative,
    required this.piiNerVerified,
  });

  factory SupportedLanguageDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'SupportedLanguageDto';
    const keys = <String>{
      'code',
      'stt_sla',
      'tts_native',
      'pii_ner_verified',
    };
    _validateKeys(json, keys, keys, schemaName);
    return SupportedLanguageDto(
      code: _requireString(json, 'code', schemaName),
      sttSla: _requireString(json, 'stt_sla', schemaName),
      ttsNative: _requireBool(json, 'tts_native', schemaName),
      piiNerVerified: _requireBool(json, 'pii_ner_verified', schemaName),
    );
  }

  final String code;
  final String sttSla;
  final bool ttsNative;
  final bool piiNerVerified;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'code': code,
        'stt_sla': sttSla,
        'tts_native': ttsNative,
        'pii_ner_verified': piiNerVerified,
      };
}

class CapabilitiesResponseDto {
  const CapabilitiesResponseDto({
    required this.v,
    required this.sku,
    required this.activePacks,
    required this.supportedLanguages,
  });

  factory CapabilitiesResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'CapabilitiesResponse';
    const keys = <String>{
      'v',
      'sku',
      'active_packs',
      'supported_languages',
    };
    _validateKeys(json, keys, keys, schemaName);
    final langsRaw = _requireObjectList(json, 'supported_languages', schemaName);
    return CapabilitiesResponseDto(
      v: _requireV1(json, schemaName),
      sku: _requireString(json, 'sku', schemaName),
      activePacks: _requireStringList(json, 'active_packs', schemaName),
      supportedLanguages: langsRaw
          .map(SupportedLanguageDto.fromJson)
          .toList(growable: false),
    );
  }

  final int v;
  final String sku;
  final List<String> activePacks;
  final List<SupportedLanguageDto> supportedLanguages;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'sku': sku,
        'active_packs': activePacks,
        'supported_languages':
            supportedLanguages.map((l) => l.toJson()).toList(growable: false),
      };
}

class ConversationCreateRequestDto {
  const ConversationCreateRequestDto({
    required this.v,
    this.title,
  });

  factory ConversationCreateRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'ConversationCreateRequest';
    const allowed = <String>{'v', 'title'};
    const required = <String>{'v'};
    _validateKeys(json, allowed, required, schemaName);
    return ConversationCreateRequestDto(
      v: _requireV1(json, schemaName),
      title: _optionalNullableString(json, 'title', schemaName),
    );
  }

  final int v;
  final String? title;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'title': title,
      };
}

class ConversationSummaryDto {
  const ConversationSummaryDto({
    required this.conversationId,
    required this.isTainted,
    required this.createdAt,
  });

  factory ConversationSummaryDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'ConversationSummaryDto';
    const keys = <String>{'conversation_id', 'is_tainted', 'created_at'};
    _validateKeys(json, keys, keys, schemaName);
    return ConversationSummaryDto(
      conversationId: _requireString(json, 'conversation_id', schemaName),
      isTainted: _requireBool(json, 'is_tainted', schemaName),
      createdAt: _requireString(json, 'created_at', schemaName),
    );
  }

  final String conversationId;
  final bool isTainted;
  final String createdAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'conversation_id': conversationId,
        'is_tainted': isTainted,
        'created_at': createdAt,
      };
}

class ConversationListResponseDto {
  const ConversationListResponseDto({
    required this.v,
    required this.conversations,
    this.nextCursor,
  });

  factory ConversationListResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'ConversationListResponse';
    const allowed = <String>{'v', 'conversations', 'next_cursor'};
    const required = <String>{'v', 'conversations'};
    _validateKeys(json, allowed, required, schemaName);
    final raw = _requireObjectList(json, 'conversations', schemaName);
    return ConversationListResponseDto(
      v: _requireV1(json, schemaName),
      conversations:
          raw.map(ConversationSummaryDto.fromJson).toList(growable: false),
      nextCursor: _optionalNullableString(json, 'next_cursor', schemaName),
    );
  }

  final int v;
  final List<ConversationSummaryDto> conversations;
  final String? nextCursor;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'conversations':
            conversations.map((c) => c.toJson()).toList(growable: false),
        'next_cursor': nextCursor,
      };
}

class MessageDto {
  const MessageDto({
    required this.messageId,
    required this.role,
    required this.content,
    required this.isTainted,
    required this.createdAt,
  });

  factory MessageDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'MessageDto';
    const keys = <String>{
      'message_id',
      'role',
      'content',
      'is_tainted',
      'created_at',
    };
    _validateKeys(json, keys, keys, schemaName);
    return MessageDto(
      messageId: _requireString(json, 'message_id', schemaName),
      role: _requireString(json, 'role', schemaName),
      content: _requireString(json, 'content', schemaName),
      isTainted: _requireBool(json, 'is_tainted', schemaName),
      createdAt: _requireString(json, 'created_at', schemaName),
    );
  }

  final String messageId;
  final String role;
  final String content;
  final bool isTainted;
  final String createdAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'message_id': messageId,
        'role': role,
        'content': content,
        'is_tainted': isTainted,
        'created_at': createdAt,
      };
}

class MessageListResponseDto {
  const MessageListResponseDto({
    required this.v,
    required this.messages,
    this.nextCursor,
  });

  factory MessageListResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'MessageListResponse';
    const allowed = <String>{'v', 'messages', 'next_cursor'};
    const required = <String>{'v', 'messages'};
    _validateKeys(json, allowed, required, schemaName);
    final raw = _requireObjectList(json, 'messages', schemaName);
    return MessageListResponseDto(
      v: _requireV1(json, schemaName),
      messages: raw.map(MessageDto.fromJson).toList(growable: false),
      nextCursor: _optionalNullableString(json, 'next_cursor', schemaName),
    );
  }

  final int v;
  final List<MessageDto> messages;
  final String? nextCursor;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'messages': messages.map((m) => m.toJson()).toList(growable: false),
        'next_cursor': nextCursor,
      };
}

class MemorySummaryDto {
  const MemorySummaryDto({
    required this.memoryId,
    required this.content,
    required this.confirmed,
    required this.updatedAt,
  });

  factory MemorySummaryDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'MemorySummaryDto';
    const keys = <String>{'memory_id', 'content', 'confirmed', 'updated_at'};
    _validateKeys(json, keys, keys, schemaName);
    return MemorySummaryDto(
      memoryId: _requireString(json, 'memory_id', schemaName),
      content: _requireString(json, 'content', schemaName),
      confirmed: _requireBool(json, 'confirmed', schemaName),
      updatedAt: _requireString(json, 'updated_at', schemaName),
    );
  }

  final String memoryId;
  final String content;
  final bool confirmed;
  final String updatedAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'memory_id': memoryId,
        'content': content,
        'confirmed': confirmed,
        'updated_at': updatedAt,
      };
}

class MemoryListResponseDto {
  const MemoryListResponseDto({
    required this.v,
    required this.memories,
    this.nextCursor,
  });

  factory MemoryListResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'MemoryListResponse';
    const allowed = <String>{'v', 'memories', 'next_cursor'};
    const required = <String>{'v', 'memories'};
    _validateKeys(json, allowed, required, schemaName);
    final raw = _requireObjectList(json, 'memories', schemaName);
    return MemoryListResponseDto(
      v: _requireV1(json, schemaName),
      memories: raw.map(MemorySummaryDto.fromJson).toList(growable: false),
      nextCursor: _optionalNullableString(json, 'next_cursor', schemaName),
    );
  }

  final int v;
  final List<MemorySummaryDto> memories;
  final String? nextCursor;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'memories': memories.map((m) => m.toJson()).toList(growable: false),
        'next_cursor': nextCursor,
      };
}

class MemoryUpdateRequestDto {
  const MemoryUpdateRequestDto({
    required this.v,
    required this.memoryId,
    required this.content,
  });

  factory MemoryUpdateRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'MemoryUpdateRequest';
    const keys = <String>{'v', 'memory_id', 'content'};
    _validateKeys(json, keys, keys, schemaName);
    return MemoryUpdateRequestDto(
      v: _requireV1(json, schemaName),
      memoryId: _requireString(json, 'memory_id', schemaName),
      content: _requireString(json, 'content', schemaName),
    );
  }

  final int v;
  final String memoryId;
  final String content;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'memory_id': memoryId,
        'content': content,
      };
}

class RuleListResponseDto {
  const RuleListResponseDto({
    required this.v,
    required this.rulesJson,
    this.nextCursor,
  });

  factory RuleListResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'RuleListResponse';
    const allowed = <String>{'v', 'rules_json', 'next_cursor'};
    const required = <String>{'v', 'rules_json'};
    _validateKeys(json, allowed, required, schemaName);
    return RuleListResponseDto(
      v: _requireV1(json, schemaName),
      rulesJson: _requireStringList(json, 'rules_json', schemaName),
      nextCursor: _optionalNullableString(json, 'next_cursor', schemaName),
    );
  }

  final int v;
  final List<String> rulesJson;
  final String? nextCursor;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'rules_json': rulesJson,
        'next_cursor': nextCursor,
      };
}

class RulePutRequestDto {
  const RulePutRequestDto({
    required this.v,
    this.ruleId,
    required this.maxAutonomyLevel,
    this.quietHoursJson,
  });

  factory RulePutRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'RulePutRequest';
    const allowed = <String>{
      'v',
      'rule_id',
      'max_autonomy_level',
      'quiet_hours_json',
    };
    const required = <String>{'v', 'max_autonomy_level'};
    _validateKeys(json, allowed, required, schemaName);
    return RulePutRequestDto(
      v: _requireV1(json, schemaName),
      ruleId: _optionalNullableString(json, 'rule_id', schemaName),
      maxAutonomyLevel: _requireString(json, 'max_autonomy_level', schemaName),
      quietHoursJson: _optionalNullableString(json, 'quiet_hours_json', schemaName),
    );
  }

  final int v;
  final String? ruleId;
  final String maxAutonomyLevel;
  final String? quietHoursJson;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'rule_id': ruleId,
        'max_autonomy_level': maxAutonomyLevel,
        'quiet_hours_json': quietHoursJson,
      };
}

const Set<String> _allowedAiAbuseCategories = <String>{
  'harmful_content',
  'pii_leak',
  'prompt_injection',
  'bias_or_harassment',
  'impersonation',
  'other',
};

class AiAbuseReportRequestDto {
  const AiAbuseReportRequestDto({
    required this.v,
    required this.category,
    this.note0Pii,
    this.traceIdRef,
  });

  factory AiAbuseReportRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AiAbuseReportRequest';
    const allowed = <String>{'v', 'category', 'note_0pii', 'trace_id_ref'};
    const required = <String>{'v', 'category'};
    _validateKeys(json, allowed, required, schemaName);
    final category = _requireString(json, 'category', schemaName);
    if (!_allowedAiAbuseCategories.contains(category)) {
      throw FormatException(
        '$schemaName: unsupported category "$category"',
      );
    }
    return AiAbuseReportRequestDto(
      v: _requireV1(json, schemaName),
      category: category,
      note0Pii: _optionalNullableString(json, 'note_0pii', schemaName),
      traceIdRef: _optionalNullableString(json, 'trace_id_ref', schemaName),
    );
  }

  final int v;
  final String category;
  final String? note0Pii;
  final String? traceIdRef;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'category': category,
        'note_0pii': note0Pii,
        'trace_id_ref': traceIdRef,
      };
}

class AiAbuseReportResponseDto {
  const AiAbuseReportResponseDto({
    required this.v,
    required this.reportId,
    required this.status,
  });

  factory AiAbuseReportResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AiAbuseReportResponse';
    const keys = <String>{'v', 'report_id', 'status'};
    _validateKeys(json, keys, keys, schemaName);
    return AiAbuseReportResponseDto(
      v: _requireV1(json, schemaName),
      reportId: _requireString(json, 'report_id', schemaName),
      status: _requireString(json, 'status', schemaName),
    );
  }

  final int v;
  final String reportId;
  final String status;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'report_id': reportId,
        'status': status,
      };
}

class WsTicketResponseDto {
  const WsTicketResponseDto({
    required this.v,
    required this.ticket,
    required this.ttlSecs,
  });

  factory WsTicketResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'WsTicketResponse';
    const keys = <String>{'v', 'ticket', 'ttl_secs'};
    _validateKeys(json, keys, keys, schemaName);
    return WsTicketResponseDto(
      v: _requireV1(json, schemaName),
      ticket: _requireString(json, 'ticket', schemaName),
      ttlSecs: _requireInt(json, 'ttl_secs', schemaName, min: 0),
    );
  }

  final int v;
  final String ticket;
  final int ttlSecs;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'ticket': ticket,
        'ttl_secs': ttlSecs,
      };
}

class GenericOkResponseDto {
  const GenericOkResponseDto({
    required this.v,
    required this.status,
  });

  factory GenericOkResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'GenericOkResponse';
    const keys = <String>{'v', 'status'};
    _validateKeys(json, keys, keys, schemaName);
    return GenericOkResponseDto(
      v: _requireV1(json, schemaName),
      status: _requireString(json, 'status', schemaName),
    );
  }

  final int v;
  final String status;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'status': status,
      };
}
