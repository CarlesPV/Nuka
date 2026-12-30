// Mirrored Dart DTOs matching frozen `contracts/openapi.v1.json` (Nuka v5.4.0).
// Pure Dart with zero external dependencies. All DTOs enforce strict v == 1,
// required field presence, exact type checking, and unknown-field rejection.

import 'package:nuka_client/core/security/l3_crypto.dart';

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

// ============================================================================
// F1A Auth, Pairing & Device Management DTOs (OpenAPI 3.1 parity).
// ============================================================================

class PairingQrPayloadDto {
  const PairingQrPayloadDto({
    required this.v,
    required this.tenantId,
    required this.serverUrl,
    required this.spkiSha256Primary,
    required this.spkiSha256Backup,
    required this.bootstrapToken,
    required this.serverEd25519PasetoPubkey,
    required this.serverEd25519AuditPubkey,
    required this.authEpoch,
    required this.auditKeyEpoch,
    this.expiresAt,
  });

  factory PairingQrPayloadDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'PairingQrPayload';
    // Security invariant: server_confirm_otp must NEVER travel in the QR payload.
    if (json.containsKey('server_confirm_otp')) {
      throw const FormatException(
        '$schemaName: forbidden field "server_confirm_otp" must never appear in QR payload',
      );
    }
    const allowed = <String>{
      'v',
      'tenant_id',
      'server_url',
      'spki_sha256_primary',
      'spki_sha256_backup',
      'bootstrap_token',
      'server_ed25519_paseto_pubkey',
      'server_ed25519_audit_pubkey',
      'auth_epoch',
      'audit_key_epoch',
      'expires_at',
    };
    const required = <String>{
      'v',
      'tenant_id',
      'server_url',
      'spki_sha256_primary',
      'spki_sha256_backup',
      'bootstrap_token',
      'server_ed25519_paseto_pubkey',
      'server_ed25519_audit_pubkey',
      'auth_epoch',
      'audit_key_epoch',
    };
    _validateKeys(json, allowed, required, schemaName);
    return PairingQrPayloadDto(
      v: _requireV1(json, schemaName),
      tenantId: _requireString(json, 'tenant_id', schemaName),
      serverUrl: _requireString(json, 'server_url', schemaName),
      spkiSha256Primary:
          _requireString(json, 'spki_sha256_primary', schemaName),
      spkiSha256Backup: _requireString(json, 'spki_sha256_backup', schemaName),
      bootstrapToken: _requireString(json, 'bootstrap_token', schemaName),
      serverEd25519PasetoPubkey:
          _requireString(json, 'server_ed25519_paseto_pubkey', schemaName),
      serverEd25519AuditPubkey:
          _requireString(json, 'server_ed25519_audit_pubkey', schemaName),
      authEpoch: _requireInt(
        json,
        'auth_epoch',
        schemaName,
        min: 0,
        max: 0xFFFFFFFF,
      ),
      auditKeyEpoch: _requireInt(
        json,
        'audit_key_epoch',
        schemaName,
        min: 0,
        max: 0xFFFFFFFF,
      ),
      expiresAt: _optionalNullableString(json, 'expires_at', schemaName),
    );
  }

  final int v;
  final String tenantId;
  final String serverUrl;
  final String spkiSha256Primary;
  final String spkiSha256Backup;
  final String bootstrapToken;
  final String serverEd25519PasetoPubkey;
  final String serverEd25519AuditPubkey;
  final int authEpoch;
  final int auditKeyEpoch;
  final String? expiresAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'tenant_id': tenantId,
        'server_url': serverUrl,
        'spki_sha256_primary': spkiSha256Primary,
        'spki_sha256_backup': spkiSha256Backup,
        'bootstrap_token': bootstrapToken,
        'server_ed25519_paseto_pubkey': serverEd25519PasetoPubkey,
        'server_ed25519_audit_pubkey': serverEd25519AuditPubkey,
        'auth_epoch': authEpoch,
        'audit_key_epoch': auditKeyEpoch,
        'expires_at': ?expiresAt,
      };
}

class AuthRefreshRequestDto {
  const AuthRefreshRequestDto({
    required this.v,
    required this.deviceId,
    required this.refreshToken,
    required this.clientTimestamp,
    required this.clientSignatureEs256,
  });

  factory AuthRefreshRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AuthRefreshRequest';
    const keys = <String>{
      'v',
      'device_id',
      'refresh_token',
      'client_timestamp',
      'client_signature_es256',
    };
    _validateKeys(json, keys, keys, schemaName);
    return AuthRefreshRequestDto(
      v: _requireV1(json, schemaName),
      deviceId: _requireString(json, 'device_id', schemaName),
      refreshToken: _requireString(json, 'refresh_token', schemaName),
      clientTimestamp: _requireInt(json, 'client_timestamp', schemaName),
      clientSignatureEs256:
          _requireString(json, 'client_signature_es256', schemaName),
    );
  }

  final int v;
  final String deviceId;
  final String refreshToken;
  final int clientTimestamp;
  final String clientSignatureEs256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'device_id': deviceId,
        'refresh_token': refreshToken,
        'client_timestamp': clientTimestamp,
        'client_signature_es256': clientSignatureEs256,
      };
}

class AuthRefreshResponseDto {
  const AuthRefreshResponseDto({
    required this.v,
    required this.accessTokenPaseto,
    required this.refreshToken,
    required this.expiresInSecs,
    required this.authEpoch,
    this.sessionId,
  });

  factory AuthRefreshResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'AuthRefreshResponse';
    const allowed = <String>{
      'v',
      'access_token_paseto',
      'refresh_token',
      'expires_in_secs',
      'auth_epoch',
      'session_id',
    };
    const required = <String>{
      'v',
      'access_token_paseto',
      'refresh_token',
      'expires_in_secs',
      'auth_epoch',
    };
    _validateKeys(json, allowed, required, schemaName);
    return AuthRefreshResponseDto(
      v: _requireV1(json, schemaName),
      accessTokenPaseto:
          _requireString(json, 'access_token_paseto', schemaName),
      refreshToken: _requireString(json, 'refresh_token', schemaName),
      expiresInSecs: _requireInt(json, 'expires_in_secs', schemaName, min: 0),
      authEpoch: _requireInt(
        json,
        'auth_epoch',
        schemaName,
        min: 0,
        max: 0xFFFFFFFF,
      ),
      sessionId: _optionalNullableString(json, 'session_id', schemaName),
    );
  }

  final int v;
  final String accessTokenPaseto;
  final String refreshToken;
  final int expiresInSecs;
  final int authEpoch;
  final String? sessionId;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'access_token_paseto': accessTokenPaseto,
        'refresh_token': refreshToken,
        'expires_in_secs': expiresInSecs,
        'auth_epoch': authEpoch,
        'session_id': ?sessionId,
      };
}

class DevicePairRequestDto {
  const DevicePairRequestDto({
    required this.v,
    required this.bootstrapToken,
    required this.devicePubkeySpkiB64,
    required this.attestationChainB64,
    required this.popSignatureEs256,
    required this.deviceLabel,
    this.platform,
    this.serverUrl,
  });

  factory DevicePairRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DevicePairRequest';
    const allowed = <String>{
      'v',
      'bootstrap_token',
      'device_pubkey_spki_b64',
      'attestation_chain_b64',
      'pop_signature_es256',
      'device_label',
      'platform',
      'server_url',
    };
    const required = <String>{
      'v',
      'bootstrap_token',
      'device_pubkey_spki_b64',
      'attestation_chain_b64',
      'pop_signature_es256',
      'device_label',
    };
    _validateKeys(json, allowed, required, schemaName);
    return DevicePairRequestDto(
      v: _requireV1(json, schemaName),
      bootstrapToken: _requireString(json, 'bootstrap_token', schemaName),
      devicePubkeySpkiB64:
          _requireString(json, 'device_pubkey_spki_b64', schemaName),
      attestationChainB64:
          _requireStringList(json, 'attestation_chain_b64', schemaName),
      popSignatureEs256:
          _requireString(json, 'pop_signature_es256', schemaName),
      deviceLabel: _requireString(json, 'device_label', schemaName),
      platform: _optionalNullableString(json, 'platform', schemaName),
      serverUrl: _optionalNullableString(json, 'server_url', schemaName),
    );
  }

  final int v;
  final String bootstrapToken;
  final String devicePubkeySpkiB64;
  final List<String> attestationChainB64;
  final String popSignatureEs256;
  final String deviceLabel;
  final String? platform;
  final String? serverUrl;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'bootstrap_token': bootstrapToken,
        'device_pubkey_spki_b64': devicePubkeySpkiB64,
        'attestation_chain_b64': attestationChainB64,
        'pop_signature_es256': popSignatureEs256,
        'device_label': deviceLabel,
        'platform': ?platform,
        'server_url': ?serverUrl,
      };
}

class DeviceConfirmSasRequestDto {
  const DeviceConfirmSasRequestDto({
    required this.v,
    required this.bootstrapToken,
    required this.sasCode6,
    required this.serverConfirmOtp,
    required this.popSignatureEs256,
  });

  factory DeviceConfirmSasRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DeviceConfirmSasRequest';
    const keys = <String>{
      'v',
      'bootstrap_token',
      'sas_code_6',
      'server_confirm_otp',
      'pop_signature_es256',
    };
    _validateKeys(json, keys, keys, schemaName);
    return DeviceConfirmSasRequestDto(
      v: _requireV1(json, schemaName),
      bootstrapToken: _requireString(json, 'bootstrap_token', schemaName),
      sasCode6: _requireString(json, 'sas_code_6', schemaName),
      serverConfirmOtp: _requireString(json, 'server_confirm_otp', schemaName),
      popSignatureEs256:
          _requireString(json, 'pop_signature_es256', schemaName),
    );
  }

  final int v;
  final String bootstrapToken;
  final String sasCode6;
  final String serverConfirmOtp;
  final String popSignatureEs256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'bootstrap_token': bootstrapToken,
        'sas_code_6': sasCode6,
        'server_confirm_otp': serverConfirmOtp,
        'pop_signature_es256': popSignatureEs256,
      };
}

class DeviceSummaryDto {
  const DeviceSummaryDto({
    required this.deviceId,
    required this.userId,
    required this.pairingState,
    required this.hardwareAttestationTier,
    required this.crlVerificationStatus,
    required this.hostSpkiConfirmed,
    this.revokedAt,
  });

  factory DeviceSummaryDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DeviceSummaryDto';
    const allowed = <String>{
      'device_id',
      'user_id',
      'pairing_state',
      'hardware_attestation_tier',
      'crl_verification_status',
      'host_spki_confirmed',
      'revoked_at',
    };
    const required = <String>{
      'device_id',
      'user_id',
      'pairing_state',
      'hardware_attestation_tier',
      'crl_verification_status',
      'host_spki_confirmed',
    };
    _validateKeys(json, allowed, required, schemaName);
    return DeviceSummaryDto(
      deviceId: _requireString(json, 'device_id', schemaName),
      userId: _requireString(json, 'user_id', schemaName),
      pairingState: _requireString(json, 'pairing_state', schemaName),
      hardwareAttestationTier:
          _requireString(json, 'hardware_attestation_tier', schemaName),
      crlVerificationStatus:
          _requireString(json, 'crl_verification_status', schemaName),
      hostSpkiConfirmed: _requireBool(json, 'host_spki_confirmed', schemaName),
      revokedAt: _optionalNullableString(json, 'revoked_at', schemaName),
    );
  }

  final String deviceId;
  final String userId;
  final String pairingState;
  final String hardwareAttestationTier;
  final String crlVerificationStatus;
  final bool hostSpkiConfirmed;
  final String? revokedAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'device_id': deviceId,
        'user_id': userId,
        'pairing_state': pairingState,
        'hardware_attestation_tier': hardwareAttestationTier,
        'crl_verification_status': crlVerificationStatus,
        'host_spki_confirmed': hostSpkiConfirmed,
        'revoked_at': revokedAt,
      };
}

/// Flat OpenAPI wire format for `POST /api/v1/devices/{id}/confirm-sas`
/// (strict superset of [DeviceSummaryDto] plus session tokens).
class DeviceConfirmSasResponseDto {
  const DeviceConfirmSasResponseDto({
    required this.deviceId,
    required this.userId,
    required this.pairingState,
    required this.hardwareAttestationTier,
    required this.crlVerificationStatus,
    required this.hostSpkiConfirmed,
    this.revokedAt,
    required this.accessTokenPaseto,
    required this.refreshToken,
    required this.sessionId,
    required this.expiresInSecs,
    required this.authEpoch,
  });

  factory DeviceConfirmSasResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DeviceConfirmSasResponse';
    const allowed = <String>{
      'device_id',
      'user_id',
      'pairing_state',
      'hardware_attestation_tier',
      'crl_verification_status',
      'host_spki_confirmed',
      'revoked_at',
      'access_token_paseto',
      'refresh_token',
      'session_id',
      'expires_in_secs',
      'auth_epoch',
    };
    const required = <String>{
      'device_id',
      'user_id',
      'pairing_state',
      'hardware_attestation_tier',
      'crl_verification_status',
      'host_spki_confirmed',
      'access_token_paseto',
      'refresh_token',
      'session_id',
      'expires_in_secs',
      'auth_epoch',
    };
    _validateKeys(json, allowed, required, schemaName);
    return DeviceConfirmSasResponseDto(
      deviceId: _requireString(json, 'device_id', schemaName),
      userId: _requireString(json, 'user_id', schemaName),
      pairingState: _requireString(json, 'pairing_state', schemaName),
      hardwareAttestationTier:
          _requireString(json, 'hardware_attestation_tier', schemaName),
      crlVerificationStatus:
          _requireString(json, 'crl_verification_status', schemaName),
      hostSpkiConfirmed: _requireBool(json, 'host_spki_confirmed', schemaName),
      revokedAt: _optionalNullableString(json, 'revoked_at', schemaName),
      accessTokenPaseto:
          _requireString(json, 'access_token_paseto', schemaName),
      refreshToken: _requireString(json, 'refresh_token', schemaName),
      sessionId: _requireString(json, 'session_id', schemaName),
      expiresInSecs: _requireInt(json, 'expires_in_secs', schemaName, min: 0),
      authEpoch: _requireInt(
        json,
        'auth_epoch',
        schemaName,
        min: 0,
        max: 0xFFFFFFFF,
      ),
    );
  }

  final String deviceId;
  final String userId;
  final String pairingState;
  final String hardwareAttestationTier;
  final String crlVerificationStatus;
  final bool hostSpkiConfirmed;
  final String? revokedAt;
  final String accessTokenPaseto;
  final String refreshToken;
  final String sessionId;
  final int expiresInSecs;
  final int authEpoch;

  DeviceSummaryDto get device => DeviceSummaryDto(
        deviceId: deviceId,
        userId: userId,
        pairingState: pairingState,
        hardwareAttestationTier: hardwareAttestationTier,
        crlVerificationStatus: crlVerificationStatus,
        hostSpkiConfirmed: hostSpkiConfirmed,
        revokedAt: revokedAt,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'device_id': deviceId,
        'user_id': userId,
        'pairing_state': pairingState,
        'hardware_attestation_tier': hardwareAttestationTier,
        'crl_verification_status': crlVerificationStatus,
        'host_spki_confirmed': hostSpkiConfirmed,
        'revoked_at': revokedAt,
        'access_token_paseto': accessTokenPaseto,
        'refresh_token': refreshToken,
        'session_id': sessionId,
        'expires_in_secs': expiresInSecs,
        'auth_epoch': authEpoch,
      };
}

class DeviceRotateKeyRequestDto {
  const DeviceRotateKeyRequestDto({
    required this.v,
    required this.newDevicePubkeySpkiB64,
    required this.attestationChainB64,
    required this.outgoingSignatureEs256,
    required this.incomingSignatureEs256,
    required this.clientTimestamp,
    this.attestationChallengeHex,
  });

  factory DeviceRotateKeyRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DeviceRotateKeyRequest';
    const allowed = <String>{
      'v',
      'new_device_pubkey_spki_b64',
      'attestation_chain_b64',
      'outgoing_signature_es256',
      'incoming_signature_es256',
      'client_timestamp',
      'attestation_challenge_hex',
    };
    const required = <String>{
      'v',
      'new_device_pubkey_spki_b64',
      'attestation_chain_b64',
      'outgoing_signature_es256',
      'incoming_signature_es256',
      'client_timestamp',
    };
    _validateKeys(json, allowed, required, schemaName);
    return DeviceRotateKeyRequestDto(
      v: _requireV1(json, schemaName),
      newDevicePubkeySpkiB64:
          _requireString(json, 'new_device_pubkey_spki_b64', schemaName),
      attestationChainB64:
          _requireStringList(json, 'attestation_chain_b64', schemaName),
      outgoingSignatureEs256:
          _requireString(json, 'outgoing_signature_es256', schemaName),
      incomingSignatureEs256:
          _requireString(json, 'incoming_signature_es256', schemaName),
      clientTimestamp: _requireInt(json, 'client_timestamp', schemaName),
      attestationChallengeHex: _optionalNullableString(
        json,
        'attestation_challenge_hex',
        schemaName,
      ),
    );
  }

  final int v;
  final String newDevicePubkeySpkiB64;
  final List<String> attestationChainB64;
  final String outgoingSignatureEs256;
  final String incomingSignatureEs256;
  final int clientTimestamp;
  final String? attestationChallengeHex;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'new_device_pubkey_spki_b64': newDevicePubkeySpkiB64,
        'attestation_chain_b64': attestationChainB64,
        'outgoing_signature_es256': outgoingSignatureEs256,
        'incoming_signature_es256': incomingSignatureEs256,
        'client_timestamp': clientTimestamp,
        'attestation_challenge_hex': ?attestationChallengeHex,
      };
}

class DeviceRevokeRequestDto {
  DeviceRevokeRequestDto({
    required this.v,
    required this.reasonCode,
  }) {
    if (v != 1) {
      throw const FormatException(
        'DeviceRevokeRequest: field "v" must be integer 1',
      );
    }
    if (!allowedReasonCodes.contains(reasonCode)) {
      throw FormatException(
        'DeviceRevokeRequest: reason_code "$reasonCode" is not in the closed allowlist',
      );
    }
  }

  factory DeviceRevokeRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DeviceRevokeRequest';
    const keys = <String>{'v', 'reason_code'};
    _validateKeys(json, keys, keys, schemaName);
    final reasonCode = _requireString(json, 'reason_code', schemaName);
    if (!allowedReasonCodes.contains(reasonCode)) {
      throw FormatException(
        '$schemaName: reason_code "$reasonCode" is not in the closed allowlist',
      );
    }
    return DeviceRevokeRequestDto(
      v: _requireV1(json, schemaName),
      reasonCode: reasonCode,
    );
  }

  static const Set<String> allowedReasonCodes = <String>{
    'user_lost_device',
    'compromised',
    'device_replaced',
    'admin_policy',
    'user_requested',
    'key_rotation_failure',
  };

  final int v;
  final String reasonCode;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'reason_code': reasonCode,
      };
}

class DeviceListResponseDto {
  const DeviceListResponseDto({
    required this.v,
    required this.devices,
    this.nextCursor,
  });

  factory DeviceListResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DeviceListResponse';
    const allowed = <String>{'v', 'devices', 'next_cursor'};
    const required = <String>{'v', 'devices'};
    _validateKeys(json, allowed, required, schemaName);
    final raw = _requireObjectList(json, 'devices', schemaName);
    return DeviceListResponseDto(
      v: _requireV1(json, schemaName),
      devices: raw.map(DeviceSummaryDto.fromJson).toList(growable: false),
      nextCursor: _optionalNullableString(json, 'next_cursor', schemaName),
    );
  }

  final int v;
  final List<DeviceSummaryDto> devices;
  final String? nextCursor;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'devices': devices.map((d) => d.toJson()).toList(growable: false),
        'next_cursor': nextCursor,
      };
}

// ============================================================================
// F1B Step 2A L3 HITL & Push Endpoint DTOs (zero floats, strict v == 1).
// ============================================================================

bool? _optionalNullableBool(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  if (!json.containsKey(key) || json[key] == null) {
    return null;
  }
  final value = json[key];
  if (value is! bool) {
    throw FormatException('$schemaName: field "$key" must be a bool or null');
  }
  return value;
}

String? _optionalNoFloatJsonString(
  Map<String, dynamic> json,
  String key,
  String schemaName,
) {
  final value = _optionalNullableString(json, key, schemaName);
  if (value != null) {
    L3Crypto.decodeStrictNoFloatJson(value);
  }
  return value;
}

class L3ActionSummaryDto {
  L3ActionSummaryDto({
    required this.actionId,
    required this.toolName,
    required this.status,
    required this.challengeNonce,
    required this.createdAt,
    this.wakeId,
    this.sourceModule,
    this.dataClassification,
    this.riskLevel,
    this.isTainted,
    this.targetDisplay,
    this.targetAsciiPunycode,
    this.originalCanonicalArgsSha256,
    this.effectiveCanonicalArgsSha256,
    this.canonicalArgsJson,
    this.editableFieldsJson,
    this.aiInquiry,
    this.inquiryResponse,
    this.decision,
    this.executionLeaseId,
    this.externalIdempotencyKey,
    this.reconciledOutcome,
    this.expiresAt,
    this.serverNow,
  }) {
    if (canonicalArgsJson != null) {
      L3Crypto.decodeStrictNoFloatJson(canonicalArgsJson!);
    }
    if (editableFieldsJson != null) {
      L3Crypto.decodeStrictNoFloatJson(editableFieldsJson!);
    }
  }

  factory L3ActionSummaryDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'L3ActionSummaryDto';
    const allowed = <String>{
      'action_id',
      'tool_name',
      'status',
      'challenge_nonce',
      'created_at',
      'wake_id',
      'source_module',
      'data_classification',
      'risk_level',
      'is_tainted',
      'target_display',
      'target_ascii_punycode',
      'original_canonical_args_sha256',
      'effective_canonical_args_sha256',
      'canonical_args_json',
      'editable_fields_json',
      'ai_inquiry',
      'inquiry_response',
      'decision',
      'execution_lease_id',
      'external_idempotency_key',
      'reconciled_outcome',
      'expires_at',
      'server_now',
    };
    const required = <String>{
      'action_id',
      'tool_name',
      'status',
      'challenge_nonce',
      'created_at',
    };
    _validateKeys(json, allowed, required, schemaName);
    return L3ActionSummaryDto(
      actionId: _requireString(json, 'action_id', schemaName),
      toolName: _requireString(json, 'tool_name', schemaName),
      status: _requireString(json, 'status', schemaName),
      challengeNonce: _requireString(json, 'challenge_nonce', schemaName),
      createdAt: _requireString(json, 'created_at', schemaName),
      wakeId: _optionalNullableString(json, 'wake_id', schemaName),
      sourceModule: _optionalNullableString(json, 'source_module', schemaName),
      dataClassification: _optionalNullableString(
        json,
        'data_classification',
        schemaName,
      ),
      riskLevel: _optionalNullableString(json, 'risk_level', schemaName),
      isTainted: _optionalNullableBool(json, 'is_tainted', schemaName),
      targetDisplay: _optionalNullableString(
        json,
        'target_display',
        schemaName,
      ),
      targetAsciiPunycode: _optionalNullableString(
        json,
        'target_ascii_punycode',
        schemaName,
      ),
      originalCanonicalArgsSha256: _optionalNullableString(
        json,
        'original_canonical_args_sha256',
        schemaName,
      ),
      effectiveCanonicalArgsSha256: _optionalNullableString(
        json,
        'effective_canonical_args_sha256',
        schemaName,
      ),
      canonicalArgsJson: _optionalNoFloatJsonString(
        json,
        'canonical_args_json',
        schemaName,
      ),
      editableFieldsJson: _optionalNoFloatJsonString(
        json,
        'editable_fields_json',
        schemaName,
      ),
      aiInquiry: _optionalNullableString(json, 'ai_inquiry', schemaName),
      inquiryResponse: _optionalNullableString(
        json,
        'inquiry_response',
        schemaName,
      ),
      decision: _optionalNullableString(json, 'decision', schemaName),
      executionLeaseId: _optionalNullableString(
        json,
        'execution_lease_id',
        schemaName,
      ),
      externalIdempotencyKey: _optionalNullableString(
        json,
        'external_idempotency_key',
        schemaName,
      ),
      reconciledOutcome: _optionalNullableString(
        json,
        'reconciled_outcome',
        schemaName,
      ),
      expiresAt: _optionalNullableString(json, 'expires_at', schemaName),
      serverNow: _optionalNullableString(json, 'server_now', schemaName),
    );
  }

  final String actionId;
  final String toolName;
  final String status;
  final String challengeNonce;
  final String createdAt;
  final String? wakeId;
  final String? sourceModule;
  final String? dataClassification;
  final String? riskLevel;
  final bool? isTainted;
  final String? targetDisplay;
  final String? targetAsciiPunycode;
  final String? originalCanonicalArgsSha256;
  final String? effectiveCanonicalArgsSha256;
  final String? canonicalArgsJson;
  final String? editableFieldsJson;
  final String? aiInquiry;
  final String? inquiryResponse;
  final String? decision;
  final String? executionLeaseId;
  final String? externalIdempotencyKey;
  final String? reconciledOutcome;
  final String? expiresAt;
  final String? serverNow;

  L3ActionSummaryDto copyWith({
    String? status,
    String? challengeNonce,
    String? effectiveCanonicalArgsSha256,
    String? aiInquiry,
    String? inquiryResponse,
    String? decision,
    String? executionLeaseId,
    String? externalIdempotencyKey,
    String? reconciledOutcome,
  }) {
    return L3ActionSummaryDto(
      actionId: actionId,
      toolName: toolName,
      status: status ?? this.status,
      challengeNonce: challengeNonce ?? this.challengeNonce,
      createdAt: createdAt,
      wakeId: wakeId,
      sourceModule: sourceModule,
      dataClassification: dataClassification,
      riskLevel: riskLevel,
      isTainted: isTainted,
      targetDisplay: targetDisplay,
      targetAsciiPunycode: targetAsciiPunycode,
      originalCanonicalArgsSha256: originalCanonicalArgsSha256,
      effectiveCanonicalArgsSha256:
          effectiveCanonicalArgsSha256 ?? this.effectiveCanonicalArgsSha256,
      canonicalArgsJson: canonicalArgsJson,
      editableFieldsJson: editableFieldsJson,
      aiInquiry: aiInquiry ?? this.aiInquiry,
      inquiryResponse: inquiryResponse ?? this.inquiryResponse,
      decision: decision ?? this.decision,
      executionLeaseId: executionLeaseId ?? this.executionLeaseId,
      externalIdempotencyKey:
          externalIdempotencyKey ?? this.externalIdempotencyKey,
      reconciledOutcome: reconciledOutcome ?? this.reconciledOutcome,
      expiresAt: expiresAt,
      serverNow: serverNow,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'action_id': actionId,
        'tool_name': toolName,
        'status': status,
        'challenge_nonce': challengeNonce,
        'created_at': createdAt,
        'wake_id': ?wakeId,
        'source_module': ?sourceModule,
        'data_classification': ?dataClassification,
        'risk_level': ?riskLevel,
        'is_tainted': ?isTainted,
        'target_display': ?targetDisplay,
        'target_ascii_punycode': ?targetAsciiPunycode,
        'original_canonical_args_sha256': ?originalCanonicalArgsSha256,
        'effective_canonical_args_sha256': ?effectiveCanonicalArgsSha256,
        'canonical_args_json': ?canonicalArgsJson,
        'editable_fields_json': ?editableFieldsJson,
        'ai_inquiry': ?aiInquiry,
        'inquiry_response': ?inquiryResponse,
        'decision': ?decision,
        'execution_lease_id': ?executionLeaseId,
        'external_idempotency_key': ?externalIdempotencyKey,
        'reconciled_outcome': ?reconciledOutcome,
        'expires_at': ?expiresAt,
        'server_now': ?serverNow,
      };
}

class L3ActionListResponseDto {
  const L3ActionListResponseDto({
    required this.v,
    required this.actions,
    this.nextCursor,
  });

  factory L3ActionListResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'L3ActionListResponse';
    const allowed = <String>{'v', 'actions', 'next_cursor'};
    const required = <String>{'v', 'actions'};
    _validateKeys(json, allowed, required, schemaName);
    final raw = _requireObjectList(json, 'actions', schemaName);
    return L3ActionListResponseDto(
      v: _requireV1(json, schemaName),
      actions: raw.map(L3ActionSummaryDto.fromJson).toList(growable: false),
      nextCursor: _optionalNullableString(json, 'next_cursor', schemaName),
    );
  }

  final int v;
  final List<L3ActionSummaryDto> actions;
  final String? nextCursor;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'actions': actions.map((a) => a.toJson()).toList(growable: false),
        'next_cursor': nextCursor,
      };
}

class L3ResolveRequestDto {
  L3ResolveRequestDto({
    required this.v,
    required this.actionId,
    required this.decision,
    this.editedPatchJson,
    this.effectiveCanonicalArgsSha256,
    this.leaseSecs,
    required this.challengeNonce,
    required this.clientTimestamp,
    required this.clientSignatureEs256,
  }) {
    if (v != 1) {
      throw const FormatException(
        'L3ResolveRequest: field "v" must be integer 1',
      );
    }
    if (editedPatchJson != null) {
      L3Crypto.decodeStrictNoFloatJson(editedPatchJson!);
    }
    if (leaseSecs != null && leaseSecs! < 0) {
      throw const FormatException(
        'L3ResolveRequest: field "lease_secs" must be >= 0',
      );
    }
  }

  factory L3ResolveRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'L3ResolveRequest';
    const allowed = <String>{
      'v',
      'action_id',
      'decision',
      'edited_patch_json',
      'effective_canonical_args_sha256',
      'lease_secs',
      'challenge_nonce',
      'client_timestamp',
      'client_signature_es256',
    };
    const required = <String>{
      'v',
      'action_id',
      'decision',
      'challenge_nonce',
      'client_timestamp',
      'client_signature_es256',
    };
    _validateKeys(json, allowed, required, schemaName);
    return L3ResolveRequestDto(
      v: _requireV1(json, schemaName),
      actionId: _requireString(json, 'action_id', schemaName),
      decision: _requireString(json, 'decision', schemaName),
      editedPatchJson: _optionalNoFloatJsonString(
        json,
        'edited_patch_json',
        schemaName,
      ),
      effectiveCanonicalArgsSha256: _optionalNullableString(
        json,
        'effective_canonical_args_sha256',
        schemaName,
      ),
      leaseSecs: _optionalNullableInt(json, 'lease_secs', schemaName),
      challengeNonce: _requireString(json, 'challenge_nonce', schemaName),
      clientTimestamp: _requireInt(json, 'client_timestamp', schemaName),
      clientSignatureEs256: _requireString(
        json,
        'client_signature_es256',
        schemaName,
      ),
    );
  }

  final int v;
  final String actionId;
  final String decision;
  final String? editedPatchJson;
  final String? effectiveCanonicalArgsSha256;
  final int? leaseSecs;
  final String challengeNonce;
  final int clientTimestamp;
  final String clientSignatureEs256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'action_id': actionId,
        'decision': decision,
        'edited_patch_json': editedPatchJson,
        'effective_canonical_args_sha256': ?effectiveCanonicalArgsSha256,
        'lease_secs': ?leaseSecs,
        'challenge_nonce': challengeNonce,
        'client_timestamp': clientTimestamp,
        'client_signature_es256': clientSignatureEs256,
      };
}

class L3InquiryResponseRequestDto {
  L3InquiryResponseRequestDto({
    required this.v,
    required this.actionId,
    required this.inquiryResponse,
    required this.challengeNonce,
    required this.clientTimestamp,
    required this.clientSignatureEs256,
  }) {
    if (v != 1) {
      throw const FormatException(
        'L3InquiryResponseRequest: field "v" must be integer 1',
      );
    }
  }

  factory L3InquiryResponseRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'L3InquiryResponseRequest';
    const keys = <String>{
      'v',
      'action_id',
      'inquiry_response',
      'challenge_nonce',
      'client_timestamp',
      'client_signature_es256',
    };
    _validateKeys(json, keys, keys, schemaName);
    return L3InquiryResponseRequestDto(
      v: _requireV1(json, schemaName),
      actionId: _requireString(json, 'action_id', schemaName),
      inquiryResponse: _requireString(json, 'inquiry_response', schemaName),
      challengeNonce: _requireString(json, 'challenge_nonce', schemaName),
      clientTimestamp: _requireInt(json, 'client_timestamp', schemaName),
      clientSignatureEs256: _requireString(
        json,
        'client_signature_es256',
        schemaName,
      ),
    );
  }

  final int v;
  final String actionId;
  final String inquiryResponse;
  final String challengeNonce;
  final int clientTimestamp;
  final String clientSignatureEs256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'action_id': actionId,
        'inquiry_response': inquiryResponse,
        'challenge_nonce': challengeNonce,
        'client_timestamp': clientTimestamp,
        'client_signature_es256': clientSignatureEs256,
      };
}

class L3ReconcileRequestDto {
  L3ReconcileRequestDto({
    required this.v,
    required this.actionId,
    required this.reconciledOutcome,
    this.evidenceNote0Pii,
    required this.clientTimestamp,
    required this.clientSignatureEs256,
  }) {
    if (v != 1) {
      throw const FormatException(
        'L3ReconcileRequest: field "v" must be integer 1',
      );
    }
  }

  factory L3ReconcileRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'L3ReconcileRequest';
    const allowed = <String>{
      'v',
      'action_id',
      'reconciled_outcome',
      'evidence_note_0pii',
      'client_timestamp',
      'client_signature_es256',
    };
    const required = <String>{
      'v',
      'action_id',
      'reconciled_outcome',
      'client_timestamp',
      'client_signature_es256',
    };
    _validateKeys(json, allowed, required, schemaName);
    return L3ReconcileRequestDto(
      v: _requireV1(json, schemaName),
      actionId: _requireString(json, 'action_id', schemaName),
      reconciledOutcome: _requireString(json, 'reconciled_outcome', schemaName),
      evidenceNote0Pii: _optionalNullableString(
        json,
        'evidence_note_0pii',
        schemaName,
      ),
      clientTimestamp: _requireInt(json, 'client_timestamp', schemaName),
      clientSignatureEs256: _requireString(
        json,
        'client_signature_es256',
        schemaName,
      ),
    );
  }

  final int v;
  final String actionId;
  final String reconciledOutcome;
  final String? evidenceNote0Pii;
  final int clientTimestamp;
  final String clientSignatureEs256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'action_id': actionId,
        'reconciled_outcome': reconciledOutcome,
        'evidence_note_0pii': evidenceNote0Pii,
        'client_timestamp': clientTimestamp,
        'client_signature_es256': clientSignatureEs256,
      };
}

class L3ActionStatusResponseDto {
  const L3ActionStatusResponseDto({
    required this.v,
    required this.actionId,
    required this.status,
    required this.traceId,
    this.challengeNonce,
    this.executionLeaseId,
    this.externalIdempotencyKey,
    this.decision,
    this.reconciledOutcome,
  });

  factory L3ActionStatusResponseDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'L3ActionStatusResponse';
    const allowed = <String>{
      'v',
      'action_id',
      'status',
      'trace_id',
      'challenge_nonce',
      'execution_lease_id',
      'external_idempotency_key',
      'decision',
      'reconciled_outcome',
    };
    const required = <String>{'v', 'action_id', 'status', 'trace_id'};
    _validateKeys(json, allowed, required, schemaName);
    return L3ActionStatusResponseDto(
      v: _requireV1(json, schemaName),
      actionId: _requireString(json, 'action_id', schemaName),
      status: _requireString(json, 'status', schemaName),
      traceId: _requireString(json, 'trace_id', schemaName),
      challengeNonce: _optionalNullableString(
        json,
        'challenge_nonce',
        schemaName,
      ),
      executionLeaseId: _optionalNullableString(
        json,
        'execution_lease_id',
        schemaName,
      ),
      externalIdempotencyKey: _optionalNullableString(
        json,
        'external_idempotency_key',
        schemaName,
      ),
      decision: _optionalNullableString(json, 'decision', schemaName),
      reconciledOutcome: _optionalNullableString(
        json,
        'reconciled_outcome',
        schemaName,
      ),
    );
  }

  final int v;
  final String actionId;
  final String status;
  final String traceId;
  final String? challengeNonce;
  final String? executionLeaseId;
  final String? externalIdempotencyKey;
  final String? decision;
  final String? reconciledOutcome;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'action_id': actionId,
        'status': status,
        'trace_id': traceId,
        'challenge_nonce': ?challengeNonce,
        'execution_lease_id': ?executionLeaseId,
        'external_idempotency_key': ?externalIdempotencyKey,
        'decision': ?decision,
        'reconciled_outcome': ?reconciledOutcome,
      };
}

class DevicePushEndpointRequestDto {
  DevicePushEndpointRequestDto({
    required this.v,
    required this.provider,
    required this.endpointUrl,
  }) {
    if (v != 1) {
      throw const FormatException(
        'DevicePushEndpointRequest: field "v" must be integer 1',
      );
    }
  }

  factory DevicePushEndpointRequestDto.fromJson(Map<String, dynamic> json) {
    const schemaName = 'DevicePushEndpointRequest';
    const keys = <String>{'v', 'provider', 'endpoint_url'};
    _validateKeys(json, keys, keys, schemaName);
    return DevicePushEndpointRequestDto(
      v: _requireV1(json, schemaName),
      provider: _requireString(json, 'provider', schemaName),
      endpointUrl: _requireString(json, 'endpoint_url', schemaName),
    );
  }

  final int v;
  final String provider;
  final String endpointUrl;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'v': v,
        'provider': provider,
        'endpoint_url': endpointUrl,
      };
}
