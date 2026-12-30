// Repository abstraction over Nuka API v1 / WSS with HTTP and deterministic
// in-memory implementations for offline development and widget testing.
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/api/nuka_api_client.dart';
import 'package:nuka_client/core/security/l3_crypto.dart';
import 'package:nuka_client/core/security/session_config.dart';
import 'package:nuka_client/core/security/sha256.dart';

abstract interface class NukaApiRepository {
  Future<CapabilitiesResponseDto> getCapabilities();
  Future<DeviceSummaryDto> pairDevice(DevicePairRequestDto request);
  Future<DeviceConfirmSasResponseDto> confirmDeviceSas(
    String deviceId,
    DeviceConfirmSasRequestDto request,
  );
  Future<AuthRefreshResponseDto> refreshAuth(AuthRefreshRequestDto request);
  Future<DeviceListResponseDto> listDevices({String? cursor, int? limit});
  Future<DeviceSummaryDto> rotateDeviceKey(
    String deviceId,
    DeviceRotateKeyRequestDto request,
  );
  Future<GenericOkResponseDto> revokeDevice(
    String deviceId,
    DeviceRevokeRequestDto request,
  );
  Future<ConversationSummaryDto> createConversation({String? title});
  Future<ConversationListResponseDto> listConversations({
    String? cursor,
    int? limit,
  });
  Future<MessageListResponseDto> listMessages(
    String conversationId, {
    String? cursor,
    int? limit,
  });
  Future<ConversationSummaryDto> forkCleanConversation(String conversationId);
  Future<GenericOkResponseDto> cancelConversation(String conversationId);
  Future<MemoryListResponseDto> listMemories({String? cursor, int? limit});
  Future<MemorySummaryDto> updateMemory(String memoryId, String content);
  Future<GenericOkResponseDto> deleteMemory(String memoryId);
  Future<RuleListResponseDto> listRules({String? cursor, int? limit});
  Future<GenericOkResponseDto> putRule({
    String? ruleId,
    required String maxAutonomyLevel,
    String? quietHoursJson,
  });
  Future<GenericOkResponseDto> deleteRule(String ruleId);
  Future<AiAbuseReportResponseDto> submitAiAbuseReport({
    required String category,
    String? note0Pii,
    String? traceIdRef,
  });
  Future<L3ActionListResponseDto> listL3Actions({
    String? status,
    String? cursor,
    int? limit,
  });
  Future<L3ActionStatusResponseDto> resolveL3Action(
    String actionId,
    L3ResolveRequestDto request,
  );
  Future<L3ActionStatusResponseDto> respondL3Inquiry(
    String actionId,
    L3InquiryResponseRequestDto request,
  );
  Future<L3ActionStatusResponseDto> reconcileL3Action(
    String actionId,
    L3ReconcileRequestDto request,
  );
  Future<GenericOkResponseDto> registerPushEndpoint(
    String deviceId,
    DevicePushEndpointRequestDto request,
  );
  Future<NukaChatWebSocketSession> openChatWebSocket();
  Stream<Map<String, dynamic>> streamChat({
    required String conversationId,
    required String text,
    String? language,
  });
  void dispose();
}

class HttpNukaApiRepository implements NukaApiRepository {
  HttpNukaApiRepository(this._client);

  final HttpNukaApiClient _client;
  NukaChatWebSocketSession? _activeSession;

  @override
  Future<CapabilitiesResponseDto> getCapabilities() =>
      _client.getCapabilities();

  @override
  Future<DeviceSummaryDto> pairDevice(DevicePairRequestDto request) =>
      _client.pairDevice(request);

  @override
  Future<DeviceConfirmSasResponseDto> confirmDeviceSas(
    String deviceId,
    DeviceConfirmSasRequestDto request,
  ) =>
      _client.confirmDeviceSas(deviceId, request);

  @override
  Future<AuthRefreshResponseDto> refreshAuth(AuthRefreshRequestDto request) =>
      _client.refreshAuth(request);

  @override
  Future<DeviceListResponseDto> listDevices({String? cursor, int? limit}) =>
      _client.listDevices(cursor: cursor, limit: limit);

  @override
  Future<DeviceSummaryDto> rotateDeviceKey(
    String deviceId,
    DeviceRotateKeyRequestDto request,
  ) =>
      _client.rotateDeviceKey(deviceId, request);

  @override
  Future<GenericOkResponseDto> revokeDevice(
    String deviceId,
    DeviceRevokeRequestDto request,
  ) =>
      _client.revokeDevice(deviceId, request);

  @override
  Future<ConversationSummaryDto> createConversation({String? title}) =>
      _client.createConversation(title: title);

  @override
  Future<ConversationListResponseDto> listConversations({
    String? cursor,
    int? limit,
  }) =>
      _client.listConversations(cursor: cursor, limit: limit);

  @override
  Future<MessageListResponseDto> listMessages(
    String conversationId, {
    String? cursor,
    int? limit,
  }) =>
      _client.listMessages(conversationId, cursor: cursor, limit: limit);

  @override
  Future<ConversationSummaryDto> forkCleanConversation(String conversationId) =>
      _client.forkCleanConversation(conversationId);

  @override
  Future<GenericOkResponseDto> cancelConversation(String conversationId) async {
    final session = _activeSession;
    if (session != null) {
      unawaited(session.sendCancel(conversationId: conversationId));
    }
    return _client.cancelConversation(conversationId);
  }

  @override
  Future<MemoryListResponseDto> listMemories({String? cursor, int? limit}) =>
      _client.listMemories(cursor: cursor, limit: limit);

  @override
  Future<MemorySummaryDto> updateMemory(String memoryId, String content) =>
      _client.updateMemory(memoryId, content);

  @override
  Future<GenericOkResponseDto> deleteMemory(String memoryId) =>
      _client.deleteMemory(memoryId);

  @override
  Future<RuleListResponseDto> listRules({String? cursor, int? limit}) =>
      _client.listRules(cursor: cursor, limit: limit);

  @override
  Future<GenericOkResponseDto> putRule({
    String? ruleId,
    required String maxAutonomyLevel,
    String? quietHoursJson,
  }) =>
      _client.putRule(
        ruleId: ruleId,
        maxAutonomyLevel: maxAutonomyLevel,
        quietHoursJson: quietHoursJson,
      );

  @override
  Future<GenericOkResponseDto> deleteRule(String ruleId) =>
      _client.deleteRule(ruleId);

  @override
  Future<AiAbuseReportResponseDto> submitAiAbuseReport({
    required String category,
    String? note0Pii,
    String? traceIdRef,
  }) =>
      _client.submitAiAbuseReport(
        category: category,
        note0Pii: note0Pii,
        traceIdRef: traceIdRef,
      );

  @override
  Future<L3ActionListResponseDto> listL3Actions({
    String? status,
    String? cursor,
    int? limit,
  }) =>
      _client.listL3Actions(status: status, cursor: cursor, limit: limit);

  @override
  Future<L3ActionStatusResponseDto> resolveL3Action(
    String actionId,
    L3ResolveRequestDto request,
  ) =>
      _client.resolveL3Action(actionId, request);

  @override
  Future<L3ActionStatusResponseDto> respondL3Inquiry(
    String actionId,
    L3InquiryResponseRequestDto request,
  ) =>
      _client.respondL3Inquiry(actionId, request);

  @override
  Future<L3ActionStatusResponseDto> reconcileL3Action(
    String actionId,
    L3ReconcileRequestDto request,
  ) =>
      _client.reconcileL3Action(actionId, request);

  @override
  Future<GenericOkResponseDto> registerPushEndpoint(
    String deviceId,
    DevicePushEndpointRequestDto request,
  ) =>
      _client.registerPushEndpoint(deviceId, request);

  @override
  Future<NukaChatWebSocketSession> openChatWebSocket() =>
      _client.openChatWebSocket();

  @override
  Stream<Map<String, dynamic>> streamChat({
    required String conversationId,
    required String text,
    String? language,
  }) async* {
    final session = await _client.openChatWebSocket();
    _activeSession = session;
    try {
      await session.sendChat(
        conversationId: conversationId,
        text: text,
        language: language,
      );
      await for (final event in session.events) {
        yield event;
        final type = event['type'];
        if (type == 'chat.done' ||
            type == 'chat.cancelled' ||
            type == 'error') {
          break;
        }
      }
    } finally {
      if (identical(_activeSession, session)) {
        _activeSession = null;
      }
      await session.close();
    }
  }

  @override
  void dispose() {
    final session = _activeSession;
    _activeSession = null;
    if (session != null) {
      unawaited(session.close());
    }
    _client.dispose();
  }
}

/// Deterministic in-memory repository for offline previews and widget tests.
class InMemoryNukaApiRepository implements NukaApiRepository {
  InMemoryNukaApiRepository({
    this.cannedAssistantResponse =
        'Hola, soy Nuka. Estoy lista para ayudarte en local.',
    this.holdStreamOpen = false,
    List<ConversationSummaryDto>? initialConversations,
    Map<String, List<MessageDto>>? initialMessages,
    List<MemorySummaryDto>? initialMemories,
    List<String>? initialRules,
    List<DeviceSummaryDto>? initialDevices,
    List<L3ActionSummaryDto>? initialL3Actions,
  })  : _conversations = List<ConversationSummaryDto>.from(
          initialConversations ?? const <ConversationSummaryDto>[],
        ),
        _messages = <String, List<MessageDto>>{
          if (initialMessages != null)
            for (final entry in initialMessages.entries)
              entry.key: List<MessageDto>.from(entry.value),
        },
        _memories = List<MemorySummaryDto>.from(
          initialMemories ?? const <MemorySummaryDto>[],
        ),
        _rules = List<String>.from(initialRules ?? const <String>[]),
        _devices = List<DeviceSummaryDto>.from(
          initialDevices ?? const <DeviceSummaryDto>[],
        ),
        _l3Actions = List<L3ActionSummaryDto>.from(
          initialL3Actions ?? const <L3ActionSummaryDto>[],
        );

  final String cannedAssistantResponse;
  final bool holdStreamOpen;

  final List<ConversationSummaryDto> _conversations;
  final Map<String, List<MessageDto>> _messages;
  final List<MemorySummaryDto> _memories;
  final List<String> _rules;
  final List<DeviceSummaryDto> _devices;
  final List<L3ActionSummaryDto> _l3Actions;
  final Map<String, DevicePushEndpointRequestDto> _pushEndpoints =
      <String, DevicePushEndpointRequestDto>{};
  int _authEpoch = 1;

  final List<AiAbuseReportRequestDto> submittedReports =
      <AiAbuseReportRequestDto>[];
  final List<String> sentUserMessages = <String>[];
  final List<String> deletedMemoryIds = <String>[];
  final Map<String, Completer<void>> _cancelCompleters =
      <String, Completer<void>>{};

  int cancelledCount = 0;
  int forkCleanCount = 0;
  int _nextId = 1;
  int _seq = 1;

  int _nextSeq() => _seq++;

  String _isoStamp() => '2026-12-29T12:00:00Z';

  @override
  Future<CapabilitiesResponseDto> getCapabilities() async {
    return const CapabilitiesResponseDto(
      v: 1,
      sku: 'sku-personal',
      activePacks: <String>['core'],
      supportedLanguages: <SupportedLanguageDto>[
        SupportedLanguageDto(
          code: 'es',
          sttSla: 'tier1',
          ttsNative: true,
          piiNerVerified: true,
        ),
        SupportedLanguageDto(
          code: 'en',
          sttSla: 'tier1',
          ttsNative: true,
          piiNerVerified: true,
        ),
      ],
    );
  }

  @override
  Future<DeviceSummaryDto> pairDevice(DevicePairRequestDto request) async {
    final device = DeviceSummaryDto(
      deviceId: 'dev_paired_${_nextId++}',
      userId: 'usr_owner',
      pairingState: 'PENDING_SAS_CONFIRMATION',
      hardwareAttestationTier: 'TEE',
      crlVerificationStatus: 'VERIFIED_OFFLINE_CRL',
      hostSpkiConfirmed: false,
    );
    _devices.add(device);
    return device;
  }

  @override
  Future<DeviceConfirmSasResponseDto> confirmDeviceSas(
    String deviceId,
    DeviceConfirmSasRequestDto request,
  ) async {
    final idx = _devices.indexWhere((d) => d.deviceId == deviceId);
    if (idx < 0) {
      throw const NukaApiException(
        statusCode: 404,
        message: 'Device not found',
      );
    }
    final existing = _devices[idx];
    final active = DeviceSummaryDto(
      deviceId: existing.deviceId,
      userId: existing.userId,
      pairingState: 'ACTIVE',
      hardwareAttestationTier: existing.hardwareAttestationTier,
      crlVerificationStatus: existing.crlVerificationStatus,
      hostSpkiConfirmed: true,
    );
    _devices[idx] = active;
    final tokenSeq = _nextId++;
    final sessionId = 'ses_paired_$tokenSeq';
    return DeviceConfirmSasResponseDto(
      deviceId: active.deviceId,
      userId: active.userId,
      pairingState: active.pairingState,
      hardwareAttestationTier: active.hardwareAttestationTier,
      crlVerificationStatus: active.crlVerificationStatus,
      hostSpkiConfirmed: active.hostSpkiConfirmed,
      revokedAt: active.revokedAt,
      accessTokenPaseto: 'v4.public.inmemory_access_$tokenSeq',
      refreshToken: 'rt_inmemory_$tokenSeq',
      sessionId: sessionId,
      expiresInSecs: 900,
      authEpoch: _authEpoch,
    );
  }

  @override
  Future<AuthRefreshResponseDto> refreshAuth(
    AuthRefreshRequestDto request,
  ) async {
    final tokenSeq = _nextId++;
    _authEpoch++;
    return AuthRefreshResponseDto(
      v: 1,
      accessTokenPaseto: 'v4.public.inmemory_refresh_$tokenSeq',
      refreshToken: 'rt_inmemory_$tokenSeq',
      expiresInSecs: 900,
      authEpoch: _authEpoch,
      sessionId: 'ses_refreshed_$tokenSeq',
    );
  }

  @override
  Future<DeviceListResponseDto> listDevices({
    String? cursor,
    int? limit,
  }) async {
    return DeviceListResponseDto(
      v: 1,
      devices: List<DeviceSummaryDto>.unmodifiable(_devices),
    );
  }

  @override
  Future<DeviceSummaryDto> rotateDeviceKey(
    String deviceId,
    DeviceRotateKeyRequestDto request,
  ) async {
    final idx = _devices.indexWhere((d) => d.deviceId == deviceId);
    if (idx < 0) {
      throw const NukaApiException(
        statusCode: 404,
        message: 'Device not found',
      );
    }
    return _devices[idx];
  }

  @override
  Future<GenericOkResponseDto> revokeDevice(
    String deviceId,
    DeviceRevokeRequestDto request,
  ) async {
    final idx = _devices.indexWhere((d) => d.deviceId == deviceId);
    if (idx < 0) {
      throw const NukaApiException(
        statusCode: 404,
        message: 'Device not found',
      );
    }
    final existing = _devices[idx];
    _devices[idx] = DeviceSummaryDto(
      deviceId: existing.deviceId,
      userId: existing.userId,
      pairingState: 'REVOKED',
      hardwareAttestationTier: existing.hardwareAttestationTier,
      crlVerificationStatus: existing.crlVerificationStatus,
      hostSpkiConfirmed: existing.hostSpkiConfirmed,
      revokedAt: _isoStamp(),
    );
    return const GenericOkResponseDto(v: 1, status: 'ok');
  }

  @override
  Future<ConversationSummaryDto> createConversation({String? title}) async {
    final conv = ConversationSummaryDto(
      conversationId: 'conv_${_nextId++}',
      isTainted: false,
      createdAt: _isoStamp(),
    );
    _conversations.insert(0, conv);
    _messages[conv.conversationId] = <MessageDto>[];
    return conv;
  }

  @override
  Future<ConversationListResponseDto> listConversations({
    String? cursor,
    int? limit,
  }) async {
    return ConversationListResponseDto(
      v: 1,
      conversations: List<ConversationSummaryDto>.unmodifiable(_conversations),
    );
  }

  @override
  Future<MessageListResponseDto> listMessages(
    String conversationId, {
    String? cursor,
    int? limit,
  }) async {
    final list = _messages[conversationId] ?? const <MessageDto>[];
    return MessageListResponseDto(
      v: 1,
      messages: List<MessageDto>.unmodifiable(list),
    );
  }

  @override
  Future<ConversationSummaryDto> forkCleanConversation(
    String conversationId,
  ) async {
    forkCleanCount++;
    return createConversation(title: 'Clean fork');
  }

  @override
  Future<GenericOkResponseDto> cancelConversation(String conversationId) async {
    cancelledCount++;
    final completer = _cancelCompleters.remove(conversationId);
    if (completer != null && !completer.isCompleted) {
      completer.complete();
    }
    return const GenericOkResponseDto(v: 1, status: 'ok');
  }

  @override
  Future<MemoryListResponseDto> listMemories({
    String? cursor,
    int? limit,
  }) async {
    return MemoryListResponseDto(
      v: 1,
      memories: List<MemorySummaryDto>.unmodifiable(_memories),
    );
  }

  @override
  Future<MemorySummaryDto> updateMemory(String memoryId, String content) async {
    final idx = _memories.indexWhere((m) => m.memoryId == memoryId);
    final updated = MemorySummaryDto(
      memoryId: memoryId,
      content: content,
      confirmed: true,
      updatedAt: _isoStamp(),
    );
    if (idx >= 0) {
      _memories[idx] = updated;
    } else {
      _memories.add(updated);
    }
    return updated;
  }

  @override
  Future<GenericOkResponseDto> deleteMemory(String memoryId) async {
    deletedMemoryIds.add(memoryId);
    _memories.removeWhere((m) => m.memoryId == memoryId);
    return const GenericOkResponseDto(v: 1, status: 'ok');
  }

  @override
  Future<RuleListResponseDto> listRules({String? cursor, int? limit}) async {
    return RuleListResponseDto(
      v: 1,
      rulesJson: List<String>.unmodifiable(_rules),
    );
  }

  @override
  Future<GenericOkResponseDto> putRule({
    String? ruleId,
    required String maxAutonomyLevel,
    String? quietHoursJson,
  }) async {
    final effectiveId = ruleId ?? 'rule_${_nextId++}';
    final encoded = jsonEncode(<String, dynamic>{
      'rule_id': effectiveId,
      'max_autonomy_level': maxAutonomyLevel,
      'quiet_hours_json': quietHoursJson,
    });
    final idx = _rules.indexWhere((raw) {
      try {
        final decoded = jsonDecode(raw);
        return decoded is Map<String, dynamic> &&
            decoded['rule_id'] == effectiveId;
      } on Object {
        return false;
      }
    });
    if (idx >= 0) {
      _rules[idx] = encoded;
    } else {
      _rules.add(encoded);
    }
    return const GenericOkResponseDto(v: 1, status: 'ok');
  }

  @override
  Future<GenericOkResponseDto> deleteRule(String ruleId) async {
    _rules.removeWhere((raw) {
      try {
        final decoded = jsonDecode(raw);
        return decoded is Map<String, dynamic> && decoded['rule_id'] == ruleId;
      } on Object {
        return false;
      }
    });
    return const GenericOkResponseDto(v: 1, status: 'ok');
  }

  @override
  Future<AiAbuseReportResponseDto> submitAiAbuseReport({
    required String category,
    String? note0Pii,
    String? traceIdRef,
  }) async {
    submittedReports.add(
      AiAbuseReportRequestDto(
        v: 1,
        category: category,
        note0Pii: note0Pii,
        traceIdRef: traceIdRef,
      ),
    );
    return AiAbuseReportResponseDto(
      v: 1,
      reportId: 'rep_${_nextId++}',
      status: 'accepted',
    );
  }

  @override
  Future<L3ActionListResponseDto> listL3Actions({
    String? status,
    String? cursor,
    int? limit,
  }) async {
    final filtered = status == null
        ? _l3Actions
        : _l3Actions.where((a) => a.status == status).toList(growable: false);
    final bounded = (limit != null && limit >= 0 && limit < filtered.length)
        ? filtered.sublist(0, limit)
        : filtered;
    return L3ActionListResponseDto(
      v: 1,
      actions: List<L3ActionSummaryDto>.unmodifiable(bounded),
    );
  }

  @override
  Future<L3ActionStatusResponseDto> resolveL3Action(
    String actionId,
    L3ResolveRequestDto request,
  ) async {
    final idx = _l3Actions.indexWhere((a) => a.actionId == actionId);
    if (idx < 0) {
      throw const NukaApiException(
        statusCode: 404,
        message: 'L3 action not found',
      );
    }
    final existing = _l3Actions[idx];
    if (existing.status != 'PENDING_REVIEW') {
      throw const NukaApiException(
        statusCode: 409,
        message: 'L3 action is not in PENDING_REVIEW state',
      );
    }
    if (existing.challengeNonce != request.challengeNonce) {
      throw const NukaApiException(
        statusCode: 409,
        message: 'Challenge nonce mismatch',
      );
    }
    if (request.editedPatchJson != null) {
      try {
        L3Crypto.decodeStrictNoFloatJsonObject(request.editedPatchJson!);
      } on FormatException {
        throw const NukaApiException(
          statusCode: 422,
          message: 'Unprocessable edited patch JSON',
        );
      }
    }
    final nextStatus = switch (request.decision) {
      'APPROVE' || 'APPROVE_EDITED' => 'EXECUTING_L3',
      'REJECT' => 'REJECTED',
      _ => throw const NukaApiException(
          statusCode: 422,
          message: 'Unsupported L3 decision',
        ),
    };
    _l3Actions[idx] = existing.copyWith(status: nextStatus);
    return L3ActionStatusResponseDto(
      v: 1,
      actionId: actionId,
      status: nextStatus,
      traceId: 'trc_inmem_${_nextId++}',
    );
  }

  @override
  Future<L3ActionStatusResponseDto> respondL3Inquiry(
    String actionId,
    L3InquiryResponseRequestDto request,
  ) async {
    final idx = _l3Actions.indexWhere((a) => a.actionId == actionId);
    if (idx < 0) {
      throw const NukaApiException(
        statusCode: 404,
        message: 'L3 action not found',
      );
    }
    final existing = _l3Actions[idx];
    if (existing.status != 'WAITING_DATA') {
      throw const NukaApiException(
        statusCode: 409,
        message: 'L3 action is not in WAITING_DATA state',
      );
    }
    if (existing.challengeNonce != request.challengeNonce) {
      throw const NukaApiException(
        statusCode: 409,
        message: 'Challenge nonce mismatch',
      );
    }
    final rotatedNonce = base64Encode(
      NukaSha256.digest(
        Uint8List.fromList(
          utf8.encode('${existing.challengeNonce}:rotated:${_nextId++}'),
        ),
      ),
    );
    _l3Actions[idx] = existing.copyWith(
      status: 'PENDING_REVIEW',
      challengeNonce: rotatedNonce,
    );
    return L3ActionStatusResponseDto(
      v: 1,
      actionId: actionId,
      status: 'PENDING_REVIEW',
      traceId: 'trc_inmem_${_nextId++}',
    );
  }

  @override
  Future<L3ActionStatusResponseDto> reconcileL3Action(
    String actionId,
    L3ReconcileRequestDto request,
  ) async {
    final idx = _l3Actions.indexWhere((a) => a.actionId == actionId);
    if (idx < 0) {
      throw const NukaApiException(
        statusCode: 404,
        message: 'L3 action not found',
      );
    }
    final existing = _l3Actions[idx];
    if (existing.status != 'UNKNOWN_EXTERNAL_OUTCOME') {
      throw const NukaApiException(
        statusCode: 409,
        message: 'L3 action is not in UNKNOWN_EXTERNAL_OUTCOME state',
      );
    }
    final nextStatus = switch (request.reconciledOutcome) {
      'CONFIRMED_EXECUTED' => 'EXECUTED',
      'CONFIRMED_NOT_EXECUTED' => 'RECONCILED_NOT_EXECUTED',
      _ => throw const NukaApiException(
          statusCode: 422,
          message: 'Unsupported reconciled outcome',
        ),
    };
    _l3Actions[idx] = existing.copyWith(status: nextStatus);
    return L3ActionStatusResponseDto(
      v: 1,
      actionId: actionId,
      status: nextStatus,
      traceId: 'trc_inmem_${_nextId++}',
    );
  }

  @override
  Future<GenericOkResponseDto> registerPushEndpoint(
    String deviceId,
    DevicePushEndpointRequestDto request,
  ) async {
    _pushEndpoints[deviceId] = request;
    return const GenericOkResponseDto(v: 1, status: 'ok');
  }

  /// Returns the last registered push endpoint for [deviceId] (tests/previews).
  DevicePushEndpointRequestDto? registeredPushEndpointFor(String deviceId) =>
      _pushEndpoints[deviceId];

  @override
  Future<NukaChatWebSocketSession> openChatWebSocket() async {
    return _InMemoryChatWebSocketSession(this);
  }

  @override
  Stream<Map<String, dynamic>> streamChat({
    required String conversationId,
    required String text,
    String? language,
  }) async* {
    sentUserMessages.add(text);
    final history = _messages.putIfAbsent(conversationId, () => <MessageDto>[]);
    history.add(
      MessageDto(
        messageId: 'msg_${_nextId++}',
        role: 'user',
        content: text,
        isTainted: false,
        createdAt: _isoStamp(),
      ),
    );

    yield <String, dynamic>{
      'v': 1,
      'type': 'ASSISTANT_STATE_CHANGED',
      'event': 'ASSISTANT_STATE_CHANGED',
      'state': 'thinking',
      'conversation_id': conversationId,
      'seq': _seq++,
    };

    if (holdStreamOpen) {
      final completer = Completer<void>();
      _cancelCompleters[conversationId] = completer;
      await completer.future;
      yield <String, dynamic>{
        'v': 1,
        'type': 'ASSISTANT_STATE_CHANGED',
        'event': 'ASSISTANT_STATE_CHANGED',
        'state': 'idle',
        'conversation_id': conversationId,
        'seq': _seq++,
      };
      yield <String, dynamic>{
        'v': 1,
        'type': 'chat.cancelled',
        'conversation_id': conversationId,
        'seq': _seq++,
      };
      return;
    }

    yield <String, dynamic>{
      'v': 1,
      'type': 'chat.delta',
      'conversation_id': conversationId,
      'delta': cannedAssistantResponse,
      'seq': _seq++,
    };

    history.add(
      MessageDto(
        messageId: 'msg_${_nextId++}',
        role: 'assistant',
        content: cannedAssistantResponse,
        isTainted: false,
        createdAt: _isoStamp(),
      ),
    );

    yield <String, dynamic>{
      'v': 1,
      'type': 'ASSISTANT_STATE_CHANGED',
      'event': 'ASSISTANT_STATE_CHANGED',
      'state': 'idle',
      'conversation_id': conversationId,
      'seq': _seq++,
    };

    yield <String, dynamic>{
      'v': 1,
      'type': 'chat.done',
      'conversation_id': conversationId,
      'route': 'local',
      'level': 'L0',
      'language': language ?? 'es',
      'is_tainted': false,
      'seq': _seq++,
    };
  }

  @override
  void dispose() {
    for (final completer in _cancelCompleters.values) {
      if (!completer.isCompleted) {
        completer.complete();
      }
    }
    _cancelCompleters.clear();
  }
}

final nukaApiRepositoryProvider = Provider<NukaApiRepository>((ref) {
  final config = ref.watch(sessionConfigProvider);
  final NukaApiRepository repo = config != null
      ? HttpNukaApiRepository(HttpNukaApiClient(config))
      : InMemoryNukaApiRepository();
  ref.onDispose(repo.dispose);
  return repo;
});

class _InMemoryChatWebSocketSession implements NukaChatWebSocketSession {
  _InMemoryChatWebSocketSession(this._repo);

  final InMemoryNukaApiRepository _repo;
  final StreamController<Map<String, dynamic>> _controller =
      StreamController<Map<String, dynamic>>.broadcast();
  StreamSubscription<Map<String, dynamic>>? _activeSub;
  bool _closed = false;

  @override
  Stream<Map<String, dynamic>> get events => _controller.stream;

  @override
  Future<void> sendChat({
    required String conversationId,
    required String text,
    String? language = 'es',
    String? idempotencyKey,
  }) async {
    if (_closed || _controller.isClosed) {
      return;
    }
    await _activeSub?.cancel();
    _activeSub = _repo
        .streamChat(
          conversationId: conversationId,
          text: text,
          language: language ?? 'es',
        )
        .listen(
          (event) {
            if (!_closed && !_controller.isClosed) {
              _controller.add(event);
            }
          },
          onError: (Object error, StackTrace stackTrace) {
            if (!_closed && !_controller.isClosed) {
              _controller.addError(error, stackTrace);
            }
          },
        );
  }

  @override
  Future<void> sendCancel({required String conversationId}) async {
    await _repo.cancelConversation(conversationId);
  }

  @override
  Future<void> sendPing() async {
    if (_closed || _controller.isClosed) {
      return;
    }
    _controller.add(<String, dynamic>{
      'v': 1,
      'type': 'pong',
      'seq': _repo._nextSeq(),
    });
  }

  @override
  Future<void> close() async {
    if (_closed) {
      return;
    }
    _closed = true;
    final sub = _activeSub;
    _activeSub = null;
    await sub?.cancel();
    if (!_controller.isClosed) {
      await _controller.close();
    }
  }
}
