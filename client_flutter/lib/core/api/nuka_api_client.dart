// Hardened HTTP/REST + first-frame ticket WebSocket client for Nuka API v1.
// Enforces fail-closed TLS SPKI pinning, loopback-only cleartext HTTP/WS,
// CSPRNG Idempotency-Key headers, <= 64 KiB WS frames, v == 1, and monotonic seq.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/security/session_config.dart';
import 'package:nuka_client/core/security/spki_pinning.dart';

class NukaApiException implements Exception {
  const NukaApiException({
    required this.statusCode,
    required this.message,
    this.problem,
  });

  final int statusCode;
  final String message;
  final ProblemDetailsDto? problem;

  @override
  String toString() => 'NukaApiException($statusCode): $message';
}

/// Authenticated duplex WebSocket session with strict frame size, version,
/// and sequence monotonicity enforcement.
abstract interface class NukaChatWebSocketSession {
  static const int maxFrameBytes = 65536;

  Stream<Map<String, dynamic>> get events;

  Future<void> sendChat({
    required String conversationId,
    required String text,
    String? language,
    String? idempotencyKey,
  });

  Future<void> sendCancel({required String conversationId});

  Future<void> sendPing();

  Future<void> close();
}

class _RealNukaChatWebSocketSession implements NukaChatWebSocketSession {
  _RealNukaChatWebSocketSession._(this._socket) {
    _subscription = _socket.listen(
      _onRawFrame,
      onError: _onSocketError,
      onDone: _onSocketDone,
      cancelOnError: false,
    );
  }

  static const int _closePolicyViolation = 1008;
  static const int _closeMessageTooBig = 1009;

  final WebSocket _socket;
  final StreamController<Map<String, dynamic>> _controller =
      StreamController<Map<String, dynamic>>.broadcast();
  late final StreamSubscription<dynamic> _subscription;
  int? _lastSeq;
  bool _closed = false;

  @override
  Stream<Map<String, dynamic>> get events => _controller.stream;

  void _failAndClose(Object error, int closeCode, String reason) {
    if (_closed) {
      return;
    }
    _closed = true;
    if (!_controller.isClosed) {
      _controller.addError(error);
    }
    unawaited(_subscription.cancel());
    unawaited(_socket.close(closeCode, reason));
    if (!_controller.isClosed) {
      unawaited(_controller.close());
    }
  }

  void _onRawFrame(dynamic raw) {
    if (_closed) {
      return;
    }

    String text;
    if (raw is String) {
      if (raw.length > NukaChatWebSocketSession.maxFrameBytes) {
        _failAndClose(
          FormatException(
            'WebSocket frame length ${raw.length} exceeds limit of ${NukaChatWebSocketSession.maxFrameBytes} bytes',
          ),
          _closeMessageTooBig,
          'Frame exceeds 64 KiB',
        );
        return;
      }
      final byteLen = utf8.encode(raw).length;
      if (byteLen > NukaChatWebSocketSession.maxFrameBytes) {
        _failAndClose(
          FormatException(
            'WebSocket frame size $byteLen exceeds limit of ${NukaChatWebSocketSession.maxFrameBytes} bytes',
          ),
          _closeMessageTooBig,
          'Frame exceeds 64 KiB',
        );
        return;
      }
      text = raw;
    } else if (raw is List<int>) {
      if (raw.length > NukaChatWebSocketSession.maxFrameBytes) {
        _failAndClose(
          FormatException(
            'WebSocket binary frame size ${raw.length} exceeds limit of ${NukaChatWebSocketSession.maxFrameBytes} bytes',
          ),
          _closeMessageTooBig,
          'Frame exceeds 64 KiB',
        );
        return;
      }
      try {
        text = utf8.decode(raw);
      } on FormatException catch (e) {
        _failAndClose(e, _closePolicyViolation, 'Invalid UTF-8 frame');
        return;
      }
    } else {
      _failAndClose(
        const FormatException('Unsupported WebSocket frame type'),
        _closePolicyViolation,
        'Unsupported frame type',
      );
      return;
    }

    final Object? decoded;
    try {
      decoded = jsonDecode(text);
    } on FormatException catch (e) {
      _failAndClose(e, _closePolicyViolation, 'Malformed JSON frame');
      return;
    }

    if (decoded is! Map<String, dynamic>) {
      _failAndClose(
        const FormatException('WebSocket frame must be a JSON object'),
        _closePolicyViolation,
        'Expected JSON object',
      );
      return;
    }

    final v = decoded['v'];
    if (v is! int || v != 1) {
      _failAndClose(
        const FormatException('WebSocket frame field "v" must be integer 1'),
        _closePolicyViolation,
        'Unsupported frame version',
      );
      return;
    }

    if (decoded.containsKey('seq')) {
      final seq = decoded['seq'];
      if (seq is! int || seq < 1) {
        _failAndClose(
          const FormatException(
            'WebSocket frame field "seq" must be an int >= 1',
          ),
          _closePolicyViolation,
          'Invalid sequence number',
        );
        return;
      }
      final prev = _lastSeq;
      if (prev != null && seq <= prev) {
        _failAndClose(
          StateError(
            'Non-monotonic WebSocket sequence: received $seq after $prev',
          ),
          _closePolicyViolation,
          'Non-monotonic seq',
        );
        return;
      }
      _lastSeq = seq;
    }

    if (!_controller.isClosed) {
      _controller.add(decoded);
    }
  }

  void _onSocketError(Object error, StackTrace stackTrace) {
    if (_closed) {
      return;
    }
    if (!_controller.isClosed) {
      _controller.addError(error, stackTrace);
    }
  }

  void _onSocketDone() {
    if (_closed) {
      return;
    }
    _closed = true;
    if (!_controller.isClosed) {
      unawaited(_controller.close());
    }
  }

  @override
  Future<void> sendChat({
    required String conversationId,
    required String text,
    String? language,
    String? idempotencyKey,
  }) async {
    final payload = <String, dynamic>{
      'v': 1,
      'type': 'chat.send',
      'conversation_id': conversationId,
      'text': text,
      'idempotency_key': idempotencyKey ?? _generateIdempotencyKey(),
    };
    if (language != null) {
      payload['language'] = language;
    }
    _socket.add(jsonEncode(payload));
  }

  @override
  Future<void> sendCancel({required String conversationId}) async {
    final payload = <String, dynamic>{
      'v': 1,
      'type': 'chat.cancel',
      'conversation_id': conversationId,
    };
    _socket.add(jsonEncode(payload));
  }

  @override
  Future<void> sendPing() async {
    final payload = <String, dynamic>{
      'v': 1,
      'type': 'ping',
    };
    _socket.add(jsonEncode(payload));
  }

  @override
  Future<void> close() async {
    if (_closed) {
      return;
    }
    _closed = true;
    await _subscription.cancel();
    await _socket.close(WebSocketStatus.normalClosure);
    if (!_controller.isClosed) {
      await _controller.close();
    }
  }
}

final Random _csprng = Random.secure();

String _generateIdempotencyKey() {
  final buffer = StringBuffer();
  for (var i = 0; i < 16; i++) {
    buffer.write(_csprng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}

void _validatePathSegmentId(String id, String fieldName) {
  if (id.isEmpty || id == '.' || id == '..') {
    throw FormatException('$fieldName is not a valid path segment identifier');
  }
  for (var i = 0; i < id.length; i++) {
    final cu = id.codeUnitAt(i);
    if (cu <= 0x1F ||
        cu == 0x7F ||
        cu == 0x2F ||
        cu == 0x5C ||
        cu == 0x3F ||
        cu == 0x23) {
      throw FormatException('$fieldName contains forbidden path characters');
    }
  }
}

class HttpNukaApiClient {
  HttpNukaApiClient(this.config) {
    final scheme = config.baseUri.scheme.toLowerCase();
    if (scheme == 'http') {
      if (!config.isLoopback) {
        throw ArgumentError(
          'Cleartext HTTP is permitted only for loopback hosts',
        );
      }
      _httpClient = HttpClient()
        ..connectionTimeout = const Duration(seconds: 10);
    } else if (scheme == 'https') {
      final pinConfig = config.spkiPinConfig;
      if (pinConfig == null) {
        throw ArgumentError(
          'HTTPS requires an explicit SpkiPinConfig (fail-closed pinning)',
        );
      }
      _httpClient = createPinnedHttpClient(pinConfig);
    } else {
      throw FormatException('Unsupported API baseUri scheme "$scheme"');
    }
    _httpClient.autoUncompress = false;
  }

  static const int maxResponseBytes = 1024 * 1024;
  static const Duration _requestTimeout = Duration(seconds: 30);

  final NukaSessionConfig config;
  late final HttpClient _httpClient;

  Future<String> _readBoundedUtf8(HttpClientResponse resp) async {
    final encoding = resp.headers
        .value(HttpHeaders.contentEncodingHeader)
        ?.trim()
        .toLowerCase();
    if (encoding != null && encoding.isNotEmpty && encoding != 'identity') {
      await _cancelResponseStream(resp);
      throw NukaApiException(
        statusCode: resp.statusCode,
        message: 'Unexpected Content-Encoding header',
      );
    }

    if (resp.contentLength > maxResponseBytes) {
      await _cancelResponseStream(resp);
      throw NukaApiException(
        statusCode: resp.statusCode,
        message: 'Response body exceeds maximum allowed size',
      );
    }

    final builder = BytesBuilder(copy: false);
    var totalBytes = 0;
    final completer = Completer<Uint8List>();
    late final StreamSubscription<List<int>> sub;
    sub = resp.listen(
      (chunk) {
        totalBytes += chunk.length;
        if (totalBytes > maxResponseBytes) {
          unawaited(sub.cancel());
          if (!completer.isCompleted) {
            completer.completeError(
              NukaApiException(
                statusCode: resp.statusCode,
                message: 'Response body exceeds maximum allowed size',
              ),
            );
          }
          return;
        }
        builder.add(chunk);
      },
      onError: (Object err, StackTrace st) {
        if (!completer.isCompleted) {
          completer.completeError(err, st);
        }
      },
      onDone: () {
        if (!completer.isCompleted) {
          completer.complete(builder.takeBytes());
        }
      },
      cancelOnError: true,
    );

    try {
      final bytes = await completer.future.timeout(_requestTimeout);
      return utf8.decode(bytes);
    } on TimeoutException {
      await sub.cancel();
      rethrow;
    }
  }

  Future<void> _cancelResponseStream(HttpClientResponse resp) async {
    final sub = resp.listen((_) {});
    await sub.cancel();
  }

  Uri _buildUri(String path, {Map<String, String>? queryParameters}) {
    final base = config.baseUri;
    final cleanQuery =
        (queryParameters == null || queryParameters.isEmpty) ? null : queryParameters;
    return Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: path,
      queryParameters: cleanQuery,
    );
  }

  Future<Map<String, dynamic>> _requestJson({
    required String method,
    required String path,
    Map<String, String>? queryParameters,
    Map<String, dynamic>? body,
    String? idempotencyKey,
    bool includeAuth = true,
  }) async {
    final uri = _buildUri(path, queryParameters: queryParameters);
    final req = await _httpClient.openUrl(method, uri);
    req.followRedirects = false;
    req.maxRedirects = 0;
    if (includeAuth) {
      req.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer ${config.bearerToken}',
      );
    }
    req.headers.set(HttpHeaders.acceptHeader, 'application/json');

    const mutatingMethods = <String>{'POST', 'PATCH', 'PUT', 'DELETE'};
    if (mutatingMethods.contains(method)) {
      req.headers.set(
        'Idempotency-Key',
        idempotencyKey ?? _generateIdempotencyKey(),
      );
    }

    if (body != null) {
      final encoded = utf8.encode(jsonEncode(body));
      req.headers.contentType = ContentType.json;
      req.contentLength = encoded.length;
      req.add(encoded);
    }

    final resp = await req.close().timeout(_requestTimeout);
    final rawText = await _readBoundedUtf8(resp);

    if (resp.statusCode >= 300 && resp.statusCode < 400) {
      throw NukaApiException(
        statusCode: resp.statusCode,
        message: 'HTTP ${resp.statusCode}: redirects are disabled',
      );
    }

    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      ProblemDetailsDto? problem;
      var message = 'HTTP ${resp.statusCode}';
      if (rawText.isNotEmpty) {
        try {
          final parsed = jsonDecode(rawText);
          if (parsed is Map<String, dynamic>) {
            problem = ProblemDetailsDto.fromJson(parsed);
            message = '${problem.title}: ${problem.detail}';
          }
        } on Object {
          // Do not reflect raw non-ProblemDetails error payloads.
        }
      }
      throw NukaApiException(
        statusCode: resp.statusCode,
        message: message,
        problem: problem,
      );
    }

    final decoded = jsonDecode(rawText);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Expected JSON object response');
    }
    return decoded;
  }

  Future<CapabilitiesResponseDto> getCapabilities() async {
    final json = await _requestJson(method: 'GET', path: '/api/v1/capabilities');
    return CapabilitiesResponseDto.fromJson(json);
  }

  /// Unauthenticated pairing initiation (`POST /api/v1/devices/pair`).
  Future<DeviceSummaryDto> pairDevice(
    DevicePairRequestDto request, {
    String? idempotencyKey,
  }) async {
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/devices/pair',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
      includeAuth: false,
    );
    return DeviceSummaryDto.fromJson(json);
  }

  /// Unauthenticated SAS + OTP confirmation (`POST /api/v1/devices/{id}/confirm-sas`).
  Future<DeviceConfirmSasResponseDto> confirmDeviceSas(
    String deviceId,
    DeviceConfirmSasRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(deviceId, 'deviceId');
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/devices/${Uri.encodeComponent(deviceId)}/confirm-sas',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
      includeAuth: false,
    );
    return DeviceConfirmSasResponseDto.fromJson(json);
  }

  /// Unauthenticated PoP refresh token rotation (`POST /api/v1/auth/refresh`).
  Future<AuthRefreshResponseDto> refreshAuth(
    AuthRefreshRequestDto request, {
    String? idempotencyKey,
  }) async {
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/auth/refresh',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
      includeAuth: false,
    );
    return AuthRefreshResponseDto.fromJson(json);
  }

  /// Lists paired devices (`GET /api/v1/devices`).
  Future<DeviceListResponseDto> listDevices({
    String? cursor,
    int? limit,
  }) async {
    final query = <String, String>{
      'cursor': ?cursor,
      if (limit != null) 'limit': '$limit',
    };
    final json = await _requestJson(
      method: 'GET',
      path: '/api/v1/devices',
      queryParameters: query,
    );
    return DeviceListResponseDto.fromJson(json);
  }

  /// Dual-signed device key rotation (`POST /api/v1/devices/{id}/rotate-key`).
  Future<DeviceSummaryDto> rotateDeviceKey(
    String deviceId,
    DeviceRotateKeyRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(deviceId, 'deviceId');
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/devices/${Uri.encodeComponent(deviceId)}/rotate-key',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return DeviceSummaryDto.fromJson(json);
  }

  /// Revokes a device (`POST /api/v1/devices/{id}/revoke`).
  Future<GenericOkResponseDto> revokeDevice(
    String deviceId,
    DeviceRevokeRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(deviceId, 'deviceId');
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/devices/${Uri.encodeComponent(deviceId)}/revoke',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return GenericOkResponseDto.fromJson(json);
  }

  Future<ConversationSummaryDto> createConversation({
    String? title,
    String? idempotencyKey,
  }) async {
    final req = ConversationCreateRequestDto(v: 1, title: title);
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/conversations',
      body: req.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return ConversationSummaryDto.fromJson(json);
  }

  Future<ConversationListResponseDto> listConversations({
    String? cursor,
    int? limit,
  }) async {
    final query = <String, String>{
      'cursor': ?cursor,
      if (limit != null) 'limit': '$limit',
    };
    final json = await _requestJson(
      method: 'GET',
      path: '/api/v1/conversations',
      queryParameters: query,
    );
    return ConversationListResponseDto.fromJson(json);
  }

  Future<MessageListResponseDto> listMessages(
    String conversationId, {
    String? cursor,
    int? limit,
  }) async {
    _validatePathSegmentId(conversationId, 'conversationId');
    final query = <String, String>{
      'cursor': ?cursor,
      if (limit != null) 'limit': '$limit',
    };
    final json = await _requestJson(
      method: 'GET',
      path: '/api/v1/conversations/${Uri.encodeComponent(conversationId)}/messages',
      queryParameters: query,
    );
    return MessageListResponseDto.fromJson(json);
  }

  Future<ConversationSummaryDto> forkCleanConversation(
    String conversationId, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(conversationId, 'conversationId');
    final json = await _requestJson(
      method: 'POST',
      path:
          '/api/v1/conversations/${Uri.encodeComponent(conversationId)}/fork-clean',
      idempotencyKey: idempotencyKey,
    );
    return ConversationSummaryDto.fromJson(json);
  }

  Future<GenericOkResponseDto> cancelConversation(
    String conversationId, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(conversationId, 'conversationId');
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/conversations/${Uri.encodeComponent(conversationId)}/cancel',
      idempotencyKey: idempotencyKey,
    );
    return GenericOkResponseDto.fromJson(json);
  }

  Future<MemoryListResponseDto> listMemories({
    String? cursor,
    int? limit,
  }) async {
    final query = <String, String>{
      'cursor': ?cursor,
      if (limit != null) 'limit': '$limit',
    };
    final json = await _requestJson(
      method: 'GET',
      path: '/api/v1/memories',
      queryParameters: query,
    );
    return MemoryListResponseDto.fromJson(json);
  }

  Future<MemorySummaryDto> updateMemory(
    String memoryId,
    String content, {
    String? idempotencyKey,
  }) async {
    final req = MemoryUpdateRequestDto(
      v: 1,
      memoryId: memoryId,
      content: content,
    );
    final json = await _requestJson(
      method: 'PATCH',
      path: '/api/v1/memories',
      body: req.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return MemorySummaryDto.fromJson(json);
  }

  Future<GenericOkResponseDto> deleteMemory(
    String memoryId, {
    String? idempotencyKey,
  }) async {
    final json = await _requestJson(
      method: 'DELETE',
      path: '/api/v1/memories',
      queryParameters: <String, String>{'memory_id': memoryId},
      idempotencyKey: idempotencyKey,
    );
    return GenericOkResponseDto.fromJson(json);
  }

  Future<RuleListResponseDto> listRules({
    String? cursor,
    int? limit,
  }) async {
    final query = <String, String>{
      'cursor': ?cursor,
      if (limit != null) 'limit': '$limit',
    };
    final json = await _requestJson(
      method: 'GET',
      path: '/api/v1/rules',
      queryParameters: query,
    );
    return RuleListResponseDto.fromJson(json);
  }

  Future<GenericOkResponseDto> putRule({
    String? ruleId,
    required String maxAutonomyLevel,
    String? quietHoursJson,
    String? idempotencyKey,
  }) async {
    final req = RulePutRequestDto(
      v: 1,
      ruleId: ruleId,
      maxAutonomyLevel: maxAutonomyLevel,
      quietHoursJson: quietHoursJson,
    );
    final json = await _requestJson(
      method: 'PUT',
      path: '/api/v1/rules',
      body: req.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return GenericOkResponseDto.fromJson(json);
  }

  Future<GenericOkResponseDto> deleteRule(
    String ruleId, {
    String? idempotencyKey,
  }) async {
    final json = await _requestJson(
      method: 'DELETE',
      path: '/api/v1/rules',
      queryParameters: <String, String>{'rule_id': ruleId},
      idempotencyKey: idempotencyKey,
    );
    return GenericOkResponseDto.fromJson(json);
  }

  Future<AiAbuseReportResponseDto> submitAiAbuseReport({
    required String category,
    String? note0Pii,
    String? traceIdRef,
    String? idempotencyKey,
  }) async {
    final req = AiAbuseReportRequestDto(
      v: 1,
      category: category,
      note0Pii: note0Pii,
      traceIdRef: traceIdRef,
    );
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/reports/ai-abuse',
      body: req.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return AiAbuseReportResponseDto.fromJson(json);
  }

  /// Registers or updates the device's blind push endpoint (`PUT /api/v1/devices/{id}/push-endpoint`).
  Future<GenericOkResponseDto> registerPushEndpoint(
    String deviceId,
    DevicePushEndpointRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(deviceId, 'deviceId');
    final json = await _requestJson(
      method: 'PUT',
      path: '/api/v1/devices/${Uri.encodeComponent(deviceId)}/push-endpoint',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return GenericOkResponseDto.fromJson(json);
  }

  /// Lists L3 HITL approval inbox actions (`GET /api/v1/l3/actions`).
  Future<L3ActionListResponseDto> listL3Actions({
    String? status,
    String? cursor,
    int? limit,
  }) async {
    final query = <String, String>{
      'status': ?status,
      'cursor': ?cursor,
      if (limit != null) 'limit': '$limit',
    };
    final json = await _requestJson(
      method: 'GET',
      path: '/api/v1/l3/actions',
      queryParameters: query,
    );
    return L3ActionListResponseDto.fromJson(json);
  }

  /// Resolves an L3 action with signed decision (`POST /api/v1/l3/actions/{action_id}/resolve`).
  Future<L3ActionStatusResponseDto> resolveL3Action(
    String actionId,
    L3ResolveRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(actionId, 'actionId');
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/l3/actions/${Uri.encodeComponent(actionId)}/resolve',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return L3ActionStatusResponseDto.fromJson(json);
  }

  /// Submits a signed L3 inquiry response (`POST /api/v1/l3/actions/{action_id}/inquiry-response`).
  Future<L3ActionStatusResponseDto> respondL3Inquiry(
    String actionId,
    L3InquiryResponseRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(actionId, 'actionId');
    final json = await _requestJson(
      method: 'POST',
      path:
          '/api/v1/l3/actions/${Uri.encodeComponent(actionId)}/inquiry-response',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return L3ActionStatusResponseDto.fromJson(json);
  }

  /// Reconciles an UNKNOWN_EXTERNAL_OUTCOME L3 action (`POST /api/v1/l3/actions/{action_id}/reconcile`).
  Future<L3ActionStatusResponseDto> reconcileL3Action(
    String actionId,
    L3ReconcileRequestDto request, {
    String? idempotencyKey,
  }) async {
    _validatePathSegmentId(actionId, 'actionId');
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/l3/actions/${Uri.encodeComponent(actionId)}/reconcile',
      body: request.toJson(),
      idempotencyKey: idempotencyKey,
    );
    return L3ActionStatusResponseDto.fromJson(json);
  }

  Future<WsTicketResponseDto> issueWsTicket({String? idempotencyKey}) async {
    final json = await _requestJson(
      method: 'POST',
      path: '/api/v1/ws/ticket',
      idempotencyKey: idempotencyKey,
    );
    return WsTicketResponseDto.fromJson(json);
  }

  /// Opens a WebSocket to `/api/v1/ws` with zero query params and zero
  /// subprotocols, authenticating exclusively via the first JSON frame.
  Future<NukaChatWebSocketSession> openChatWebSocket() async {
    final ticketResp = await issueWsTicket();
    final base = config.baseUri;
    final wsScheme = base.scheme.toLowerCase() == 'https' ? 'wss' : 'ws';
    final wsUri = Uri(
      scheme: wsScheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: '/api/v1/ws',
    );
    final socket = await WebSocket.connect(
      wsUri.toString(),
      protocols: null,
      customClient: _httpClient,
    );
    try {
      socket.add(
        jsonEncode(<String, dynamic>{
          'v': 1,
          'type': 'auth',
          'ticket': ticketResp.ticket,
        }),
      );
      return _RealNukaChatWebSocketSession._(socket);
    } on Object {
      await socket.close(WebSocketStatus.internalServerError);
      rethrow;
    }
  }

  void dispose() {
    _httpClient.close(force: true);
  }
}
