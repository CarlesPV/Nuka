import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/api/nuka_api_client.dart';
import '../../core/api/nuka_api_repository.dart';
import '../../core/mascot/nuka_mascot_state.dart';
import '../nuka_mascot/mascot_controller.dart';

/// Immutable UI state for the assistant chat tab.
class ChatState {
  const ChatState({
    this.conversationId,
    this.isTainted = false,
    this.messages = const <MessageDto>[],
    this.streamingText = '',
    this.isStreaming = false,
    this.isLoading = false,
    this.errorMessage,
  });

  final String? conversationId;
  final bool isTainted;
  final List<MessageDto> messages;
  final String streamingText;
  final bool isStreaming;
  final bool isLoading;
  final String? errorMessage;

  ChatState copyWith({
    String? conversationId,
    bool clearConversationId = false,
    bool? isTainted,
    List<MessageDto>? messages,
    String? streamingText,
    bool? isStreaming,
    bool? isLoading,
    String? errorMessage,
    bool clearErrorMessage = false,
  }) {
    return ChatState(
      conversationId: clearConversationId
          ? null
          : (conversationId ?? this.conversationId),
      isTainted: isTainted ?? this.isTainted,
      messages: messages ?? this.messages,
      streamingText: streamingText ?? this.streamingText,
      isStreaming: isStreaming ?? this.isStreaming,
      isLoading: isLoading ?? this.isLoading,
      errorMessage: clearErrorMessage
          ? null
          : (errorMessage ?? this.errorMessage),
    );
  }
}

/// Manages active conversation history, WebSocket streaming turns, taint
/// propagation, cancellation, clean forks, Shiny trigger detection, and
/// 0-PII AI abuse report submission.
class ChatController extends Notifier<ChatState> {
  NukaChatWebSocketSession? _activeSession;
  StreamSubscription<Map<String, dynamic>>? _wsSubscription;
  int _localMessageCounter = 0;
  bool _disposed = false;
  Future<void>? _initialLoadFuture;

  @override
  ChatState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      final cancelSub = _wsSubscription?.cancel();
      _wsSubscription = null;
      if (cancelSub != null) {
        unawaited(cancelSub);
      }
      unawaited(_closeActiveSession());
    });
    _initialLoadFuture = _loadInitialConversation();
    return const ChatState(isLoading: true);
  }

  NukaApiRepository get _repo => ref.read(nukaApiRepositoryProvider);

  String _nextLocalId(String prefix) {
    _localMessageCounter += 1;
    return '${prefix}_local_$_localMessageCounter';
  }

  Future<void> _closeActiveSession() async {
    final sub = _wsSubscription;
    _wsSubscription = null;
    if (sub != null) {
      await sub.cancel();
    }
    final session = _activeSession;
    _activeSession = null;
    if (session != null) {
      try {
        await session.close();
      } on Object {
        // Ignore transport teardown errors during cleanup.
      }
    }
  }

  Future<void> _loadInitialConversation() async {
    try {
      final list = await _repo.listConversations();
      if (_disposed) {
        return;
      }
      if (list.conversations.isEmpty) {
        state = state.copyWith(isLoading: false, clearErrorMessage: true);
        return;
      }
      final first = list.conversations.first;
      final msgs = await _repo.listMessages(first.conversationId);
      if (_disposed) {
        return;
      }
      final anyMessageTainted = msgs.messages.any((m) => m.isTainted);
      state = state.copyWith(
        conversationId: first.conversationId,
        isTainted: first.isTainted || anyMessageTainted,
        messages: List<MessageDto>.unmodifiable(msgs.messages),
        isLoading: false,
        clearErrorMessage: true,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(isLoading: false, errorMessage: err.message);
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(isLoading: false);
      }
    }
  }

  Future<String> _ensureConversationId() async {
    final load = _initialLoadFuture;
    if (load != null) {
      await load;
    }
    final existing = state.conversationId;
    if (existing != null && existing.isNotEmpty) {
      return existing;
    }
    final created = await _repo.createConversation();
    if (!_disposed) {
      state = state.copyWith(
        conversationId: created.conversationId,
        isTainted: state.isTainted || created.isTainted,
      );
    }
    return created.conversationId;
  }

  Future<void> sendMessage(
    String rawText, {
    required String languageCode,
  }) async {
    final text = rawText.trim();
    if (text.isEmpty || _disposed) {
      return;
    }

    if (NukaMascotStateMachine.isShinyTriggerPhrase(text)) {
      ref.read(mascotControllerProvider.notifier).triggerShiny();
    }

    if (state.isStreaming) {
      await cancelTurn();
    }

    final userMessage = MessageDto(
      messageId: _nextLocalId('user'),
      role: 'user',
      content: text,
      isTainted: false,
      createdAt: '',
    );

    state = state.copyWith(
      messages: List<MessageDto>.unmodifiable(<MessageDto>[
        ...state.messages,
        userMessage,
      ]),
      streamingText: '',
      isStreaming: true,
      clearErrorMessage: true,
    );

    try {
      final convId = await _ensureConversationId();
      if (_disposed) {
        return;
      }

      await _closeActiveSession();
      final session = await _repo.openChatWebSocket();
      if (_disposed) {
        await session.close();
        return;
      }
      _activeSession = session;
      _wsSubscription = session.events.listen(
        _handleWsEvent,
        onError: _handleWsError,
      );

      await session.sendChat(
        conversationId: convId,
        text: text,
        language: languageCode,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isStreaming: false,
          streamingText: '',
          errorMessage: err.message,
        );
        ref
            .read(mascotControllerProvider.notifier)
            .setServerState(NukaMascotServerState.error);
      }
      await _closeActiveSession();
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isStreaming: false,
          streamingText: '',
          errorMessage: 'Connection error',
        );
        ref
            .read(mascotControllerProvider.notifier)
            .setServerState(NukaMascotServerState.error);
      }
      await _closeActiveSession();
    }
  }

  void _handleWsEvent(Map<String, dynamic> event) {
    if (_disposed) {
      return;
    }
    final rawType = event['type'];
    if (rawType is! String) {
      return;
    }
    switch (rawType) {
      case 'ASSISTANT_STATE_CHANGED':
        final stateWire = event['state'];
        if (stateWire is String) {
          ref
              .read(mascotControllerProvider.notifier)
              .setServerState(NukaMascotServerState.fromWireName(stateWire));
        }
      case 'chat.delta':
        final delta = event['delta'];
        if (delta is String && delta.isNotEmpty) {
          state = state.copyWith(
            streamingText: '${state.streamingText}$delta',
            isStreaming: true,
          );
        }
      case 'chat.done':
        final eventTainted = event['is_tainted'] == true;
        final finalText = state.streamingText;
        final updatedMessages = finalText.isEmpty
            ? state.messages
            : List<MessageDto>.unmodifiable(<MessageDto>[
                ...state.messages,
                MessageDto(
                  messageId: _nextLocalId('asst'),
                  role: 'assistant',
                  content: finalText,
                  isTainted: eventTainted,
                  createdAt: '',
                ),
              ]);
        state = state.copyWith(
          messages: updatedMessages,
          streamingText: '',
          isStreaming: false,
          isTainted: state.isTainted || eventTainted,
        );
        unawaited(_closeActiveSession());
      case 'chat.cancelled':
        final partialText = state.streamingText;
        final updatedMessages = partialText.isEmpty
            ? state.messages
            : List<MessageDto>.unmodifiable(<MessageDto>[
                ...state.messages,
                MessageDto(
                  messageId: _nextLocalId('asst'),
                  role: 'assistant',
                  content: partialText,
                  isTainted: state.isTainted,
                  createdAt: '',
                ),
              ]);
        state = state.copyWith(
          messages: updatedMessages,
          streamingText: '',
          isStreaming: false,
        );
        ref
            .read(mascotControllerProvider.notifier)
            .setServerState(NukaMascotServerState.idle);
        unawaited(_closeActiveSession());
      case 'error':
        final rawDetail = event['detail'];
        final rawMessage = event['message'];
        final detail = rawDetail is String
            ? rawDetail
            : (rawMessage is String ? rawMessage : 'Assistant error');
        state = state.copyWith(
          streamingText: '',
          isStreaming: false,
          errorMessage: detail,
        );
        ref
            .read(mascotControllerProvider.notifier)
            .setServerState(NukaMascotServerState.error);
        unawaited(_closeActiveSession());
      default:
        break;
    }
  }

  void _handleWsError(Object error) {
    if (_disposed) {
      return;
    }
    state = state.copyWith(
      streamingText: '',
      isStreaming: false,
      errorMessage: error is NukaApiException
          ? error.message
          : 'Connection error',
    );
    ref
        .read(mascotControllerProvider.notifier)
        .setServerState(NukaMascotServerState.error);
    unawaited(_closeActiveSession());
  }

  Future<void> cancelTurn() async {
    final convId = state.conversationId;
    final session = _activeSession;

    if (session != null && convId != null && convId.isNotEmpty) {
      try {
        await session.sendCancel(conversationId: convId);
      } on Object {
        // Proceed with REST cancel and local cleanup.
      }
    }

    if (convId != null && convId.isNotEmpty) {
      try {
        await _repo.cancelConversation(convId);
      } on Object {
        // Best-effort cancellation on server.
      }
    }

    await _closeActiveSession();

    if (!_disposed) {
      state = state.copyWith(isStreaming: false, streamingText: '');
      ref
          .read(mascotControllerProvider.notifier)
          .setServerState(NukaMascotServerState.idle);
    }
  }

  Future<void> forkClean() async {
    if (state.isStreaming) {
      await cancelTurn();
    } else {
      await _closeActiveSession();
    }

    final currentId = state.conversationId;
    try {
      final cleanConv = (currentId != null && currentId.isNotEmpty)
          ? await _repo.forkCleanConversation(currentId)
          : await _repo.createConversation();
      if (!_disposed) {
        state = state.copyWith(
          conversationId: cleanConv.conversationId,
          messages: const <MessageDto>[],
          streamingText: '',
          isStreaming: false,
          isTainted: cleanConv.isTainted,
          clearErrorMessage: true,
        );
        ref
            .read(mascotControllerProvider.notifier)
            .setServerState(NukaMascotServerState.idle);
      }
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorMessage: err.message);
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(errorMessage: 'Unable to start clean chat');
      }
    }
  }

  Future<AiAbuseReportResponseDto> submitAiAbuseReport({
    required String category,
    String? note0Pii,
    String? traceIdRef,
  }) {
    return _repo.submitAiAbuseReport(
      category: category,
      note0Pii: note0Pii,
      traceIdRef: traceIdRef,
    );
  }
}

final chatControllerProvider = NotifierProvider<ChatController, ChatState>(
  ChatController.new,
);
