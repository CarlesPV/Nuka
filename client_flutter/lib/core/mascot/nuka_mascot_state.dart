/// Server-driven mascot states (0..8) synchronized 1:1 with
/// `assets/branding_v3/nuka_mascot_state_machine.json` (Spec v5.4.0).
enum NukaMascotServerState {
  idle(0, 'idle', 'En calma'),
  listening(1, 'listening', 'Escuchando'),
  thinking(2, 'thinking', 'Pensando'),
  speaking(3, 'speaking', 'Hablando'),
  happy(4, 'happy', 'Contenta'),
  waitingApproval(5, 'waiting_approval', 'Pendiente de ti'),
  offline(6, 'offline', 'Sin conexión'),
  sleeping(7, 'sleeping', 'Descansando'),
  error(8, 'error', 'Algo falló');

  const NukaMascotServerState(this.code, this.wireName, this.defaultLabelEs);

  final int code;
  final String wireName;
  final String defaultLabelEs;

  static NukaMascotServerState fromCode(int code) {
    for (final state in NukaMascotServerState.values) {
      if (state.code == code) {
        return state;
      }
    }
    return NukaMascotServerState.idle;
  }

  static NukaMascotServerState fromWireName(String name) {
    for (final state in NukaMascotServerState.values) {
      if (state.wireName == name) {
        return state;
      }
    }
    return NukaMascotServerState.idle;
  }

  bool get isActiveTurn =>
      this == NukaMascotServerState.listening ||
      this == NukaMascotServerState.thinking ||
      this == NukaMascotServerState.speaking;
}

/// Effective visual mascot state including local overlays (`petting`, `shiny`).
enum NukaMascotVisualState {
  offline('offline', 0),
  error('error', 1),
  shiny('shiny', 2),
  listening('listening', 3),
  speaking('speaking', 4),
  thinking('thinking', 5),
  waitingApproval('waiting_approval', 6),
  petting('petting', 7),
  happy('happy', 8),
  sleeping('sleeping', 9),
  idle('idle', 10);

  const NukaMascotVisualState(this.wireName, this.precedenceRank);

  final String wireName;
  final int precedenceRank;

  bool get isPettingBlocked =>
      NukaMascotStateMachine.blockingStates.contains(this);
}

/// Immutable state snapshot for the Nuka mascot state machine.
class NukaMascotSnapshot {
  const NukaMascotSnapshot({
    this.serverState = NukaMascotServerState.idle,
    this.pendingL3Count = 0,
    this.isPetting = false,
    this.isShinyActive = false,
    this.interruptedServerState,
    this.reducedMotion = false,
    this.isLightTheme = true,
    this.showBackground = false,
  });

  final NukaMascotServerState serverState;
  final int pendingL3Count;
  final bool isPetting;
  final bool isShinyActive;
  final NukaMascotServerState? interruptedServerState;
  final bool reducedMotion;
  final bool isLightTheme;
  final bool showBackground;

  /// Effective state resolved using strict JSON precedence order:
  /// offline > error > shiny > listening > speaking > thinking >
  /// waiting_approval > petting > happy > sleeping > idle.
  NukaMascotVisualState get effectiveState {
    if (serverState == NukaMascotServerState.offline) {
      return NukaMascotVisualState.offline;
    }
    if (serverState == NukaMascotServerState.error) {
      return NukaMascotVisualState.error;
    }
    if (isShinyActive) {
      return NukaMascotVisualState.shiny;
    }
    if (serverState == NukaMascotServerState.listening) {
      return NukaMascotVisualState.listening;
    }
    if (serverState == NukaMascotServerState.speaking) {
      return NukaMascotVisualState.speaking;
    }
    if (serverState == NukaMascotServerState.thinking) {
      return NukaMascotVisualState.thinking;
    }
    if (serverState == NukaMascotServerState.waitingApproval ||
        pendingL3Count > 0) {
      return NukaMascotVisualState.waitingApproval;
    }
    if (isPetting) {
      return NukaMascotVisualState.petting;
    }
    if (serverState == NukaMascotServerState.happy) {
      return NukaMascotVisualState.happy;
    }
    if (serverState == NukaMascotServerState.sleeping) {
      return NukaMascotVisualState.sleeping;
    }
    return NukaMascotVisualState.idle;
  }

  /// True when continuous animations should run (disabled under reducedMotion).
  bool get shouldAnimateContinuously => !reducedMotion;

  NukaMascotSnapshot copyWith({
    NukaMascotServerState? serverState,
    int? pendingL3Count,
    bool? isPetting,
    bool? isShinyActive,
    NukaMascotServerState? interruptedServerState,
    bool clearInterruptedServerState = false,
    bool? reducedMotion,
    bool? isLightTheme,
    bool? showBackground,
  }) {
    return NukaMascotSnapshot(
      serverState: serverState ?? this.serverState,
      pendingL3Count: pendingL3Count ?? this.pendingL3Count,
      isPetting: isPetting ?? this.isPetting,
      isShinyActive: isShinyActive ?? this.isShinyActive,
      interruptedServerState: clearInterruptedServerState
          ? null
          : (interruptedServerState ?? this.interruptedServerState),
      reducedMotion: reducedMotion ?? this.reducedMotion,
      isLightTheme: isLightTheme ?? this.isLightTheme,
      showBackground: showBackground ?? this.showBackground,
    );
  }
}

/// Pure transition rules matching `nuka_mascot_state_machine.json`.
abstract final class NukaMascotStateMachine {
  static const int happyAutoReturnMs = 2500;
  static const int errorAutoReturnMs = 3000;
  static const int shinyAutoReturnMs = 4500;
  static const int pettingReleaseHoldMs = 1400;
  static const int sleepingIdleTimeoutMs = 900000;

  /// Exact 7 blocking states for petting overlay.
  static const Set<NukaMascotVisualState> blockingStates = {
    NukaMascotVisualState.offline,
    NukaMascotVisualState.error,
    NukaMascotVisualState.listening,
    NukaMascotVisualState.speaking,
    NukaMascotVisualState.thinking,
    NukaMascotVisualState.waitingApproval,
    NukaMascotVisualState.shiny,
  };

  /// Strict precedence ordering matching `statePrecedence`.
  static const List<NukaMascotVisualState> precedence = [
    NukaMascotVisualState.offline,
    NukaMascotVisualState.error,
    NukaMascotVisualState.shiny,
    NukaMascotVisualState.listening,
    NukaMascotVisualState.speaking,
    NukaMascotVisualState.thinking,
    NukaMascotVisualState.waitingApproval,
    NukaMascotVisualState.petting,
    NukaMascotVisualState.happy,
    NukaMascotVisualState.sleeping,
    NukaMascotVisualState.idle,
  ];

  static const int maxShinyInputLength = 120;

  static const Set<String> shinyExactPhrases = {
    'hola shiny',
    'hola, shiny',
  };

  static const Set<String> shinyGreetingPrefixes = {
    // Spanish greetings
    'hola',
    'holi',
    'holaa',
    'buenas',
    'buen dia',
    'buenos dias',
    'buenas tardes',
    'buenas noches',
    'saludos',
    'que tal',
    'que pasa',
    'ey',
    'hey',
    'epa',
    'holis',
    'hola que tal',
    // English greetings
    'hi',
    'hello',
    'howdy',
    'greetings',
    'yo',
    'good morning',
    'good afternoon',
    'good evening',
    'good night',
    'whats up',
    "what's up",
    'sup',
    'hiya',
  };

  static String _normalizeShinyInput(String input) {
    var normalized = input.trim().toLowerCase();
    // Strip leading/trailing punctuation and whitespace in O(n).
    var start = 0;
    var end = normalized.length;
    const edgeChars = '¡!¿?.,;:- \t\n\r';
    while (start < end && edgeChars.contains(normalized[start])) {
      start++;
    }
    while (end > start && edgeChars.contains(normalized[end - 1])) {
      end--;
    }
    normalized = normalized.substring(start, end);
    // Strip Spanish diacritics.
    normalized = normalized
        .replaceAll('á', 'a')
        .replaceAll('é', 'e')
        .replaceAll('í', 'i')
        .replaceAll('ó', 'o')
        .replaceAll('ú', 'u')
        .replaceAll('ü', 'u');
    // Collapse internal whitespace.
    return normalized.replaceAll(RegExp(r'\s+'), ' ');
  }

  /// Normalizes user text/PTT input and matches standalone "Shiny" or an
  /// allowed ES/EN greeting followed by "Shiny" (bounded length, zero ReDoS).
  /// Rejects loose occurrences of "shiny" inside longer sentences.
  static bool isShinyTriggerPhrase(String input) {
    if (input.length > maxShinyInputLength) {
      return false;
    }
    final normalized = _normalizeShinyInput(input);
    if (normalized.isEmpty) {
      return false;
    }
    if (normalized == 'shiny') {
      return true;
    }
    if (!normalized.endsWith('shiny')) {
      return false;
    }
    final prefixRaw = normalized.substring(0, normalized.length - 5);
    const separators = ',:- ';
    var sepStart = prefixRaw.length;
    while (sepStart > 0 && separators.contains(prefixRaw[sepStart - 1])) {
      sepStart--;
    }
    // Require at least one separator character between greeting and "shiny".
    if (sepStart == prefixRaw.length) {
      return false;
    }
    final greeting = prefixRaw.substring(0, sepStart);
    return shinyGreetingPrefixes.contains(greeting);
  }

  static NukaMascotSnapshot startPetting(NukaMascotSnapshot current) {
    if (current.effectiveState.isPettingBlocked) {
      return current;
    }
    return current.copyWith(isPetting: true);
  }

  static NukaMascotSnapshot stopPetting(NukaMascotSnapshot current) {
    return current.copyWith(isPetting: false);
  }

  static NukaMascotSnapshot triggerShiny(NukaMascotSnapshot current) {
    if (current.serverState == NukaMascotServerState.offline ||
        current.serverState == NukaMascotServerState.error) {
      return current;
    }
    final interrupted = current.serverState.isActiveTurn
        ? current.serverState
        : null;
    return current.copyWith(
      isShinyActive: true,
      isPetting: false,
      interruptedServerState: interrupted,
      clearInterruptedServerState: interrupted == null,
    );
  }

  /// Resolves `autoReturnTarget.shiny`:
  /// 1. Interrupted active turn (`listening`/`thinking`/`speaking`) if present.
  /// 2. `waiting_approval` (5) if `pendingL3Count > 0`.
  /// 3. `idle` (0) otherwise.
  static NukaMascotSnapshot dismissShiny(NukaMascotSnapshot current) {
    if (!current.isShinyActive) {
      return current;
    }
    final interrupted = current.interruptedServerState;
    final NukaMascotServerState nextState;
    if (current.serverState == NukaMascotServerState.offline ||
        current.serverState == NukaMascotServerState.error) {
      nextState = current.serverState;
    } else if (interrupted != null && interrupted.isActiveTurn) {
      nextState = interrupted;
    } else if (current.pendingL3Count > 0) {
      nextState = NukaMascotServerState.waitingApproval;
    } else {
      nextState = NukaMascotServerState.idle;
    }
    return current.copyWith(
      serverState: nextState,
      isShinyActive: false,
      isPetting: false,
      clearInterruptedServerState: true,
    );
  }

  /// Resolves `autoReturnTarget` for transient states (`happy`, `error`).
  static NukaMascotSnapshot autoReturn(NukaMascotSnapshot current) {
    if (current.serverState == NukaMascotServerState.happy ||
        current.serverState == NukaMascotServerState.error) {
      final nextState = current.pendingL3Count > 0
          ? NukaMascotServerState.waitingApproval
          : NukaMascotServerState.idle;
      return current.copyWith(serverState: nextState);
    }
    return current;
  }

  static NukaMascotSnapshot applyReducedMotion(
    NukaMascotSnapshot current, {
    required bool reducedMotion,
  }) {
    return current.copyWith(reducedMotion: reducedMotion);
  }
}
