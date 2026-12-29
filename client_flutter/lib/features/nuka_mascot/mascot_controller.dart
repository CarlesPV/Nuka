import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/mascot/nuka_mascot_state.dart';

/// Manages the live Nuka mascot state machine, auto-return timers, petting
/// release hold, and Shiny Easter-egg overlay dismissal.
class MascotController extends Notifier<NukaMascotSnapshot> {
  Timer? _autoReturnTimer;
  Timer? _pettingReleaseTimer;
  Timer? _shinyTimer;

  @override
  NukaMascotSnapshot build() {
    ref.onDispose(_cancelAllTimers);
    return const NukaMascotSnapshot();
  }

  void _cancelAllTimers() {
    _autoReturnTimer?.cancel();
    _autoReturnTimer = null;
    _pettingReleaseTimer?.cancel();
    _pettingReleaseTimer = null;
    _shinyTimer?.cancel();
    _shinyTimer = null;
  }

  void setServerState(NukaMascotServerState next) {
    _autoReturnTimer?.cancel();
    _autoReturnTimer = null;

    var updated = state.copyWith(serverState: next);
    if (updated.effectiveState.isPettingBlocked && updated.isPetting) {
      _pettingReleaseTimer?.cancel();
      _pettingReleaseTimer = null;
      updated = updated.copyWith(isPetting: false);
    }
    state = updated;

    if (next == NukaMascotServerState.happy) {
      _autoReturnTimer = Timer(
        const Duration(milliseconds: NukaMascotStateMachine.happyAutoReturnMs),
        _handleAutoReturn,
      );
    } else if (next == NukaMascotServerState.error) {
      _autoReturnTimer = Timer(
        const Duration(milliseconds: NukaMascotStateMachine.errorAutoReturnMs),
        _handleAutoReturn,
      );
    }
  }

  void _handleAutoReturn() {
    _autoReturnTimer = null;
    state = NukaMascotStateMachine.autoReturn(state);
  }

  void setPendingL3Count(int count) {
    final clamped = count < 0 ? 0 : count;
    var updated = state.copyWith(pendingL3Count: clamped);
    if (updated.effectiveState.isPettingBlocked && updated.isPetting) {
      _pettingReleaseTimer?.cancel();
      _pettingReleaseTimer = null;
      updated = updated.copyWith(isPetting: false);
    }
    state = updated;
  }

  void startPetting() {
    _pettingReleaseTimer?.cancel();
    _pettingReleaseTimer = null;
    state = NukaMascotStateMachine.startPetting(state);
  }

  void stopPetting() {
    _pettingReleaseTimer?.cancel();
    _pettingReleaseTimer = null;
    if (!state.isPetting) {
      return;
    }
    _pettingReleaseTimer = Timer(
      const Duration(milliseconds: NukaMascotStateMachine.pettingReleaseHoldMs),
      () {
        _pettingReleaseTimer = null;
        state = NukaMascotStateMachine.stopPetting(state);
      },
    );
  }

  void triggerShiny() {
    final next = NukaMascotStateMachine.triggerShiny(state);
    state = next;
    if (next.isShinyActive) {
      _pettingReleaseTimer?.cancel();
      _pettingReleaseTimer = null;
      _shinyTimer?.cancel();
      _shinyTimer = Timer(
        const Duration(milliseconds: NukaMascotStateMachine.shinyAutoReturnMs),
        dismissShiny,
      );
    }
  }

  void dismissShiny() {
    _shinyTimer?.cancel();
    _shinyTimer = null;
    state = NukaMascotStateMachine.dismissShiny(state);
  }

  void applyReducedMotion(bool reducedMotion) {
    state = NukaMascotStateMachine.applyReducedMotion(
      state,
      reducedMotion: reducedMotion,
    );
  }
}

final mascotControllerProvider =
    NotifierProvider<MascotController, NukaMascotSnapshot>(
      MascotController.new,
    );
