import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nuka_client/core/mascot/nuka_mascot_state.dart';

void main() {
  late Map<String, dynamic> specJson;

  setUpAll(() {
    specJson = jsonDecode(
      File('../assets/branding_v3/nuka_mascot_state_machine.json')
          .readAsStringSync(),
    ) as Map<String, dynamic>;
  });

  test('server states 0..8 match nuka_mascot_state_machine.json exactly', () {
    final inputs = specJson['inputs'] as List<dynamic>;
    final stateInput = inputs.firstWhere(
      (i) => (i as Map<String, dynamic>)['name'] == 'state',
    ) as Map<String, dynamic>;
    final values = stateInput['values'] as Map<String, dynamic>;

    expect(NukaMascotServerState.values.length, equals(9));
    expect(values.length, equals(9));

    for (final entry in values.entries) {
      final code = int.parse(entry.key);
      final wireName = entry.value as String;
      final state = NukaMascotServerState.fromCode(code);
      expect(state.wireName, equals(wireName));
      expect(NukaMascotServerState.fromWireName(wireName), equals(state));
    }
    expect(
      NukaMascotServerState.fromCode(5),
      equals(NukaMascotServerState.waitingApproval),
    );
  });

  test('precedence and 7 petting blockingStates match JSON contract', () {
    final jsonPrecedence = (specJson['statePrecedence'] as List<dynamic>)
        .cast<String>();
    final dartPrecedence =
        NukaMascotStateMachine.precedence.map((s) => s.wireName).toList();
    expect(dartPrecedence, equals(jsonPrecedence));

    final pettingPolicy = specJson['pettingPolicy'] as Map<String, dynamic>;
    final jsonBlocking =
        (pettingPolicy['blockingStates'] as List<dynamic>).cast<String>().toSet();
    final dartBlocking =
        NukaMascotStateMachine.blockingStates.map((s) => s.wireName).toSet();
    expect(dartBlocking, equals(jsonBlocking));
    expect(dartBlocking.length, equals(7));
    expect(dartBlocking, contains('thinking'));
    expect(dartBlocking, contains('waiting_approval'));
    expect(dartBlocking, contains('shiny'));
  });

  test('petting is blocked in all 7 blocking states and allowed in idle/happy/sleeping', () {
    for (final state in NukaMascotServerState.values) {
      final snap = NukaMascotSnapshot(serverState: state);
      final after = NukaMascotStateMachine.startPetting(snap);
      final expectedBlocked = snap.effectiveState.isPettingBlocked;
      expect(after.isPetting, equals(!expectedBlocked));
    }

    const shinySnap = NukaMascotSnapshot(isShinyActive: true);
    expect(
      NukaMascotStateMachine.startPetting(shinySnap).isPetting,
      isFalse,
    );
  });

  test('shiny returns to interrupted active turn, waitingApproval, or idle', () {
    // Active turn interrupted: listening -> shiny -> listening.
    const listening = NukaMascotSnapshot(
      serverState: NukaMascotServerState.listening,
    );
    final shinyFromListening = NukaMascotStateMachine.triggerShiny(listening);
    expect(shinyFromListening.effectiveState, equals(NukaMascotVisualState.shiny));
    expect(
      shinyFromListening.interruptedServerState,
      equals(NukaMascotServerState.listening),
    );
    final restoredListening =
        NukaMascotStateMachine.dismissShiny(shinyFromListening);
    expect(restoredListening.isShinyActive, isFalse);
    expect(restoredListening.serverState, equals(NukaMascotServerState.listening));

    // Pending L3 without active turn -> shiny -> waitingApproval.
    const pending = NukaMascotSnapshot(
      serverState: NukaMascotServerState.idle,
      pendingL3Count: 2,
    );
    final shinyFromPending = NukaMascotStateMachine.triggerShiny(pending);
    expect(shinyFromPending.effectiveState, equals(NukaMascotVisualState.shiny));
    final restoredPending =
        NukaMascotStateMachine.dismissShiny(shinyFromPending);
    expect(
      restoredPending.serverState,
      equals(NukaMascotServerState.waitingApproval),
    );

    // Idle with no pending L3 -> shiny -> idle.
    const idle = NukaMascotSnapshot(serverState: NukaMascotServerState.idle);
    final shinyFromIdle = NukaMascotStateMachine.triggerShiny(idle);
    final restoredIdle = NukaMascotStateMachine.dismissShiny(shinyFromIdle);
    expect(restoredIdle.serverState, equals(NukaMascotServerState.idle));

    // Offline and error take precedence over shiny.
    const offline = NukaMascotSnapshot(
      serverState: NukaMascotServerState.offline,
    );
    expect(
      NukaMascotStateMachine.triggerShiny(offline).isShinyActive,
      isFalse,
    );
    const error = NukaMascotSnapshot(
      serverState: NukaMascotServerState.error,
    );
    expect(
      NukaMascotStateMachine.triggerShiny(error).isShinyActive,
      isFalse,
    );
  });

  test('shiny trigger phrase normalization matches standalone Shiny or ES/EN greeting + Shiny', () {
    const shouldMatch = <String>[
      'Shiny',
      'shiny',
      '¡Shiny!',
      'Hola, Shiny',
      'hola shiny',
      '¡Hola, Shiny!',
      '  hola   shiny  ',
      'Buenas, Shiny',
      'Buenos días Shiny',
      'buenos dias, shiny!',
      'Buenas tardes Shiny',
      'Qué tal, Shiny?',
      'Hi Shiny',
      'Hey, Shiny!',
      'Hello Shiny',
      'Good morning, Shiny',
      'Good evening Shiny',
    ];
    for (final phrase in shouldMatch) {
      expect(
        NukaMascotStateMachine.isShinyTriggerPhrase(phrase),
        isTrue,
        reason: 'Expected Shiny trigger to match "$phrase"',
      );
    }

    final shouldNotMatch = <String>[
      'my shiny new phone',
      'el coche es shiny',
      'is this shiny?',
      'tell me about shiny',
      'shiny object',
      '',
      'hola',
      '${'a' * 200} shiny',
    ];
    for (final phrase in shouldNotMatch) {
      expect(
        NukaMascotStateMachine.isShinyTriggerPhrase(phrase),
        isFalse,
        reason: 'Expected Shiny trigger NOT to match "$phrase"',
      );
    }
  });

  test('reducedMotion disables continuous animation flag', () {
    const normal = NukaMascotSnapshot();
    expect(normal.reducedMotion, isFalse);
    expect(normal.shouldAnimateContinuously, isTrue);

    final reduced = NukaMascotStateMachine.applyReducedMotion(
      normal,
      reducedMotion: true,
    );
    expect(reduced.reducedMotion, isTrue);
    expect(reduced.shouldAnimateContinuously, isFalse);
  });
}
