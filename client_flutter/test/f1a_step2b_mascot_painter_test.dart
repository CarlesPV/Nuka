import 'dart:ui' as ui;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/app.dart';
import 'package:nuka_client/core/mascot/nuka_mascot_state.dart';
import 'package:nuka_client/features/nuka_mascot/mascot_controller.dart';
import 'package:nuka_client/features/nuka_mascot/nuka_mascot_home_page.dart';
import 'package:nuka_client/features/nuka_mascot/nuka_mascot_painter.dart';
import 'package:nuka_client/features/nuka_mascot/nuka_mascot_widget.dart';
import 'package:nuka_client/features/nuka_mascot/nuka_shiny_overlay.dart';
import 'package:nuka_client/l10n/app_localizations.dart';

void main() {
  group('NukaMascotPainter', () {
    test('renders all 11 visual states across light/dark, background, and reducedMotion', () {
      for (final visualState in NukaMascotVisualState.values) {
        for (final isLightTheme in const <bool>[true, false]) {
          for (final showBackground in const <bool>[true, false]) {
            for (final reducedMotion in const <bool>[false, true]) {
              final recorder = ui.PictureRecorder();
              final canvas = Canvas(recorder);
              final painter = NukaMascotPainter(
                visualState: visualState,
                elapsedSeconds: reducedMotion ? 0.0 : 1.25,
                isLightTheme: isLightTheme,
                showBackground: showBackground,
                reducedMotion: reducedMotion,
              );

              expect(
                () => painter.paint(canvas, const Size(140, 140)),
                returnsNormally,
                reason:
                    'Painter threw for $visualState (light=$isLightTheme, bg=$showBackground, rm=$reducedMotion)',
              );

              final picture = recorder.endRecording();
              picture.dispose();
            }
          }
        }
      }
    });

    test('shouldRepaint returns true on any relevant property change and false when identical', () {
      const base = NukaMascotPainter(
        visualState: NukaMascotVisualState.idle,
        elapsedSeconds: 1.0,
        isLightTheme: true,
        showBackground: false,
        reducedMotion: false,
      );

      expect(
        base.shouldRepaint(
          const NukaMascotPainter(
            visualState: NukaMascotVisualState.idle,
            elapsedSeconds: 1.0,
            isLightTheme: true,
            showBackground: false,
            reducedMotion: false,
          ),
        ),
        isFalse,
      );

      expect(
        base.shouldRepaint(
          const NukaMascotPainter(
            visualState: NukaMascotVisualState.thinking,
            elapsedSeconds: 1.0,
            isLightTheme: true,
            showBackground: false,
            reducedMotion: false,
          ),
        ),
        isTrue,
      );

      expect(
        base.shouldRepaint(
          const NukaMascotPainter(
            visualState: NukaMascotVisualState.idle,
            elapsedSeconds: 1.5,
            isLightTheme: true,
            showBackground: false,
            reducedMotion: false,
          ),
        ),
        isTrue,
      );

      expect(
        base.shouldRepaint(
          const NukaMascotPainter(
            visualState: NukaMascotVisualState.idle,
            elapsedSeconds: 1.0,
            isLightTheme: false,
            showBackground: false,
            reducedMotion: false,
          ),
        ),
        isTrue,
      );

      expect(
        base.shouldRepaint(
          const NukaMascotPainter(
            visualState: NukaMascotVisualState.idle,
            elapsedSeconds: 1.0,
            isLightTheme: true,
            showBackground: true,
            reducedMotion: false,
          ),
        ),
        isTrue,
      );

      expect(
        base.shouldRepaint(
          const NukaMascotPainter(
            visualState: NukaMascotVisualState.idle,
            elapsedSeconds: 1.0,
            isLightTheme: true,
            showBackground: false,
            reducedMotion: true,
          ),
        ),
        isTrue,
      );
    });

    testWidgets('CustomPaint mounts cleanly for all 11 states', (tester) async {
      for (final visualState in NukaMascotVisualState.values) {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Center(
                child: SizedBox(
                  width: 140,
                  height: 140,
                  child: CustomPaint(
                    painter: NukaMascotPainter(
                      visualState: visualState,
                      elapsedSeconds: 0.75,
                      isLightTheme: true,
                      showBackground: false,
                      reducedMotion: false,
                    ),
                  ),
                ),
              ),
            ),
          ),
        );
        expect(find.byType(CustomPaint), findsWidgets);
        expect(tester.takeException(), isNull);
      }
    });
  });

  group('NukaMascotWidget', () {
    testWidgets('long-press in idle enters petting and releases back after hold', (
      tester,
    ) async {
      final container = ProviderContainer();
      addTearDown(container.dispose);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
            locale: Locale('es'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Center(
                child: NukaMascotWidget(
                  size: 160,
                  showBackground: false,
                  interactive: true,
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pump();

      final gesture = await tester.startGesture(
        tester.getCenter(find.byType(NukaMascotWidget)),
      );
      await tester.pump(const Duration(milliseconds: 600));

      expect(
        container.read(mascotControllerProvider).effectiveState,
        equals(NukaMascotVisualState.petting),
      );

      await gesture.up();
      await tester.pump(
        const Duration(milliseconds: NukaMascotStateMachine.pettingReleaseHoldMs + 200),
      );

      expect(
        container.read(mascotControllerProvider).effectiveState,
        equals(NukaMascotVisualState.idle),
      );
    });

    testWidgets('long-press in blocking states (thinking, offline) does not enter petting', (
      tester,
    ) async {
      for (final blocking in const <NukaMascotServerState>[
        NukaMascotServerState.thinking,
        NukaMascotServerState.offline,
      ]) {
        final container = ProviderContainer();
        addTearDown(container.dispose);
        container.read(mascotControllerProvider.notifier).setServerState(blocking);

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const MaterialApp(
              locale: Locale('es'),
              localizationsDelegates: AppLocalizations.localizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: Scaffold(
                body: Center(
                  child: NukaMascotWidget(
                    size: 160,
                    showBackground: false,
                    interactive: true,
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pump();

        final gesture = await tester.startGesture(
          tester.getCenter(find.byType(NukaMascotWidget)),
        );
        await tester.pump(const Duration(milliseconds: 600));

        final snap = container.read(mascotControllerProvider);
        expect(snap.isPetting, isFalse, reason: 'Petting must be blocked in $blocking');
        expect(snap.serverState, equals(blocking));

        await gesture.up();
        await tester.pump();
      }
    });

    testWidgets('pauses continuous animation when reducedMotion is true', (
      tester,
    ) async {
      final container = ProviderContainer();
      addTearDown(container.dispose);
      container.read(reducedMotionProvider.notifier).setReducedMotion(true);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MediaQuery(
            data: MediaQueryData(disableAnimations: true),
            child: MaterialApp(
              locale: Locale('es'),
              localizationsDelegates: AppLocalizations.localizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: Scaffold(
                body: Center(
                  child: NukaMascotWidget(
                    size: 160,
                    showBackground: false,
                  ),
                ),
              ),
            ),
          ),
        ),
      );

      // pumpAndSettle completes immediately only when no unbounded animation repeats.
      await tester.pumpAndSettle(const Duration(milliseconds: 100));
      final customPaint = tester.widget<CustomPaint>(
        find.descendant(
          of: find.byType(NukaMascotWidget),
          matching: find.byType(CustomPaint),
        ),
      );
      final painter = customPaint.painter as NukaMascotPainter;
      expect(painter.reducedMotion, isTrue);
    });
  });

  group('NukaShinyOverlay', () {
    Widget buildOverlayHost(ProviderContainer container) {
      return UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
          locale: Locale('es'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: NukaShinyOverlay(
              child: Center(child: Text('Host Screen')),
            ),
          ),
        ),
      );
    }

    testWidgets('renders BackdropFilter modal when active and dismisses on outside tap', (
      tester,
    ) async {
      final container = ProviderContainer();
      addTearDown(container.dispose);

      await tester.pumpWidget(buildOverlayHost(container));
      await tester.pump();
      expect(find.byType(BackdropFilter), findsNothing);

      container.read(mascotControllerProvider.notifier).triggerShiny();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      expect(find.byType(BackdropFilter), findsOneWidget);
      expect(
        container.read(mascotControllerProvider).effectiveState,
        equals(NukaMascotVisualState.shiny),
      );

      // Tap near the top-left corner outside the centered modal card.
      await tester.tapAt(const Offset(8, 8));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      expect(container.read(mascotControllerProvider).isShinyActive, isFalse);
      expect(
        container.read(mascotControllerProvider).serverState,
        equals(NukaMascotServerState.idle),
      );
      expect(find.byType(BackdropFilter), findsNothing);
    });

    testWidgets('dismisses on Escape key and restores interrupted active turn', (
      tester,
    ) async {
      final container = ProviderContainer();
      addTearDown(container.dispose);
      final controller = container.read(mascotControllerProvider.notifier);
      controller.setServerState(NukaMascotServerState.thinking);

      await tester.pumpWidget(buildOverlayHost(container));
      await tester.pump();

      controller.triggerShiny();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));
      expect(find.byType(BackdropFilter), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      final snap = container.read(mascotControllerProvider);
      expect(snap.isShinyActive, isFalse);
      expect(snap.serverState, equals(NukaMascotServerState.thinking));
    });

    testWidgets('auto-dismisses after 4500ms and restores waitingApproval when pendingL3Count > 0', (
      tester,
    ) async {
      final container = ProviderContainer();
      addTearDown(container.dispose);
      final controller = container.read(mascotControllerProvider.notifier);
      controller.setPendingL3Count(2);

      await tester.pumpWidget(buildOverlayHost(container));
      await tester.pump();

      controller.triggerShiny();
      await tester.pump();
      expect(find.byType(BackdropFilter), findsOneWidget);

      await tester.pump(const Duration(milliseconds: 4600));
      await tester.pump();

      final snap = container.read(mascotControllerProvider);
      expect(snap.isShinyActive, isFalse);
      expect(snap.serverState, equals(NukaMascotServerState.waitingApproval));
      expect(find.byType(BackdropFilter), findsNothing);
    });
  });

  group('NukaMascotHomePage', () {
    testWidgets('shows NukaMascotWidget free-standing, status label, connection indicator, and Chat button', (
      tester,
    ) async {
      final container = ProviderContainer();
      addTearDown(container.dispose);
      container.read(reducedMotionProvider.notifier).setReducedMotion(true);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
            locale: Locale('es'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: NukaMascotHomePage()),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final mascot = tester.widget<NukaMascotWidget>(
        find.byType(NukaMascotWidget),
      );
      expect(mascot.showBackground, isFalse);

      // Status label matches idle state in Spanish.
      expect(find.text('En calma'), findsWidgets);

      // Connection status indicator is visible (either offline or online copy).
      final hasConnectionIndicator =
          find.textContaining('conexión').evaluate().isNotEmpty ||
          find.textContaining('Conectado').evaluate().isNotEmpty ||
          find.textContaining('Local').evaluate().isNotEmpty;
      expect(hasConnectionIndicator, isTrue);

      // Quick button switches selectedTabProvider to Chat tab (index 1).
      expect(container.read(selectedTabProvider), equals(0));
      final chatButton = find.widgetWithText(FilledButton, 'Chat').evaluate().isNotEmpty
          ? find.widgetWithText(FilledButton, 'Chat')
          : find.byIcon(Icons.chat_bubble_outline);
      expect(chatButton, findsOneWidget);
      await tester.tap(chatButton.first);
      await tester.pumpAndSettle();
      expect(container.read(selectedTabProvider), equals(1));
    });
  });
}
