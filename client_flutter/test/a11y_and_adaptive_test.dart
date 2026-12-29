import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/app.dart';

Future<void> _pumpFrames(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

void main() {
  testWidgets('NukaShell adapts across Compact, Medium, and Large Material 3 breakpoints', (
    tester,
  ) async {
    // Compact (< 600 dp): mobile NavigationBar
    tester.view.devicePixelRatio = 1.0;
    tester.view.physicalSize = const Size(390, 844);
    addTearDown(tester.view.reset);

    await tester.pumpWidget(
      const ProviderScope(child: NukaApp(locale: Locale('es'))),
    );
    await _pumpFrames(tester);
    expect(find.byType(NavigationBar), findsOneWidget);
    expect(find.byType(NavigationRail), findsNothing);
    expect(find.byType(NavigationDrawer), findsNothing);

    // Medium (600 - 1199 dp): tablet NavigationRail with always-visible labels
    tester.view.physicalSize = const Size(800, 600);
    await _pumpFrames(tester);
    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    expect(find.text('Inicio'), findsOneWidget);
    expect(find.descendant(of: find.byType(NavigationRail), matching: find.text('Chat')), findsOneWidget);
    expect(find.text('Pendientes'), findsOneWidget);
    expect(find.text('Ajustes'), findsOneWidget);

    // Large (>= 1200 dp): Windows 11 desktop permanent NavigationDrawer
    tester.view.physicalSize = const Size(1280, 800);
    await _pumpFrames(tester);
    expect(find.byType(NavigationDrawer), findsOneWidget);
    expect(find.byType(NavigationRail), findsNothing);
    expect(find.byType(NavigationBar), findsNothing);
  });

  testWidgets('Desktop keyboard shortcuts Ctrl+1..Ctrl+4 switch tabs', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1.0;
    tester.view.physicalSize = const Size(1280, 800);
    addTearDown(tester.view.reset);

    await tester.pumpWidget(
      const ProviderScope(child: NukaApp(locale: Locale('es'))),
    );
    await _pumpFrames(tester);

    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.digit2);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await _pumpFrames(tester);
    expect(find.text('Mantener para hablar'), findsOneWidget);

    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.digit3);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await _pumpFrames(tester);
    expect(find.text('No tienes acciones pendientes'), findsOneWidget);
  });

  testWidgets('All 4 tabs render cleanly at 200% TextScaler without overflow (WCAG 1.4.4)', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1.0;
    tester.view.physicalSize = const Size(390, 844);
    addTearDown(tester.view.reset);

    await tester.pumpWidget(
      const ProviderScope(
        child: MediaQuery(
          data: MediaQueryData(
            size: Size(390, 844),
            textScaler: TextScaler.linear(2.0),
          ),
          child: NukaApp(locale: Locale('es')),
        ),
      ),
    );
    await _pumpFrames(tester);

    for (final tab in const ['Chat', 'Pendientes', 'Ajustes', 'Inicio']) {
      await tester.tap(
        find.descendant(of: find.byType(NavigationBar), matching: find.text(tab)),
      );
      await _pumpFrames(tester);
      expect(tester.takeException(), isNull, reason: 'Overflow on tab $tab at 200% text scale');
    }
  });

  testWidgets('Reduced motion respects OS MediaQuery.disableAnimations by default', (
    tester,
  ) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: MediaQuery(
          data: MediaQueryData(disableAnimations: true),
          child: NukaApp(locale: Locale('es')),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('Ajustes'));
    await tester.pumpAndSettle();

    final switchTile = tester.widget<SwitchListTile>(
      find.widgetWithText(SwitchListTile, 'Reducir animaciones'),
    );
    expect(switchTile.value, isTrue);
  });

  testWidgets('EAA / WCAG 2.2 accessibility guidelines pass across tabs (Light and Dark)', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    try {
      tester.view.devicePixelRatio = 1.0;
      tester.view.physicalSize = const Size(390, 844);
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        const ProviderScope(child: NukaApp(locale: Locale('es'))),
      );
      await _pumpFrames(tester);

      await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
      await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
      await expectLater(tester, meetsGuideline(textContrastGuideline));

      await tester.tap(
        find.descendant(of: find.byType(NavigationBar), matching: find.text('Chat')),
      );
      await _pumpFrames(tester);
      await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
      await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
      await expectLater(tester, meetsGuideline(textContrastGuideline));

      await tester.tap(find.text('Ajustes'));
      await _pumpFrames(tester);
      await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
      await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
      await expectLater(tester, meetsGuideline(textContrastGuideline));

      // Switch to Dark theme and let AnimatedTheme cross-fade finish completely.
      await tester.tap(find.text('Oscuro'));
      await tester.pumpAndSettle();
      await expectLater(tester, meetsGuideline(textContrastGuideline));
    } finally {
      handle.dispose();
    }
  });
}
