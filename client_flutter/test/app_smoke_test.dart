import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/app.dart';
import 'package:nuka_client/core/theme/nuka_theme.dart';
import 'package:nuka_client/core/theme/nuka_tokens.dart';

Future<void> _pumpFrames(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

Finder _navTabFinder(String label) {
  final navBar = find.byType(NavigationBar);
  if (navBar.evaluate().isNotEmpty) {
    return find.descendant(of: navBar, matching: find.text(label));
  }
  final navRail = find.byType(NavigationRail);
  if (navRail.evaluate().isNotEmpty) {
    return find.descendant(of: navRail, matching: find.text(label));
  }
  return find.descendant(of: find.byType(NavigationDrawer), matching: find.text(label));
}

void main() {
  testWidgets('NukaApp defaults to light theme and renders all 4 canonical tabs (ES)', (
    tester,
  ) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: NukaApp(locale: Locale('es')),
      ),
    );
    await _pumpFrames(tester);

    final materialApp = tester.widget<MaterialApp>(find.byType(MaterialApp));
    expect(materialApp.themeMode, equals(ThemeMode.light));
    expect(materialApp.theme?.scaffoldBackgroundColor, equals(NukaTokens.lightBg));
    expect(
      materialApp.darkTheme?.scaffoldBackgroundColor,
      equals(NukaTokens.darkBg),
    );
    expect(materialApp.highContrastTheme, isNotNull);
    expect(materialApp.highContrastDarkTheme, isNotNull);

    expect(find.text('Inicio'), findsOneWidget);
    expect(_navTabFinder('Chat'), findsOneWidget);
    expect(find.text('Pendientes'), findsOneWidget);
    expect(find.text('Ajustes'), findsOneWidget);

    // Navigate across all 4 tabs and verify the 6 canonical modules surface cleanly.
    await tester.tap(_navTabFinder('Chat'));
    await _pumpFrames(tester);
    expect(find.text('Mantener para hablar'), findsOneWidget);

    await tester.tap(_navTabFinder('Pendientes'));
    await _pumpFrames(tester);
    expect(find.text('No tienes acciones pendientes'), findsOneWidget);

    await tester.tap(_navTabFinder('Ajustes'));
    await _pumpFrames(tester);
    expect(find.text('Módulos e idiomas'), findsOneWidget);
    expect(find.text('Qué recuerda Nuka'), findsOneWidget);
    expect(find.text('Estado de tu servidor'), findsOneWidget);
  });

  testWidgets('NukaApp honors supported English locale without forced Spanish override', (
    tester,
  ) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: NukaApp(locale: Locale('en')),
      ),
    );
    await _pumpFrames(tester);

    expect(find.text('Home'), findsOneWidget);
    expect(_navTabFinder('Chat'), findsOneWidget);
    expect(find.text('Pending'), findsOneWidget);
    expect(find.text('Settings'), findsOneWidget);
  });

  test('NukaApp locale resolution falls back to Spanish for unsupported locales', () {
    const supported = [Locale('es'), Locale('en')];
    expect(NukaApp.resolveSupportedLocale(const Locale('en', 'GB'), supported), equals(const Locale('en')));
    expect(NukaApp.resolveSupportedLocale(const Locale('es', 'ES'), supported), equals(const Locale('es')));
    expect(NukaApp.resolveSupportedLocale(const Locale('fr', 'FR'), supported), equals(const Locale('es')));
    expect(NukaApp.resolveSupportedLocale(null, supported), equals(const Locale('es')));
  });

  test('NukaTheme builders expose expected light, dark, and WCAG 1.4.11 outline tokens', () {
    final light = NukaTheme.light();
    final dark = NukaTheme.dark();
    expect(light.scaffoldBackgroundColor, equals(NukaTokens.lightBg));
    expect(dark.scaffoldBackgroundColor, equals(NukaTokens.darkBg));
    expect(light.colorScheme.outline, equals(NukaTokens.lightControlBorder));
    expect(dark.colorScheme.outline, equals(NukaTokens.darkControlBorder));
  });
}
