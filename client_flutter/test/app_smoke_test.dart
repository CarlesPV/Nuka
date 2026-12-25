import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nuka_client/app.dart';
import 'package:nuka_client/core/theme/nuka_theme.dart';
import 'package:nuka_client/core/theme/nuka_tokens.dart';

void main() {
  testWidgets('NukaApp defaults to light theme and renders all 4 canonical tabs', (
    tester,
  ) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: NukaApp(),
      ),
    );
    await tester.pumpAndSettle();

    final materialApp = tester.widget<MaterialApp>(find.byType(MaterialApp));
    expect(materialApp.themeMode, equals(ThemeMode.light));
    expect(materialApp.theme?.scaffoldBackgroundColor, equals(NukaTokens.lightBg));
    expect(
      materialApp.darkTheme?.scaffoldBackgroundColor,
      equals(NukaTokens.darkBg),
    );

    expect(find.text('Inicio'), findsOneWidget);
    expect(find.text('Chat'), findsOneWidget);
    expect(find.text('Pendientes'), findsOneWidget);
    expect(find.text('Ajustes'), findsOneWidget);

    // Navigate across all 4 tabs and verify the 6 canonical modules surface cleanly.
    await tester.tap(find.text('Chat'));
    await tester.pumpAndSettle();
    expect(find.text('Mantener para hablar'), findsOneWidget);

    await tester.tap(find.text('Pendientes'));
    await tester.pumpAndSettle();
    expect(find.text('No tienes acciones pendientes'), findsOneWidget);

    await tester.tap(find.text('Ajustes'));
    await tester.pumpAndSettle();
    expect(find.text('Módulos e idiomas'), findsOneWidget);
    expect(find.text('Qué recuerda Nuka'), findsOneWidget);
    expect(find.text('Estado de tu servidor'), findsOneWidget);
  });

  test('NukaTheme builders expose expected light and dark backgrounds', () {
    expect(NukaTheme.light().scaffoldBackgroundColor, equals(NukaTokens.lightBg));
    expect(NukaTheme.dark().scaffoldBackgroundColor, equals(NukaTokens.darkBg));
  });
}
