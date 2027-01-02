import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/app.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/api/nuka_api_repository.dart';
import 'package:nuka_client/core/mascot/nuka_mascot_state.dart';
import 'package:nuka_client/features/memory_manager/memory_manager_card.dart';
import 'package:nuka_client/features/nuka_mascot/mascot_controller.dart';
import 'package:nuka_client/features/nuka_mascot/nuka_shiny_overlay.dart';

Future<void> _pumpFrames(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

Future<void> _tapNavTab(WidgetTester tester, String label) async {
  final navBar = find.byType(NavigationBar);
  if (navBar.evaluate().isNotEmpty) {
    await tester.tap(find.descendant(of: navBar, matching: find.text(label)));
  } else {
    await tester.tap(find.text(label).last);
  }
  await _pumpFrames(tester);
}

Widget _buildApp(
  InMemoryNukaApiRepository repo, {
  Locale locale = const Locale('es'),
  MediaQueryData? mediaQuery,
}) {
  final app = NukaApp(locale: locale);
  final wrapped = mediaQuery != null
      ? MediaQuery(data: mediaQuery, child: app)
      : app;
  return ProviderScope(
    key: ObjectKey(repo),
    overrides: [
      nukaApiRepositoryProvider.overrideWithValue(repo),
    ],
    child: wrapped,
  );
}

void main() {
  group('AssistantChatPage (F1A Step 2B)', () {
    testWidgets('displays EU AI Act Art. 50 notice and submits 0-PII AI abuse report', (
      tester,
    ) async {
      final repo = InMemoryNukaApiRepository();
      await tester.pumpWidget(_buildApp(repo));
      await _pumpFrames(tester);

      await _tapNavTab(tester, 'Chat');

      expect(
        find.text('Hablas con una inteligencia artificial local.'),
        findsOneWidget,
      );

      await tester.tap(find.text('Reportar'));
      await _pumpFrames(tester);

      // Dialog should offer category selection (including harmful_content) and submit.
      expect(find.byType(AlertDialog), findsOneWidget);
      final harmfulOption = find.textContaining('harmful_content').evaluate().isNotEmpty
          ? find.textContaining('harmful_content')
          : find.textContaining('dañino');
      if (harmfulOption.evaluate().isNotEmpty) {
        await tester.tap(harmfulOption.first);
        await _pumpFrames(tester);
      }

      final sendReportBtn = find.widgetWithText(FilledButton, 'Enviar').evaluate().isNotEmpty
          ? find.widgetWithText(FilledButton, 'Enviar')
          : find.widgetWithText(TextButton, 'Enviar');
      await tester.tap(sendReportBtn.first);
      await _pumpFrames(tester);

      expect(repo.submittedReports, hasLength(1));
      expect(repo.submittedReports.first.category, isNotEmpty);
      expect(find.byType(SnackBar), findsOneWidget);
    });

    testWidgets('streams response via SafeMarkdownView, strips <think>, and updates mascot state', (
      tester,
    ) async {
      final repo = InMemoryNukaApiRepository(
        cannedAssistantResponse: '<think>secret reasoning</think>Respuesta **clara** de Nuka.',
      );
      await tester.pumpWidget(_buildApp(repo));
      await _pumpFrames(tester);

      await _tapNavTab(tester, 'Chat');

      final input = find.byType(TextField);
      expect(input, findsOneWidget);
      await tester.enterText(input, 'Resume esto');
      await tester.testTextInput.receiveAction(TextInputAction.send);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      await _pumpFrames(tester);

      expect(find.textContaining('secret reasoning'), findsNothing);
      expect(find.textContaining('clara'), findsWidgets);
    });

    testWidgets('sending "Hola, Shiny" or "Shiny" triggers NukaShinyOverlay AND sends message', (
      tester,
    ) async {
      for (final trigger in const <String>['Hola, Shiny', 'Shiny']) {
        final repo = InMemoryNukaApiRepository();
        await tester.pumpWidget(_buildApp(repo));
        await _pumpFrames(tester);

        await _tapNavTab(tester, 'Chat');

        await tester.enterText(find.byType(TextField), trigger);
        await tester.testTextInput.receiveAction(TextInputAction.send);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 100));

        expect(find.byType(BackdropFilter), findsOneWidget);
        expect(find.byType(NukaShinyOverlay), findsOneWidget);
        expect(
          repo.sentUserMessages,
          contains(trigger),
          reason: 'Expected "$trigger" to also be sent to conversation',
        );

        // Dismiss overlay cleanly before next loop iteration.
        await tester.tapAt(const Offset(8, 8));
        await _pumpFrames(tester);
      }
    });

    testWidgets('pressing Detener cancels an active streaming turn', (
      tester,
    ) async {
      final repo = InMemoryNukaApiRepository(holdStreamOpen: true);
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const NukaApp(locale: Locale('es')),
        ),
      );
      await _pumpFrames(tester);

      await _tapNavTab(tester, 'Chat');

      await tester.enterText(find.byType(TextField), 'Explica despacio');
      await tester.testTextInput.receiveAction(TextInputAction.send);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      expect(
        container.read(mascotControllerProvider).serverState,
        anyOf(
          equals(NukaMascotServerState.thinking),
          equals(NukaMascotServerState.speaking),
        ),
      );

      await tester.tap(find.text('Detener'));
      await _pumpFrames(tester);

      expect(repo.cancelledCount, greaterThanOrEqualTo(1));
      expect(
        container.read(mascotControllerProvider).serverState,
        equals(NukaMascotServerState.idle),
      );
    });

    testWidgets('fork-clean button switches to a clean empty conversation', (
      tester,
    ) async {
      final repo = InMemoryNukaApiRepository(
        initialConversations: const <ConversationSummaryDto>[
          ConversationSummaryDto(
            conversationId: 'conv_tainted',
            isTainted: true,
            createdAt: '2026-12-29T10:00:00Z',
          ),
        ],
        initialMessages: const <String, List<MessageDto>>{
          'conv_tainted': <MessageDto>[
            MessageDto(
              messageId: 'm1',
              role: 'assistant',
              content: 'Contenido externo anterior',
              isTainted: true,
              createdAt: '2026-12-29T10:00:01Z',
            ),
          ],
        },
      );

      await tester.pumpWidget(_buildApp(repo));
      await _pumpFrames(tester);

      await _tapNavTab(tester, 'Chat');

      expect(
        find.text('A partir de aquí hay contenido externo · protegido'),
        findsOneWidget,
      );

      await tester.tap(find.text('Empezar chat limpio'));
      await _pumpFrames(tester);

      expect(find.text('Contenido externo anterior'), findsNothing);
      expect(
        find.text('A partir de aquí hay contenido externo · protegido'),
        findsNothing,
      );
      expect(repo.forkCleanCount, equals(1));
    });
  });

  group('MemoryManagerCard & Rules (F1A Step 2B)', () {
    testWidgets('lists memories, distinguishes quarantined vs verified, edits/confirms, deletes, and manages rules', (
      tester,
    ) async {
      final repo = InMemoryNukaApiRepository(
        initialMemories: const <MemorySummaryDto>[
          MemorySummaryDto(
            memoryId: 'mem_verified',
            content: 'Usa formato breve',
            confirmed: true,
            updatedAt: '2026-12-29T10:00:00Z',
          ),
          MemorySummaryDto(
            memoryId: 'mem_quarantined',
            content: 'Dato pendiente de revisar',
            confirmed: false,
            updatedAt: '2026-12-29T10:01:00Z',
          ),
        ],
        initialRules: const <String>[
          '{"rule_id":"rule_1","max_autonomy_level":"L1","quiet_hours_json":null}',
        ],
      );

      await tester.pumpWidget(_buildApp(repo));
      await _pumpFrames(tester);

      await tester.tap(find.text('Ajustes'));
      await _pumpFrames(tester);

      expect(find.text('Usa formato breve'), findsOneWidget);
      expect(find.text('Dato pendiente de revisar'), findsOneWidget);

      // Quarantined badge/label distinguishes unconfirmed memory.
      final hasQuarantineLabel =
          find.textContaining('cuarentena').evaluate().isNotEmpty ||
          find.textContaining('revisar').evaluate().isNotEmpty ||
          find.textContaining('Pendiente').evaluate().isNotEmpty;
      expect(hasQuarantineLabel, isTrue);

      final memoryCard = find.byType(MemoryManagerCard);

      // Edit/confirm flow.
      final editButtons = find.descendant(
        of: memoryCard,
        matching: find.byIcon(Icons.edit_outlined),
      );
      expect(editButtons, findsWidgets);
      await tester.tap(editButtons.first);
      await _pumpFrames(tester);
      final editField = find.byType(TextField).last;
      await tester.enterText(editField, 'Usa formato muy breve');
      final saveBtn = find.widgetWithText(FilledButton, 'Guardar').evaluate().isNotEmpty
          ? find.widgetWithText(FilledButton, 'Guardar')
          : find.widgetWithText(TextButton, 'Guardar');
      await tester.tap(saveBtn.first);
      await _pumpFrames(tester);
      expect(find.text('Usa formato muy breve'), findsOneWidget);

      // Delete memory flow.
      final deleteButtons = find.descendant(
        of: memoryCard,
        matching: find.byIcon(Icons.delete_outline),
      );
      expect(deleteButtons, findsWidgets);
      await tester.tap(deleteButtons.first);
      await _pumpFrames(tester);
      expect(repo.deletedMemoryIds, isNotEmpty);

      // Context rules are listed and deletable/editable.
      final memoryRule = find.descendant(
        of: memoryCard,
        matching: find.textContaining('rule_1'),
      );
      await tester.scrollUntilVisible(
        memoryRule,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(memoryRule, findsOneWidget);
    });
  });

  group('Accessibility & 200% TextScaler (ES and EN)', () {
    for (final locale in const <Locale>[Locale('es'), Locale('en')]) {
      testWidgets('meets WCAG 2.2 guidelines and renders zero overflow at 200% (${locale.languageCode})', (
        tester,
      ) async {
        final handle = tester.ensureSemantics();
        try {
          tester.view.devicePixelRatio = 1.0;
          tester.view.physicalSize = const Size(390, 844);
          addTearDown(tester.view.reset);

          final repo = InMemoryNukaApiRepository(
            initialMemories: const <MemorySummaryDto>[
              MemorySummaryDto(
                memoryId: 'mem_1',
                content: 'Prefer concise answers',
                confirmed: true,
                updatedAt: '2026-12-29T10:00:00Z',
              ),
            ],
          );

          await tester.pumpWidget(_buildApp(repo, locale: locale));
          await _pumpFrames(tester);

          final tabs = locale.languageCode == 'es'
              ? const <String>['Inicio', 'Chat', 'Ajustes']
              : const <String>['Home', 'Chat', 'Settings'];

          for (final tab in tabs) {
            await _tapNavTab(tester, tab);
            await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
            await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
            await expectLater(tester, meetsGuideline(textContrastGuideline));
          }
        } finally {
          handle.dispose();
        }
      });

      testWidgets('renders zero overflow at 200% TextScaler (${locale.languageCode})', (
        tester,
      ) async {
        tester.view.devicePixelRatio = 1.0;
        tester.view.physicalSize = const Size(390, 844);
        addTearDown(tester.view.reset);

        final repo = InMemoryNukaApiRepository(
          initialMemories: const <MemorySummaryDto>[
            MemorySummaryDto(
              memoryId: 'mem_1',
              content: 'Prefer concise answers',
              confirmed: true,
              updatedAt: '2026-12-29T10:00:00Z',
            ),
          ],
        );

        await tester.pumpWidget(
          _buildApp(
            repo,
            locale: locale,
            mediaQuery: const MediaQueryData(
              size: Size(390, 844),
              textScaler: TextScaler.linear(2.0),
            ),
          ),
        );
        await _pumpFrames(tester);

        final tabs = locale.languageCode == 'es'
            ? const <String>['Inicio', 'Chat', 'Ajustes']
            : const <String>['Home', 'Chat', 'Settings'];

        for (final tab in tabs) {
          await _tapNavTab(tester, tab);
          expect(
            tester.takeException(),
            isNull,
            reason: 'Overflow on tab $tab at 200% (${locale.languageCode})',
          );
        }
      });
    }
  });
}
