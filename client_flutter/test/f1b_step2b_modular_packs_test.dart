import 'dart:convert';

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/api/nuka_api_client.dart';
import 'package:nuka_client/core/api/nuka_api_repository.dart';
import 'package:nuka_client/core/theme/nuka_theme.dart';
import 'package:nuka_client/features/modular_packs/modular_packs_card.dart';
import 'package:nuka_client/features/modular_packs/modular_packs_controller.dart';
import 'package:nuka_client/l10n/app_localizations.dart';

// ---------------------------------------------------------------------------
// Deterministic test helpers (zero network, zero wall-clock nondeterminism)
// ---------------------------------------------------------------------------

final RegExp _bannedCharsPattern = RegExp(
  r'[\u2014\u2013\u2713\u{1F300}-\u{1FAFF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]',
  unicode: true,
);

const CapabilitiesResponseDto _personalCapabilities = CapabilitiesResponseDto(
  v: 1,
  sku: 'sku-personal',
  activePacks: <String>['pack-personal', 'pack-search', 'pack-domotics'],
  supportedLanguages: <SupportedLanguageDto>[
    SupportedLanguageDto(
      code: 'es',
      sttSla: 'tier1',
      ttsNative: true,
      piiNerVerified: true,
    ),
    SupportedLanguageDto(
      code: 'en',
      sttSla: 'tier1',
      ttsNative: true,
      piiNerVerified: true,
    ),
  ],
);

const CapabilitiesResponseDto _b2bCapabilities = CapabilitiesResponseDto(
  v: 1,
  sku: 'sku-b2b-f40',
  activePacks: <String>['pack-personal', 'pack-search'],
  supportedLanguages: <SupportedLanguageDto>[
    SupportedLanguageDto(
      code: 'es',
      sttSla: 'tier1',
      ttsNative: true,
      piiNerVerified: true,
    ),
    SupportedLanguageDto(
      code: 'en',
      sttSla: 'tier1',
      ttsNative: true,
      piiNerVerified: false,
    ),
  ],
);

String _encodeRule({
  required String ruleId,
  required String maxAutonomyLevel,
  String? quietHoursJson,
}) {
  return jsonEncode(<String, dynamic>{
    'rule_id': ruleId,
    'max_autonomy_level': maxAutonomyLevel,
    'quiet_hours_json': quietHoursJson,
  });
}

List<String> _generateRules(int count) {
  return List<String>.generate(
    count,
    (index) {
      final padded = (index + 1).toString().padLeft(2, '0');
      final level = 'L${index % 4}';
      return _encodeRule(
        ruleId: 'rule_$padded',
        maxAutonomyLevel: level,
      );
    },
    growable: false,
  );
}

class _SpyModularPacksRepository extends InMemoryNukaApiRepository {
  _SpyModularPacksRepository({
    this.capabilities = _personalCapabilities,
    super.initialRules,
  });

  final CapabilitiesResponseDto capabilities;
  int getCapabilitiesCalls = 0;
  int listRulesCalls = 0;
  int putRuleCalls = 0;
  int deleteRuleCalls = 0;
  final List<({String? ruleId, String maxAutonomyLevel, String? quietHoursJson})>
      recordedPutRules =
      <({String? ruleId, String maxAutonomyLevel, String? quietHoursJson})>[];
  final List<String> deletedRuleIds = <String>[];

  NukaApiException? capabilitiesException;
  NukaApiException? listRulesException;
  NukaApiException? putRuleException;
  NukaApiException? deleteRuleException;

  @override
  Future<CapabilitiesResponseDto> getCapabilities() async {
    getCapabilitiesCalls++;
    final exc = capabilitiesException;
    if (exc != null) {
      throw exc;
    }
    return capabilities;
  }

  @override
  Future<RuleListResponseDto> listRules({String? cursor, int? limit}) async {
    listRulesCalls++;
    final exc = listRulesException;
    if (exc != null) {
      throw exc;
    }
    return super.listRules(cursor: cursor, limit: limit);
  }

  @override
  Future<GenericOkResponseDto> putRule({
    String? ruleId,
    required String maxAutonomyLevel,
    String? quietHoursJson,
  }) async {
    putRuleCalls++;
    recordedPutRules.add((
      ruleId: ruleId,
      maxAutonomyLevel: maxAutonomyLevel,
      quietHoursJson: quietHoursJson,
    ));
    final exc = putRuleException;
    if (exc != null) {
      throw exc;
    }
    return super.putRule(
      ruleId: ruleId,
      maxAutonomyLevel: maxAutonomyLevel,
      quietHoursJson: quietHoursJson,
    );
  }

  @override
  Future<GenericOkResponseDto> deleteRule(String ruleId) async {
    deleteRuleCalls++;
    deletedRuleIds.add(ruleId);
    final exc = deleteRuleException;
    if (exc != null) {
      throw exc;
    }
    return super.deleteRule(ruleId);
  }
}

Future<void> _pumpFrames(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

Widget _buildModularPacksHost({
  required ProviderContainer container,
  required Locale locale,
  ThemeMode themeMode = ThemeMode.light,
  MediaQueryData? mediaQuery,
}) {
  final app = MaterialApp(
    theme: NukaTheme.light(),
    darkTheme: NukaTheme.dark(),
    themeMode: themeMode,
    locale: locale,
    supportedLocales: const <Locale>[Locale('es'), Locale('en')],
    localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
      AppLocalizations.delegate,
      GlobalMaterialLocalizations.delegate,
      GlobalWidgetsLocalizations.delegate,
      GlobalCupertinoLocalizations.delegate,
    ],
    home: const Scaffold(
      body: SafeArea(
        child: SingleChildScrollView(
          padding: EdgeInsets.all(16),
          child: ModularPacksCard(),
        ),
      ),
    ),
  );
  final child = mediaQuery != null
      ? MediaQuery(data: mediaQuery, child: app)
      : app;
  return UncontrolledProviderScope(container: container, child: child);
}

List<String> _collectVisibleTexts(WidgetTester tester) {
  final out = <String>[];
  for (final element in find.byType(Text).evaluate()) {
    final widget = element.widget as Text;
    if (widget.data != null) {
      out.add(widget.data!);
    } else if (widget.textSpan != null) {
      out.add(widget.textSpan!.toPlainText());
    }
  }
  return out;
}

void main() {
  // -------------------------------------------------------------------------
  // 1. Controller loading capabilities & rules
  // -------------------------------------------------------------------------
  group('ModularPacksController (RF-25)', () {
    test('loads sku, activePacks, supportedLanguages, and rules from repository', () async {
      final initialRule = _encodeRule(
        ruleId: 'rule_alpha',
        maxAutonomyLevel: 'L1',
        quietHoursJson: '{"start":"22:00","end":"07:00"}',
      );
      final repo = _SpyModularPacksRepository(
        capabilities: _personalCapabilities,
        initialRules: <String>[initialRule],
      );
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      // Trigger provider initialization and await explicit refresh.
      container.read(modularPacksControllerProvider);
      await container.read(modularPacksControllerProvider.notifier).refresh();

      final state = container.read(modularPacksControllerProvider);
      expect(repo.getCapabilitiesCalls, greaterThanOrEqualTo(1));
      expect(repo.listRulesCalls, greaterThanOrEqualTo(1));
      expect(state.isLoading, isFalse);
      expect(state.errorMessage, isNull);
      expect(state.sku, equals('sku-personal'));
      expect(
        state.activePacks,
        equals(<String>['pack-personal', 'pack-search', 'pack-domotics']),
      );
      expect(state.supportedLanguages, hasLength(2));
      expect(state.supportedLanguages.map((l) => l.code), equals(<String>['es', 'en']));
      expect(state.rules, hasLength(1));
      expect(state.rules.first, contains('rule_alpha'));
      expect(state.isB2bSku, isFalse);
      expect(state.isRulesLimitReached, isFalse);
    });

    test('loads default InMemoryNukaApiRepository capabilities cleanly', () async {
      final repo = InMemoryNukaApiRepository();
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      container.read(modularPacksControllerProvider);
      await container.read(modularPacksControllerProvider.notifier).refresh();

      final state = container.read(modularPacksControllerProvider);
      expect(state.sku, equals('sku-personal'));
      expect(state.activePacks, equals(<String>['core']));
      expect(state.supportedLanguages, hasLength(2));
      expect(state.isB2bSku, isFalse);
      expect(state.isRulesLimitReached, isFalse);
      expect(state.errorMessage, isNull);
    });

    test('marks isB2bSku true when capabilities reports sku-b2b-f40', () async {
      final repo = _SpyModularPacksRepository(capabilities: _b2bCapabilities);
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      container.read(modularPacksControllerProvider);
      await container.read(modularPacksControllerProvider.notifier).refresh();

      final state = container.read(modularPacksControllerProvider);
      expect(state.sku, equals('sku-b2b-f40'));
      expect(state.isB2bSku, isTrue);
      expect(state.activePacks, isNot(contains('pack-domotics')));
    });

    test('supports deterministic context rules CRUD across L0..L3 and surfaces repository errors', () async {
      final repo = _SpyModularPacksRepository();
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      container.read(modularPacksControllerProvider);
      final notifier = container.read(modularPacksControllerProvider.notifier);
      await notifier.refresh();

      // Create rules for L0..L3 including quiet hours JSON.
      await notifier.upsertRule(
        ruleId: 'rule_l0',
        maxAutonomyLevel: 'L0',
      );
      await notifier.upsertRule(
        ruleId: 'rule_l1_quiet',
        maxAutonomyLevel: 'L1',
        quietHoursJson: '{"start":"22:30","end":"07:00"}',
      );
      await notifier.upsertRule(
        ruleId: 'rule_l2',
        maxAutonomyLevel: 'L2',
      );
      await notifier.upsertRule(
        ruleId: 'rule_l3',
        maxAutonomyLevel: 'L3',
      );

      var state = container.read(modularPacksControllerProvider);
      expect(state.rules, hasLength(4));
      expect(state.errorMessage, isNull);
      expect(
        state.rules.any(
          (raw) =>
              raw.contains('rule_l1_quiet') &&
              raw.contains('L1') &&
              raw.contains('22:30'),
        ),
        isTrue,
      );

      // Update an existing rule without duplicating.
      await notifier.upsertRule(
        ruleId: 'rule_l1_quiet',
        maxAutonomyLevel: 'L2',
        quietHoursJson: '{"start":"23:00","end":"06:30"}',
      );
      state = container.read(modularPacksControllerProvider);
      expect(state.rules, hasLength(4));
      expect(
        state.rules.any(
          (raw) =>
              raw.contains('rule_l1_quiet') &&
              raw.contains('L2') &&
              raw.contains('23:00'),
        ),
        isTrue,
      );

      // Delete a rule.
      await notifier.deleteRule('rule_l3');
      state = container.read(modularPacksControllerProvider);
      expect(repo.deletedRuleIds, contains('rule_l3'));
      expect(state.rules, hasLength(3));
      expect(state.rules.any((raw) => raw.contains('rule_l3')), isFalse);

      // Surface repository errors cleanly on refresh, upsertRule, and deleteRule.
      repo.putRuleException = const NukaApiException(
        statusCode: 503,
        message: 'Rules backend temporarily unavailable',
      );
      await notifier.upsertRule(
        ruleId: 'rule_err',
        maxAutonomyLevel: 'L1',
      );
      state = container.read(modularPacksControllerProvider);
      expect(state.errorMessage, isNotNull);
      expect(state.rules, hasLength(3));
      repo.putRuleException = null;

      repo.deleteRuleException = const NukaApiException(
        statusCode: 500,
        message: 'Failed to delete rule',
      );
      await notifier.deleteRule('rule_l2');
      state = container.read(modularPacksControllerProvider);
      expect(state.errorMessage, isNotNull);
      expect(state.rules, hasLength(3));
      repo.deleteRuleException = null;

      repo.capabilitiesException = const NukaApiException(
        statusCode: 502,
        message: 'Capabilities upstream error',
      );
      await notifier.refresh();
      state = container.read(modularPacksControllerProvider);
      expect(state.errorMessage, isNotNull);
      expect(state.isLoading, isFalse);
    });

    test('enforces <= 64 context rules cap fail-closed without mutating state', () async {
      expect(kMaxContextRules, equals(64));

      final repo = _SpyModularPacksRepository(
        initialRules: _generateRules(kMaxContextRules),
      );
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      container.read(modularPacksControllerProvider);
      final notifier = container.read(modularPacksControllerProvider.notifier);
      await notifier.refresh();

      var state = container.read(modularPacksControllerProvider);
      expect(state.rules, hasLength(kMaxContextRules));
      expect(state.isRulesLimitReached, isTrue);

      // Attempt to add a 65th rule with an explicit new ID.
      await notifier.upsertRule(
        ruleId: 'rule_65',
        maxAutonomyLevel: 'L1',
      );
      // Attempt to add a 65th rule without an ID.
      await notifier.upsertRule(maxAutonomyLevel: 'L0');

      state = container.read(modularPacksControllerProvider);
      expect(repo.putRuleCalls, equals(0));
      expect(state.rules, hasLength(kMaxContextRules));
      expect(state.rules.any((raw) => raw.contains('rule_65')), isFalse);
      expect(state.errorMessage, isNotNull);
      expect(state.isRulesLimitReached, isTrue);

      // Deleting one rule drops count below 64 and clears the limit flag.
      await notifier.deleteRule('rule_64');
      state = container.read(modularPacksControllerProvider);
      expect(state.rules, hasLength(kMaxContextRules - 1));
      expect(state.isRulesLimitReached, isFalse);
    });
  });

  // -------------------------------------------------------------------------
  // 2. ModularPacksCard rendering, B2B SKU boundary, and 64-rule warning
  // -------------------------------------------------------------------------
  group('ModularPacksCard widget (RF-25)', () {
    testWidgets('renders SKU badge, active packs, and ES/EN STT/TTS/PII-NER indicators', (
      tester,
    ) async {
      final repo = _SpyModularPacksRepository(
        capabilities: _personalCapabilities,
        initialRules: <String>[
          _encodeRule(ruleId: 'rule_home', maxAutonomyLevel: 'L1'),
        ],
      );
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        _buildModularPacksHost(container: container, locale: const Locale('es')),
      );
      await _pumpFrames(tester);

      // SKU and all active packs.
      expect(find.textContaining('sku-personal'), findsWidgets);
      expect(find.textContaining('pack-personal'), findsWidgets);
      expect(find.textContaining('pack-search'), findsWidgets);
      expect(find.textContaining('pack-domotics'), findsWidgets);

      // Supported languages and STT/TTS/PII-NER indicators.
      final visibleJoined = _collectVisibleTexts(tester).join(' ');
      expect(visibleJoined.toLowerCase(), contains('es'));
      expect(visibleJoined.toLowerCase(), contains('en'));
      expect(visibleJoined.toLowerCase(), contains('stt'));
      expect(visibleJoined.toLowerCase(), contains('tts'));
      expect(visibleJoined.toLowerCase(), contains('pii'));
      expect(visibleJoined.toLowerCase(), contains('tier1'));

      // Existing context rule is surfaced.
      expect(find.textContaining('rule_home'), findsOneWidget);
    });

    testWidgets('shows explicit B2B SKU boundary notice and excludes pack-domotics as active', (
      tester,
    ) async {
      final repo = _SpyModularPacksRepository(capabilities: _b2bCapabilities);
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        _buildModularPacksHost(container: container, locale: const Locale('en')),
      );
      await _pumpFrames(tester);

      expect(find.textContaining('sku-b2b-f40'), findsWidgets);
      expect(find.textContaining('pack-personal'), findsWidgets);
      expect(find.textContaining('pack-search'), findsWidgets);

      // B2B boundary notice must explicitly mention B2B and pack-domotics exclusion.
      final texts = _collectVisibleTexts(tester);
      final hasBoundaryNotice = texts.any((t) {
        final lower = t.toLowerCase();
        return lower.contains('b2b') &&
            lower.contains('pack-domotics') &&
            (lower.contains('exclu') ||
                lower.contains('not included') ||
                lower.contains('not available') ||
                lower.contains('disabled') ||
                lower.contains('no incluido') ||
                lower.contains('no disponible'));
      });
      expect(
        hasBoundaryNotice,
        isTrue,
        reason: 'Expected explicit B2B SKU boundary notice excluding pack-domotics',
      );

      // pack-domotics must NOT appear as an active Chip or standalone pack label.
      final domoticsAsChip = find.descendant(
        of: find.byType(Chip),
        matching: find.textContaining('pack-domotics'),
      );
      expect(domoticsAsChip, findsNothing);

      final exactDomoticsLabels = find.text('pack-domotics');
      expect(exactDomoticsLabels, findsNothing);
    });

    testWidgets('displays 64-rule limit warning when kMaxContextRules is reached', (
      tester,
    ) async {
      final repo = _SpyModularPacksRepository(
        capabilities: _personalCapabilities,
        initialRules: _generateRules(kMaxContextRules),
      );
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        _buildModularPacksHost(container: container, locale: const Locale('es')),
      );
      await _pumpFrames(tester);

      final texts = _collectVisibleTexts(tester);
      final hasLimitWarning = texts.any((t) {
        final lower = t.toLowerCase();
        return t.contains('64') &&
            (lower.contains('límite') ||
                lower.contains('limite') ||
                lower.contains('limit') ||
                lower.contains('máx') ||
                lower.contains('max') ||
                lower.contains('cap') ||
                lower.contains('alcanzado') ||
                lower.contains('reached'));
      });
      expect(
        hasLimitWarning,
        isTrue,
        reason: 'Expected UI warning indicating the 64-rule limit has been reached',
      );
    });

    testWidgets('surfaces repository error cleanly in UI without crashing', (
      tester,
    ) async {
      final repo = _SpyModularPacksRepository()
        ..capabilitiesException = const NukaApiException(
          statusCode: 503,
          message: 'Capabilities service offline',
        );
      final container = ProviderContainer(
        overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        _buildModularPacksHost(container: container, locale: const Locale('en')),
      );
      await _pumpFrames(tester);

      expect(tester.takeException(), isNull);
      expect(find.textContaining('Capabilities service offline'), findsOneWidget);
    });
  });

  // -------------------------------------------------------------------------
  // 3. Localization (ES/EN), banned Unicode hygiene, and EAA / WCAG 2.2 A11y
  // -------------------------------------------------------------------------
  group('ModularPacksCard ES/EN localization and EAA/WCAG 2.2 A11y', () {
    testWidgets('renders distinct ES and EN localization with zero banned Unicode or emojis', (
      tester,
    ) async {
      final captured = <String, List<String>>{};

      for (final locale in const <Locale>[Locale('es'), Locale('en')]) {
        final repo = _SpyModularPacksRepository(
          capabilities: _b2bCapabilities,
          initialRules: <String>[
            _encodeRule(ruleId: 'rule_loc', maxAutonomyLevel: 'L1'),
          ],
        );
        final container = ProviderContainer(
          overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        await tester.pumpWidget(
          _buildModularPacksHost(container: container, locale: locale),
        );
        await _pumpFrames(tester);

        final texts = _collectVisibleTexts(tester);
        expect(texts, isNotEmpty);
        for (final text in texts) {
          expect(
            _bannedCharsPattern.hasMatch(text),
            isFalse,
            reason: 'Banned Unicode/emoji character in (${locale.languageCode}): "$text"',
          );
        }
        captured[locale.languageCode] = texts;
      }

      // ES and EN must not render identical localized copy.
      expect(
        captured['es']!.join('\n'),
        isNot(equals(captured['en']!.join('\n'))),
        reason: 'Expected distinct localized copy between ES and EN',
      );
    });

    for (final locale in const <Locale>[Locale('es'), Locale('en')]) {
      testWidgets('passes 200% TextScaler with zero overflow (${locale.languageCode})', (
        tester,
      ) async {
        tester.view.devicePixelRatio = 1.0;
        tester.view.physicalSize = const Size(390, 844);
        addTearDown(tester.view.reset);

        final repo = _SpyModularPacksRepository(
          capabilities: _b2bCapabilities,
          initialRules: _generateRules(3),
        );
        final container = ProviderContainer(
          overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        await tester.pumpWidget(
          _buildModularPacksHost(
            container: container,
            locale: locale,
            mediaQuery: const MediaQueryData(
              size: Size(390, 844),
              textScaler: TextScaler.linear(2.0),
            ),
          ),
        );
        await _pumpFrames(tester);

        expect(
          tester.takeException(),
          isNull,
          reason: 'RenderFlex overflow at 200% textScaler (${locale.languageCode})',
        );
      });

      testWidgets('meets WCAG 2.2 tap target and contrast guidelines (${locale.languageCode})', (
        tester,
      ) async {
        final handle = tester.ensureSemantics();
        try {
          tester.view.devicePixelRatio = 1.0;
          tester.view.physicalSize = const Size(420, 1200);
          addTearDown(tester.view.reset);

          final repo = _SpyModularPacksRepository(
            capabilities: _personalCapabilities,
            initialRules: <String>[
              _encodeRule(
                ruleId: 'rule_a11y',
                maxAutonomyLevel: 'L1',
                quietHoursJson: '{"start":"22:00","end":"07:00"}',
              ),
            ],
          );
          final container = ProviderContainer(
            overrides: [nukaApiRepositoryProvider.overrideWithValue(repo)],
          );
          addTearDown(container.dispose);

          await tester.pumpWidget(
            _buildModularPacksHost(
              container: container,
              locale: locale,
              themeMode: ThemeMode.light,
            ),
          );
          await _pumpFrames(tester);

          await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
          await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
          await expectLater(tester, meetsGuideline(textContrastGuideline));

          // Re-verify contrast in dark theme.
          await tester.pumpWidget(
            _buildModularPacksHost(
              container: container,
              locale: locale,
              themeMode: ThemeMode.dark,
            ),
          );
          await tester.pumpAndSettle();
          await expectLater(tester, meetsGuideline(textContrastGuideline));
        } finally {
          handle.dispose();
        }
      });
    }
  });
}
