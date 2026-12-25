import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'core/theme/nuka_theme.dart';
import 'features/approvals_inbox/approvals_inbox_page.dart';
import 'features/assistant_chat/assistant_chat_page.dart';
import 'features/memory_manager/memory_manager_card.dart';
import 'features/modular_packs/modular_packs_card.dart';
import 'features/nuka_mascot/nuka_mascot_home_page.dart';
import 'features/system_audit/system_audit_card.dart';
import 'l10n/app_localizations.dart';

/// Selected bottom-navigation tab index notifier.
class SelectedTabNotifier extends Notifier<int> {
  @override
  int build() => 0;

  void select(int index) => state = index;
}

final selectedTabProvider = NotifierProvider<SelectedTabNotifier, int>(
  SelectedTabNotifier.new,
);

/// App theme mode notifier (light is default per Design System v3.0).
class NukaThemeModeNotifier extends Notifier<ThemeMode> {
  @override
  ThemeMode build() => ThemeMode.light;

  void setMode(ThemeMode mode) => state = mode;
}

final nukaThemeModeProvider =
    NotifierProvider<NukaThemeModeNotifier, ThemeMode>(
      NukaThemeModeNotifier.new,
    );

/// Accessibility reduced-motion preference notifier.
class ReducedMotionNotifier extends Notifier<bool> {
  @override
  bool build() => false;

  void setReducedMotion(bool value) => state = value;
}

final reducedMotionProvider =
    NotifierProvider<ReducedMotionNotifier, bool>(
      ReducedMotionNotifier.new,
    );

/// Root Nuka Flutter application.
class NukaApp extends ConsumerWidget {
  const NukaApp({
    this.locale,
    super.key,
  });

  final Locale? locale;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final themeMode = ref.watch(nukaThemeModeProvider);

    return MaterialApp(
      onGenerateTitle: (context) => AppLocalizations.of(context).appTitle,
      debugShowCheckedModeBanner: false,
      theme: NukaTheme.light(),
      darkTheme: NukaTheme.dark(),
      themeMode: themeMode,
      locale: locale ?? const Locale('es'),
      supportedLocales: const [
        Locale('es'),
        Locale('en'),
      ],
      localizationsDelegates: const [
        AppLocalizations.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: const NukaShell(),
    );
  }
}

/// Four-tab shell mapping the 6 canonical feature modules (Spec v5.4.0 §9.2):
/// - Inicio -> `nuka_mascot/`
/// - Chat -> `assistant_chat/` (incl. PTT voice controls bar)
/// - Pendientes -> `approvals_inbox/` (`FLAG_SECURE`)
/// - Ajustes -> `modular_packs/`, `memory_manager/`, `system_audit/`
class NukaShell extends ConsumerWidget {
  const NukaShell({super.key});

  static const List<Widget> _pages = [
    NukaMascotHomePage(),
    AssistantChatPage(),
    ApprovalsInboxPage(),
    _SettingsTabView(),
  ];

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final selectedIndex = ref.watch(selectedTabProvider);

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.appTitle),
      ),
      body: _pages[selectedIndex],
      bottomNavigationBar: NavigationBar(
        selectedIndex: selectedIndex,
        onDestinationSelected: ref.read(selectedTabProvider.notifier).select,
        destinations: [
          NavigationDestination(
            icon: const Icon(Icons.home_outlined),
            selectedIcon: const Icon(Icons.home),
            label: l10n.tabHome,
          ),
          NavigationDestination(
            icon: const Icon(Icons.chat_bubble_outline),
            selectedIcon: const Icon(Icons.chat_bubble),
            label: l10n.tabChat,
          ),
          NavigationDestination(
            icon: const Icon(Icons.verified_user_outlined),
            selectedIcon: const Icon(Icons.verified_user),
            label: l10n.tabPending,
          ),
          NavigationDestination(
            icon: const Icon(Icons.tune_outlined),
            selectedIcon: const Icon(Icons.tune),
            label: l10n.tabSettings,
          ),
        ],
      ),
    );
  }
}

class _SettingsTabView extends ConsumerWidget {
  const _SettingsTabView();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final themeMode = ref.watch(nukaThemeModeProvider);
    final reducedMotion = ref.watch(reducedMotionProvider);

    return SafeArea(
      child: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            child: SwitchListTile(
              title: Text(l10n.settingsThemeDark),
              subtitle: Text(l10n.settingsThemeLabel),
              value: themeMode == ThemeMode.dark,
              onChanged: (isDark) => ref
                  .read(nukaThemeModeProvider.notifier)
                  .setMode(isDark ? ThemeMode.dark : ThemeMode.light),
            ),
          ),
          const SizedBox(height: 8),
          Card(
            child: SwitchListTile(
              title: Text(l10n.settingsReducedMotion),
              value: reducedMotion,
              onChanged: (value) => ref
                  .read(reducedMotionProvider.notifier)
                  .setReducedMotion(value),
            ),
          ),
          const SizedBox(height: 8),
          const ModularPacksCard(),
          const SizedBox(height: 8),
          const MemoryManagerCard(),
          const SizedBox(height: 8),
          const SystemAuditCard(),
        ],
      ),
    );
  }
}
