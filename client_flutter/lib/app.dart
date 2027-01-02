import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'core/security/flag_secure_channel.dart';
import 'core/theme/nuka_theme.dart';
import 'features/approvals_inbox/approvals_inbox_page.dart';
import 'features/assistant_chat/assistant_chat_page.dart';
import 'features/memory_manager/memory_manager_card.dart';
import 'features/modular_packs/modular_packs_card.dart';
import 'features/nuka_mascot/nuka_mascot_home_page.dart';
import 'features/nuka_mascot/nuka_shiny_overlay.dart';
import 'features/system_audit/device_management_card.dart';
import 'features/system_audit/system_audit_card.dart';
import 'l10n/app_localizations.dart';

/// Material 3 adaptive layout window classes (EAA / desktop + tablet + mobile).
enum NukaWindowClass {
  compact, // < 600 dp (bottom NavigationBar)
  medium, // 600 - 1199 dp (NavigationRail with always-visible labels)
  large, // >= 1200 dp (permanent NavigationDrawer)
}

NukaWindowClass windowClassForWidth(double width) {
  if (width >= 1200) {
    return NukaWindowClass.large;
  }
  if (width >= 600) {
    return NukaWindowClass.medium;
  }
  return NukaWindowClass.compact;
}

/// Selected primary navigation tab index notifier.
class SelectedTabNotifier extends Notifier<int> {
  @override
  int build() => 0;

  void select(int index) {
    if (index >= 0 && index < 4) {
      state = index;
    }
  }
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

/// Accessibility reduced-motion user override (`null` defers to OS setting).
class ReducedMotionNotifier extends Notifier<bool?> {
  @override
  bool? build() => null;

  void setReducedMotion(bool value) => state = value;

  void resetToSystem() => state = null;
}

final reducedMotionProvider = NotifierProvider<ReducedMotionNotifier, bool?>(
  ReducedMotionNotifier.new,
);

/// Resolves effective reduced-motion state honoring OS accessibility preferences.
bool effectiveReducedMotion(BuildContext context, WidgetRef ref) {
  return ref.watch(reducedMotionProvider) ??
      MediaQuery.disableAnimationsOf(context);
}

/// Root Nuka Flutter application.
///
/// Honors OS locale (`es`/`en` with fallback to `es`), OS high-contrast mode,
/// OS reduced-motion setting, and dynamic text scaling up to 200%+.
class NukaApp extends ConsumerWidget {
  const NukaApp({this.locale, super.key});

  final Locale? locale;

  static Locale resolveSupportedLocale(
    Locale? deviceLocale,
    Iterable<Locale> supportedLocales,
  ) {
    if (deviceLocale != null) {
      for (final supported in supportedLocales) {
        if (supported.languageCode == deviceLocale.languageCode) {
          return supported;
        }
      }
    }
    return const Locale('es');
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final themeMode = ref.watch(nukaThemeModeProvider);

    return MaterialApp(
      onGenerateTitle: (context) => AppLocalizations.of(context).appTitle,
      debugShowCheckedModeBanner: false,
      theme: NukaTheme.light(),
      darkTheme: NukaTheme.dark(),
      highContrastTheme: NukaTheme.highContrastLight(),
      highContrastDarkTheme: NukaTheme.highContrastDark(),
      themeMode: themeMode,
      locale: locale,
      supportedLocales: const [Locale('es'), Locale('en')],
      localeResolutionCallback: resolveSupportedLocale,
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

/// Adaptive four-tab shell mapping the 6 canonical feature modules (Spec v5.4.0 §9.2):
/// - Inicio -> `nuka_mascot/`
/// - Chat -> `assistant_chat/` (incl. PTT voice controls bar)
/// - Pendientes -> `approvals_inbox/` (`FLAG_SECURE`)
/// - Ajustes -> `modular_packs/`, `memory_manager/`, `system_audit/`
///
/// Adapts across Material 3 breakpoints (`Compact` -> `NavigationBar`,
/// `Medium` -> `NavigationRail`, `Large` -> permanent `NavigationDrawer`) and
/// provides desktop keyboard shortcuts (`Ctrl+1`..`Ctrl+4`).
class NukaShell extends ConsumerStatefulWidget {
  const NukaShell({super.key});

  @override
  ConsumerState<NukaShell> createState() => _NukaShellState();
}

class _NukaShellState extends ConsumerState<NukaShell> {
  static const FlagSecureChannel _flagSecure = FlagSecureChannel();

  static const List<Widget> _pages = [
    NukaMascotHomePage(),
    AssistantChatPage(),
    ApprovalsInboxPage(),
    _SettingsTabView(),
  ];

  @override
  void initState() {
    super.initState();
    final initialTab = ref.read(selectedTabProvider);
    unawaited(_flagSecure.setSecure(initialTab == 2 || initialTab == 3));
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final selectedIndex = ref.watch(selectedTabProvider);
    final selectTab = ref.read(selectedTabProvider.notifier).select;

    ref.listen<int>(selectedTabProvider, (previous, next) {
      unawaited(_flagSecure.setSecure(next == 2 || next == 3));
    });

    final labels = [
      l10n.tabHome,
      l10n.tabChat,
      l10n.tabPending,
      l10n.tabSettings,
    ];
    const icons = [
      Icons.home_outlined,
      Icons.chat_bubble_outline,
      Icons.verified_user_outlined,
      Icons.tune_outlined,
    ];
    const selectedIcons = [
      Icons.home,
      Icons.chat_bubble,
      Icons.verified_user,
      Icons.tune,
    ];

    return NukaShinyOverlay(
      child: CallbackShortcuts(
        bindings: <ShortcutActivator, VoidCallback>{
          const SingleActivator(LogicalKeyboardKey.digit1, control: true): () =>
              selectTab(0),
          const SingleActivator(LogicalKeyboardKey.digit2, control: true): () =>
              selectTab(1),
          const SingleActivator(LogicalKeyboardKey.digit3, control: true): () =>
              selectTab(2),
          const SingleActivator(LogicalKeyboardKey.digit4, control: true): () =>
              selectTab(3),
        },
        child: Focus(
          autofocus: true,
          child: LayoutBuilder(
            builder: (context, constraints) {
              final windowClass = windowClassForWidth(constraints.maxWidth);
              final currentPage = _pages[selectedIndex];

              if (windowClass == NukaWindowClass.compact) {
                return Scaffold(
                  appBar: AppBar(
                    title: Semantics(header: true, child: Text(l10n.appTitle)),
                  ),
                  body: currentPage,
                  bottomNavigationBar: NavigationBar(
                    selectedIndex: selectedIndex,
                    onDestinationSelected: selectTab,
                    destinations: List.generate(
                      4,
                      (i) => NavigationDestination(
                        icon: Icon(icons[i]),
                        selectedIcon: Icon(selectedIcons[i]),
                        label: labels[i],
                      ),
                    ),
                  ),
                );
              }

              if (windowClass == NukaWindowClass.medium) {
                return Scaffold(
                  appBar: AppBar(
                    title: Semantics(header: true, child: Text(l10n.appTitle)),
                  ),
                  body: Row(
                    children: [
                      NavigationRail(
                        selectedIndex: selectedIndex,
                        onDestinationSelected: selectTab,
                        labelType: NavigationRailLabelType.all,
                        destinations: List.generate(
                          4,
                          (i) => NavigationRailDestination(
                            icon: Icon(icons[i]),
                            selectedIcon: Icon(selectedIcons[i]),
                            label: Text(labels[i]),
                          ),
                        ),
                      ),
                      const VerticalDivider(width: 1, thickness: 1),
                      Expanded(
                        child: Align(
                          alignment: Alignment.topCenter,
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 960),
                            child: currentPage,
                          ),
                        ),
                      ),
                    ],
                  ),
                );
              }

              return Scaffold(
                body: Row(
                  children: [
                    SizedBox(
                      width: 280,
                      child: NavigationDrawer(
                        selectedIndex: selectedIndex,
                        onDestinationSelected: selectTab,
                        children: [
                          Padding(
                            padding: const EdgeInsets.fromLTRB(20, 20, 20, 12),
                            child: Semantics(
                              header: true,
                              child: Text(
                                l10n.appTitle,
                                style: Theme.of(context).textTheme.titleLarge,
                              ),
                            ),
                          ),
                          ...List.generate(
                            4,
                            (i) => NavigationDrawerDestination(
                              icon: Icon(icons[i]),
                              selectedIcon: Icon(selectedIcons[i]),
                              label: Text(labels[i]),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const VerticalDivider(width: 1, thickness: 1),
                    Expanded(
                      child: Align(
                        alignment: Alignment.topCenter,
                        child: ConstrainedBox(
                          constraints: const BoxConstraints(maxWidth: 1040),
                          child: currentPage,
                        ),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
        ),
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
    final reducedMotion = effectiveReducedMotion(context, ref);

    return SafeArea(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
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
            const MemoryManagerCard(),
            const SizedBox(height: 8),
            const ModularPacksCard(),
            const SizedBox(height: 8),
            const SystemAuditCard(),
            const SizedBox(height: 8),
            const DeviceManagementCard(),
          ],
        ),
      ),
    );
  }
}
