import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../app.dart';
import '../../core/mascot/nuka_mascot_state.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'mascot_controller.dart';
import 'nuka_mascot_widget.dart';

/// Home feature module (mapped to tab 0: Inicio).
/// Displays the free-standing interactive mascot (`showBackground: false`),
/// localized state label, discreet connection status pill, and quick Chat CTA.
class NukaMascotHomePage extends ConsumerWidget {
  const NukaMascotHomePage({super.key});

  String _connectionLabel(
    AppLocalizations l10n,
    bool isOffline,
  ) {
    if (isOffline) {
      return l10n.mascotOffline;
    }
    return l10n.connectionOnlineLabel;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final isLight = theme.brightness == Brightness.light;
    final mascot = ref.watch(mascotControllerProvider);
    final effectiveState = mascot.effectiveState;
    final isOffline = effectiveState == NukaMascotVisualState.offline;

    final pillBg = isOffline
        ? (isLight ? NukaTokens.lightSurface : NukaTokens.darkSurface)
        : (isLight ? NukaTokens.lightOkBg : NukaTokens.darkOkBg);
    final pillFg = isOffline
        ? (isLight ? NukaTokens.lightFgSecondary : NukaTokens.darkFgSecondary)
        : (isLight ? NukaTokens.lightOkFg : NukaTokens.darkOkFg);
    final pillBorder = isOffline
        ? (isLight ? NukaTokens.lightBorderStrong : NukaTokens.darkBorderStrong)
        : (isLight
              ? NukaTokens.emeraldAccent.withValues(alpha: 0.28)
              : NukaTokens.emeraldAccent.withValues(alpha: 0.30));

    final stateLabel = nukaMascotStateLabel(l10n, effectiveState);
    final connLabel = _connectionLabel(l10n, isOffline);

    return SafeArea(
      child: LayoutBuilder(
        builder: (context, constraints) {
          return SingleChildScrollView(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                minHeight: constraints.maxHeight > 40
                    ? constraints.maxHeight - 40
                    : 0,
              ),
              child: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const NukaMascotWidget(
                      size: 208,
                      showBackground: false,
                      interactive: true,
                    ),
                    const SizedBox(height: 16),
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        stateLabel,
                        textAlign: TextAlign.center,
                        style: theme.textTheme.headlineSmall?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    const SizedBox(height: 12),
                    Semantics(
                      label: connLabel,
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 6,
                        ),
                        decoration: BoxDecoration(
                          color: pillBg,
                          borderRadius: BorderRadius.circular(
                            NukaTokens.rPill,
                          ),
                          border: Border.all(color: pillBorder),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(
                              isOffline
                                  ? Icons.wifi_off_outlined
                                  : Icons.check_circle_outline,
                              size: 16,
                              color: pillFg,
                            ),
                            const SizedBox(width: 6),
                            Flexible(
                              child: Text(
                                connLabel,
                                style: theme.textTheme.labelMedium?.copyWith(
                                  color: pillFg,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 24),
                    FilledButton.icon(
                      onPressed: () =>
                          ref.read(selectedTabProvider.notifier).select(1),
                      icon: const Icon(Icons.chat_bubble_outline),
                      label: Text(l10n.tabChat),
                    ),
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );
  }
}
