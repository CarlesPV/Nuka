import 'dart:ui';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/mascot/nuka_mascot_state.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'mascot_controller.dart';
import 'nuka_mascot_widget.dart';

/// Centered modal overlay for the Shiny Easter-egg celebration (4.5 s auto-return).
/// Dismisses on outside tap or Escape key without interrupting active turns.
class NukaShinyOverlay extends ConsumerWidget {
  const NukaShinyOverlay({
    super.key,
    required this.child,
  });

  final Widget child;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final mascot = ref.watch(mascotControllerProvider);
    final isVisible =
        mascot.isShinyActive &&
        mascot.effectiveState == NukaMascotVisualState.shiny;

    if (!isVisible) {
      return Stack(children: [child]);
    }

    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final isLight = theme.brightness == Brightness.light;
    final dismiss = ref.read(mascotControllerProvider.notifier).dismissShiny;
    final scrimColor = isLight
        ? NukaTokens.lightBg.withValues(alpha: 0.72)
        : NukaTokens.darkBg.withValues(alpha: 0.70);

    return Stack(
      children: [
        child,
        Positioned.fill(
          child: CallbackShortcuts(
            bindings: <ShortcutActivator, VoidCallback>{
              const SingleActivator(LogicalKeyboardKey.escape): dismiss,
            },
            child: Focus(
              autofocus: true,
              child: Semantics(
                scopesRoute: true,
                namesRoute: true,
                explicitChildNodes: true,
                liveRegion: true,
                label: l10n.mascotShiny,
                child: GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: dismiss,
                  child: BackdropFilter(
                    filter: ImageFilter.blur(sigmaX: 12, sigmaY: 12),
                    child: ColoredBox(
                      color: scrimColor,
                      child: SafeArea(
                        child: Center(
                          child: SingleChildScrollView(
                            padding: const EdgeInsets.all(24),
                            child: GestureDetector(
                              behavior: HitTestBehavior.deferToChild,
                              onTap: () {},
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  const NukaMascotWidget(
                                    size: 224,
                                    showBackground: false,
                                    overrideVisualState:
                                        NukaMascotVisualState.shiny,
                                  ),
                                  const SizedBox(height: 12),
                                  Text(
                                    l10n.mascotShiny,
                                    textAlign: TextAlign.center,
                                    style: theme.textTheme.headlineSmall
                                        ?.copyWith(
                                          fontWeight: FontWeight.w700,
                                        ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }
}
