import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Home feature module (mapped to tab 0: Inicio).
/// Will host native `NukaMascotPainter` (`CustomPainter` + `AnimationController`)
/// with `showBackground: false` in F1A.
class NukaMascotHomePage extends StatelessWidget {
  const NukaMascotHomePage({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    return SafeArea(
      child: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.pets_outlined,
                size: 56,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(height: 16),
              Text(
                l10n.appTitle,
                style: theme.textTheme.headlineSmall,
              ),
              const SizedBox(height: 8),
              Text(
                l10n.mascotIdle,
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
