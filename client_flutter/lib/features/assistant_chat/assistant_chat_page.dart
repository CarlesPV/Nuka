import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import 'voice_controls_bar.dart';

/// Assistant chat feature module (mapped to tab 1: Chat), including PTT voice controls.
/// Layouts reflow cleanly at 200% text scale (WCAG 1.4.4 / 1.4.10).
class AssistantChatPage extends StatelessWidget {
  const AssistantChatPage({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Semantics(
              container: true,
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      ExcludeSemantics(
                        child: Icon(
                          Icons.info_outline,
                          size: 18,
                          color: theme.colorScheme.primary,
                        ),
                      ),
                      Text(
                        l10n.aiTransparencyNotice,
                        style: theme.textTheme.bodySmall,
                      ),
                      TextButton(
                        onPressed: () {},
                        child: Text(l10n.reportAction),
                      ),
                    ],
                  ),
                ),
              ),
            ),
            const SizedBox(height: 12),
            Expanded(
              child: SingleChildScrollView(
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 24),
                  child: Center(
                    child: Text(
                      l10n.mascotIdle,
                      style: theme.textTheme.titleMedium,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(height: 8),
            const VoiceControlsBar(),
          ],
        ),
      ),
    );
  }
}
