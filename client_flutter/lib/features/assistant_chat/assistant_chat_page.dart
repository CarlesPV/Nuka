import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import 'voice_controls_bar.dart';

/// Assistant chat feature module (mapped to tab 1: Chat), including PTT voice controls.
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
            Card(
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Row(
                  children: [
                    Icon(
                      Icons.info_outline,
                      size: 18,
                      color: theme.colorScheme.primary,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        l10n.aiTransparencyNotice,
                        style: theme.textTheme.bodySmall,
                      ),
                    ),
                    TextButton(
                      onPressed: () {},
                      child: Text(l10n.reportAction),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            Expanded(
              child: Center(
                child: Text(
                  l10n.mascotIdle,
                  style: theme.textTheme.titleMedium,
                ),
              ),
            ),
            const VoiceControlsBar(),
          ],
        ),
      ),
    );
  }
}
