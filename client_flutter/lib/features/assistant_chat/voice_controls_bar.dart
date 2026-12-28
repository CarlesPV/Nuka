import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Push-to-talk / hands-free voice bar inside `assistant_chat/`.
/// Uses `Wrap` so controls reflow cleanly at 200% text scale (WCAG 1.4.4 / 1.4.10).
class VoiceControlsBar extends StatelessWidget {
  const VoiceControlsBar({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        OutlinedButton.icon(
          onPressed: () {},
          icon: const Icon(Icons.mic_none),
          label: Text(l10n.voiceHoldToTalk),
        ),
        TextButton(
          onPressed: () {},
          child: Text(l10n.voiceHandsFree),
        ),
      ],
    );
  }
}
