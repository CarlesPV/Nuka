import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';

/// Push-to-talk / hands-free voice bar inside `assistant_chat/`.
class VoiceControlsBar extends StatelessWidget {
  const VoiceControlsBar({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Row(
      children: [
        Expanded(
          child: OutlinedButton.icon(
            onPressed: () {},
            icon: const Icon(Icons.mic_none),
            label: Text(l10n.voiceHoldToTalk),
          ),
        ),
        const SizedBox(width: 8),
        TextButton(
          onPressed: () {},
          child: Text(l10n.voiceHandsFree),
        ),
      ],
    );
  }
}
