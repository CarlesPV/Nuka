import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Modular packs & LanguagePack summary card (mapped under Ajustes).
class ModularPacksCard extends StatelessWidget {
  const ModularPacksCard({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Card(
      child: ListTile(
        leading: const Icon(Icons.extension_outlined),
        title: Text(l10n.packsTitle),
        subtitle: Text(l10n.packsEmptySubtitle),
      ),
    );
  }
}
