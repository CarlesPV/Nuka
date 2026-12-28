import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Server status and audit summary card (embedded in Ajustes / RF-26).
class SystemAuditCard extends StatelessWidget {
  const SystemAuditCard({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Card(
      child: ListTile(
        leading: const Icon(Icons.dns_outlined),
        title: Text(l10n.settingsServerHealth),
        subtitle: Text(l10n.mascotOffline),
        trailing: Text(l10n.viewTechnicalDetails),
      ),
    );
  }
}
