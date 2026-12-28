import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Memory manager summary card (mapped under Ajustes).
class MemoryManagerCard extends StatelessWidget {
  const MemoryManagerCard({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Card(
      child: ListTile(
        leading: const Icon(Icons.menu_book_outlined),
        title: Text(l10n.memoryTitle),
        subtitle: Text(l10n.memoryEmptySubtitle),
      ),
    );
  }
}
