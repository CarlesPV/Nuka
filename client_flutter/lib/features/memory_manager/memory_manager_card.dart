import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'memory_controller.dart';

/// Parsed presentation view of a serialized context rule JSON string.
class _ParsedRule {
  const _ParsedRule({required this.ruleId, required this.title, this.subtitle});

  factory _ParsedRule.fromJsonString(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        final id = decoded['rule_id'] as String?;
        final level = decoded['max_autonomy_level'] as String?;
        if (id != null && id.isNotEmpty) {
          return _ParsedRule(ruleId: id, title: id, subtitle: level);
        }
      }
    } on Object {
      // Fallback to raw display when rule JSON is opaque or malformed.
    }
    return _ParsedRule(ruleId: null, title: raw);
  }

  final String? ruleId;
  final String title;
  final String? subtitle;
}

/// Memory & context rules management card (mapped under Ajustes).
///
/// Clearly distinguishes verified memories from quarantined unconfirmed entries,
/// allows edit/confirm and delete operations, and lists context autonomy rules.
class MemoryManagerCard extends ConsumerWidget {
  const MemoryManagerCard({super.key});

  Future<void> _showEditDialog(
    BuildContext context,
    WidgetRef ref,
    MemorySummaryDto memory,
  ) async {
    final result = await showDialog<String>(
      context: context,
      builder: (_) => _MemoryEditDialog(initialContent: memory.content),
    );
    if (result != null && result.isNotEmpty) {
      await ref
          .read(memoryControllerProvider.notifier)
          .updateMemory(memory.memoryId, result);
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final isLight = theme.brightness == Brightness.light;
    final state = ref.watch(memoryControllerProvider);

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                ExcludeSemantics(
                  child: Icon(
                    Icons.menu_book_outlined,
                    color: theme.colorScheme.primary,
                  ),
                ),
                Text(l10n.memoryTitle, style: theme.textTheme.titleMedium),
              ],
            ),
            const SizedBox(height: 8),
            if (state.errorMessage != null) ...[
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: isLight
                      ? NukaTokens.lightDangerBg
                      : NukaTokens.darkDangerBg,
                  borderRadius: BorderRadius.circular(NukaTokens.rSm),
                ),
                child: Text(
                  state.errorMessage!,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: isLight
                        ? NukaTokens.lightDangerFg
                        : NukaTokens.darkDangerFg,
                  ),
                ),
              ),
              const SizedBox(height: 8),
            ],
            if (state.memories.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Text(
                  l10n.memoryEmptySubtitle,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              )
            else
              for (final memory in state.memories) ...[
                _MemoryItemTile(
                  memory: memory,
                  isLight: isLight,
                  onEdit: () => _showEditDialog(context, ref, memory),
                  onDelete: () => ref
                      .read(memoryControllerProvider.notifier)
                      .deleteMemory(memory.memoryId),
                ),
                const Divider(height: 16),
              ],
            const SizedBox(height: 8),
            Text(l10n.rulesSectionTitle, style: theme.textTheme.titleSmall),
            const SizedBox(height: 6),
            if (state.rules.isEmpty)
              Text(
                l10n.rulesEmptySubtitle,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              )
            else
              for (final rawRule in state.rules)
                _RuleItemTile(
                  parsed: _ParsedRule.fromJsonString(rawRule),
                  onDelete: (ruleId) => ref
                      .read(memoryControllerProvider.notifier)
                      .deleteRule(ruleId),
                ),
          ],
        ),
      ),
    );
  }
}

class _MemoryItemTile extends StatelessWidget {
  const _MemoryItemTile({
    required this.memory,
    required this.isLight,
    required this.onEdit,
    required this.onDelete,
  });

  final MemorySummaryDto memory;
  final bool isLight;
  final VoidCallback onEdit;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    final badgeBg = memory.confirmed
        ? (isLight ? NukaTokens.lightOkBg : NukaTokens.darkOkBg)
        : (isLight ? NukaTokens.lightWarnBg : NukaTokens.darkWarnBg);
    final badgeFg = memory.confirmed
        ? (isLight ? NukaTokens.lightOkFg : NukaTokens.darkOkFg)
        : (isLight ? NukaTokens.lightWarnFg : NukaTokens.darkWarnFg);
    final badgeLabel = memory.confirmed
        ? l10n.memoryVerifiedBadge
        : l10n.memoryQuarantinedBadge;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(memory.content, style: theme.textTheme.bodyMedium),
        const SizedBox(height: 6),
        Wrap(
          spacing: 8,
          runSpacing: 4,
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              decoration: BoxDecoration(
                color: badgeBg,
                borderRadius: BorderRadius.circular(NukaTokens.rPill),
              ),
              child: Text(
                badgeLabel,
                style: theme.textTheme.labelSmall?.copyWith(
                  color: badgeFg,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(
                  icon: const Icon(Icons.edit_outlined),
                  tooltip: l10n.editAction,
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  onPressed: onEdit,
                ),
                IconButton(
                  icon: const Icon(Icons.delete_outline),
                  tooltip: l10n.deleteAction,
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  onPressed: onDelete,
                ),
              ],
            ),
          ],
        ),
      ],
    );
  }
}

class _RuleItemTile extends StatelessWidget {
  const _RuleItemTile({required this.parsed, required this.onDelete});

  final _ParsedRule parsed;
  final ValueChanged<String> onDelete;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  parsed.title,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w500,
                  ),
                ),
                if (parsed.subtitle != null && parsed.subtitle!.isNotEmpty)
                  Text(
                    parsed.subtitle!,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
              ],
            ),
          ),
          if (parsed.ruleId != null)
            IconButton(
              icon: const Icon(Icons.delete_outline),
              tooltip: l10n.ruleDeleteAction,
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              onPressed: () => onDelete(parsed.ruleId!),
            ),
        ],
      ),
    );
  }
}

class _MemoryEditDialog extends StatefulWidget {
  const _MemoryEditDialog({required this.initialContent});

  final String initialContent;

  @override
  State<_MemoryEditDialog> createState() => _MemoryEditDialogState();
}

class _MemoryEditDialogState extends State<_MemoryEditDialog> {
  late final TextEditingController _controller;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialContent);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(l10n.memoryEditDialogTitle),
      content: SingleChildScrollView(
        child: TextField(
          controller: _controller,
          maxLines: 4,
          minLines: 1,
          autofocus: true,
          decoration: InputDecoration(
            labelText: l10n.memoryTitle,
            border: const OutlineInputBorder(),
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_controller.text.trim()),
          child: Text(l10n.saveAction),
        ),
      ],
    );
  }
}
