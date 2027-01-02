import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'modular_packs_controller.dart';

/// Parsed view of a serialized context rule JSON string.
class _ParsedContextRule {
  const _ParsedContextRule({
    required this.ruleId,
    required this.title,
    this.maxAutonomyLevel,
    this.quietHoursSummary,
  });

  factory _ParsedContextRule.fromJsonString(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        final id = decoded['rule_id'] as String?;
        final level = decoded['max_autonomy_level'] as String?;
        final rawQuiet = decoded['quiet_hours_json'];
        final quietSummary = _formatQuietHours(rawQuiet);
        if (id != null && id.isNotEmpty) {
          return _ParsedContextRule(
            ruleId: id,
            title: id,
            maxAutonomyLevel: level,
            quietHoursSummary: quietSummary,
          );
        }
      }
    } on Object {
      // Fall back to displaying the opaque rule string if decoding fails.
    }
    return _ParsedContextRule(ruleId: null, title: raw);
  }

  final String? ruleId;
  final String title;
  final String? maxAutonomyLevel;
  final String? quietHoursSummary;

  static String? _formatQuietHours(Object? rawQuiet) {
    if (rawQuiet == null) {
      return null;
    }
    if (rawQuiet is String) {
      final trimmed = rawQuiet.trim();
      if (trimmed.isEmpty) {
        return null;
      }
      try {
        final nested = jsonDecode(trimmed);
        if (nested is Map<String, dynamic>) {
          final start = nested['start'];
          final end = nested['end'];
          if (start is String && end is String) {
            return '$start-$end';
          }
        }
      } on Object {
        // Keep raw string when not JSON.
      }
      return trimmed;
    }
    if (rawQuiet is Map<String, dynamic>) {
      final start = rawQuiet['start'];
      final end = rawQuiet['end'];
      if (start is String && end is String) {
        return '$start-$end';
      }
      return jsonEncode(rawQuiet);
    }
    return rawQuiet.toString();
  }
}

class _RuleDraft {
  const _RuleDraft({
    this.ruleId,
    required this.maxAutonomyLevel,
    this.quietHoursJson,
  });

  final String? ruleId;
  final String maxAutonomyLevel;
  final String? quietHoursJson;
}

/// Modular packs, SKU boundary, supported languages, and context rules card (RF-25).
class ModularPacksCard extends ConsumerWidget {
  const ModularPacksCard({super.key});

  String _localizeErrorMessage(AppLocalizations l10n, String raw) {
    return switch (raw) {
      kPacksErrorRulesLimitReached => l10n.packsRulesLimitWarning,
      kPacksErrorInvalidAutonomyLevel => l10n.packsErrorInvalidAutonomyLevel,
      kPacksErrorUnexpected => l10n.packsErrorUnexpected,
      _ => raw,
    };
  }

  Future<void> _showAddRuleDialog(BuildContext context, WidgetRef ref) async {
    final draft = await showDialog<_RuleDraft>(
      context: context,
      builder: (_) => const _AddContextRuleDialog(),
    );
    if (draft == null) {
      return;
    }
    await ref
        .read(modularPacksControllerProvider.notifier)
        .upsertRule(
          ruleId: draft.ruleId,
          maxAutonomyLevel: draft.maxAutonomyLevel,
          quietHoursJson: draft.quietHoursJson,
        );
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final isLight = theme.brightness == Brightness.light;
    final state = ref.watch(modularPacksControllerProvider);

    final visiblePacks = state.isB2bSku
        ? state.activePacks
              .where((pack) => pack != 'pack-domotics')
              .toList(growable: false)
        : state.activePacks;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                ExcludeSemantics(
                  child: Icon(
                    Icons.extension_outlined,
                    color: theme.colorScheme.primary,
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l10n.packsTitle,
                    style: theme.textTheme.titleMedium,
                  ),
                ),
                IconButton(
                  icon: const Icon(Icons.refresh_outlined),
                  tooltip: l10n.packsRefreshTooltip,
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  onPressed: state.isLoading
                      ? null
                      : () => ref
                            .read(modularPacksControllerProvider.notifier)
                            .refresh(),
                ),
              ],
            ),
            const SizedBox(height: 8),
            if (state.errorMessage != null) ...[
              _StatusBanner(
                backgroundColor: isLight
                    ? NukaTokens.lightDangerBg
                    : NukaTokens.darkDangerBg,
                foregroundColor: isLight
                    ? NukaTokens.lightDangerFg
                    : NukaTokens.darkDangerFg,
                text: _localizeErrorMessage(l10n, state.errorMessage!),
              ),
              const SizedBox(height: 12),
            ],
            // SKU badge
            Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  l10n.packsSkuLabel,
                  style: theme.textTheme.titleSmall,
                ),
                if (state.sku.isNotEmpty)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: theme.colorScheme.primaryContainer,
                      borderRadius: BorderRadius.circular(NukaTokens.rPill),
                    ),
                    child: Text(
                      state.sku,
                      style: theme.textTheme.labelMedium?.copyWith(
                        color: theme.colorScheme.onPrimaryContainer,
                        fontFamily: NukaTokens.fontMono,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
              ],
            ),
            if (state.isB2bSku) ...[
              const SizedBox(height: 10),
              _StatusBanner(
                backgroundColor: isLight
                    ? NukaTokens.lightWarnBg
                    : NukaTokens.darkWarnBg,
                foregroundColor: isLight
                    ? NukaTokens.lightWarnFg
                    : NukaTokens.darkWarnFg,
                text: l10n.packsB2bBoundaryNotice,
              ),
            ],
            const SizedBox(height: 16),
            // Active packs
            Text(
              l10n.packsActiveTitle,
              style: theme.textTheme.titleSmall,
            ),
            const SizedBox(height: 8),
            if (visiblePacks.isEmpty)
              Text(
                l10n.packsNoActivePacks,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              )
            else
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final pack in visiblePacks)
                    Chip(
                      label: Text(pack),
                      backgroundColor: theme.colorScheme.surfaceContainer,
                      side: BorderSide(
                        color: theme.colorScheme.outlineVariant,
                      ),
                      labelStyle: theme.textTheme.labelMedium?.copyWith(
                        color: theme.colorScheme.onSurface,
                        fontFamily: NukaTokens.fontMono,
                      ),
                    ),
                ],
              ),
            const SizedBox(height: 16),
            // Supported languages
            Text(
              l10n.packsLanguagesTitle,
              style: theme.textTheme.titleSmall,
            ),
            const SizedBox(height: 8),
            if (state.supportedLanguages.isEmpty)
              Text(
                l10n.packsNoLanguages,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              )
            else
              Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (var i = 0; i < state.supportedLanguages.length; i++) ...[
                    _LanguageCapabilityTile(
                      language: state.supportedLanguages[i],
                      isLight: isLight,
                    ),
                    if (i < state.supportedLanguages.length - 1)
                      const SizedBox(height: 8),
                  ],
                ],
              ),
            const SizedBox(height: 16),
            const Divider(height: 1),
            const SizedBox(height: 16),
            // Context rules (RF-25)
            Wrap(
              spacing: 8,
              runSpacing: 8,
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  '${l10n.rulesSectionTitle} (${state.rules.length} / $kMaxContextRules)',
                  style: theme.textTheme.titleSmall,
                ),
                FilledButton.icon(
                  onPressed: state.isRulesLimitReached
                      ? null
                      : () => _showAddRuleDialog(context, ref),
                  icon: const ExcludeSemantics(child: Icon(Icons.add)),
                  label: Text(l10n.packsAddRuleAction),
                ),
              ],
            ),
            if (state.isRulesLimitReached) ...[
              const SizedBox(height: 10),
              _StatusBanner(
                backgroundColor: isLight
                    ? NukaTokens.lightWarnBg
                    : NukaTokens.darkWarnBg,
                foregroundColor: isLight
                    ? NukaTokens.lightWarnFg
                    : NukaTokens.darkWarnFg,
                text: l10n.packsRulesLimitWarning,
              ),
            ],
            const SizedBox(height: 8),
            if (state.rules.isEmpty)
              Text(
                l10n.rulesEmptySubtitle,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              )
            else
              for (final rawRule in state.rules)
                _ContextRuleTile(
                  parsed: _ParsedContextRule.fromJsonString(rawRule),
                  isLight: isLight,
                  onDelete: (ruleId) => ref
                      .read(modularPacksControllerProvider.notifier)
                      .deleteRule(ruleId),
                ),
          ],
        ),
      ),
    );
  }
}

class _StatusBanner extends StatelessWidget {
  const _StatusBanner({
    required this.backgroundColor,
    required this.foregroundColor,
    required this.text,
  });

  final Color backgroundColor;
  final Color foregroundColor;
  final String text;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: backgroundColor,
        borderRadius: BorderRadius.circular(NukaTokens.rSm),
      ),
      child: Text(
        text,
        style: theme.textTheme.bodySmall?.copyWith(
          color: foregroundColor,
          fontWeight: FontWeight.w500,
        ),
      ),
    );
  }
}

class _PillBadge extends StatelessWidget {
  const _PillBadge({
    required this.label,
    required this.backgroundColor,
    required this.foregroundColor,
  });

  final String label;
  final Color backgroundColor;
  final Color foregroundColor;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: backgroundColor,
        borderRadius: BorderRadius.circular(NukaTokens.rPill),
      ),
      child: Text(
        label,
        style: theme.textTheme.labelSmall?.copyWith(
          color: foregroundColor,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }
}

class _LanguageCapabilityTile extends StatelessWidget {
  const _LanguageCapabilityTile({
    required this.language,
    required this.isLight,
  });

  final SupportedLanguageDto language;
  final bool isLight;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    final okBg = isLight ? NukaTokens.lightOkBg : NukaTokens.darkOkBg;
    final okFg = isLight ? NukaTokens.lightOkFg : NukaTokens.darkOkFg;
    final warnBg = isLight ? NukaTokens.lightWarnBg : NukaTokens.darkWarnBg;
    final warnFg = isLight ? NukaTokens.lightWarnFg : NukaTokens.darkWarnFg;
    final neutralBg = theme.colorScheme.surfaceContainerHigh;
    final neutralFg = theme.colorScheme.onSurfaceVariant;

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(NukaTokens.rSm),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            language.code.toUpperCase(),
            style: theme.textTheme.titleSmall?.copyWith(
              color: theme.colorScheme.onSurface,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              _PillBadge(
                label: 'STT: ${language.sttSla}',
                backgroundColor: theme.colorScheme.primaryContainer,
                foregroundColor: theme.colorScheme.onPrimaryContainer,
              ),
              _PillBadge(
                label:
                    'TTS: ${language.ttsNative ? l10n.packsStatusNative : l10n.packsStatusUnavailable}',
                backgroundColor: language.ttsNative ? okBg : neutralBg,
                foregroundColor: language.ttsNative ? okFg : neutralFg,
              ),
              _PillBadge(
                label:
                    'PII-NER: ${language.piiNerVerified ? l10n.packsStatusVerified : l10n.packsStatusPending}',
                backgroundColor: language.piiNerVerified ? okBg : warnBg,
                foregroundColor: language.piiNerVerified ? okFg : warnFg,
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _ContextRuleTile extends StatelessWidget {
  const _ContextRuleTile({
    required this.parsed,
    required this.isLight,
    required this.onDelete,
  });

  final _ParsedContextRule parsed;
  final bool isLight;
  final ValueChanged<String> onDelete;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    final level = parsed.maxAutonomyLevel;
    final (Color levelBg, Color levelFg) = switch (level) {
      'L3' => (
        isLight ? NukaTokens.lightDangerBg : NukaTokens.darkDangerBg,
        isLight ? NukaTokens.lightDangerFg : NukaTokens.darkDangerFg,
      ),
      'L2' => (
        isLight ? NukaTokens.lightWarnBg : NukaTokens.darkWarnBg,
        isLight ? NukaTokens.lightWarnFg : NukaTokens.darkWarnFg,
      ),
      _ => (
        isLight ? NukaTokens.lightOkBg : NukaTokens.darkOkBg,
        isLight ? NukaTokens.lightOkFg : NukaTokens.darkOkFg,
      ),
    };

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
                    color: theme.colorScheme.onSurface,
                    fontWeight: FontWeight.w500,
                  ),
                ),
                if (level != null || parsed.quietHoursSummary != null) ...[
                  const SizedBox(height: 4),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      if (level != null && level.isNotEmpty)
                        _PillBadge(
                          label: level,
                          backgroundColor: levelBg,
                          foregroundColor: levelFg,
                        ),
                      if (parsed.quietHoursSummary != null)
                        Text(
                          '${l10n.packsQuietHoursPrefix}: ${parsed.quietHoursSummary!}',
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                    ],
                  ),
                ],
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

class _AddContextRuleDialog extends StatefulWidget {
  const _AddContextRuleDialog();

  @override
  State<_AddContextRuleDialog> createState() => _AddContextRuleDialogState();
}

class _AddContextRuleDialogState extends State<_AddContextRuleDialog> {
  final TextEditingController _ruleIdController = TextEditingController();
  final TextEditingController _quietHoursController = TextEditingController();
  String _selectedLevel = 'L1';

  static final RegExp _rangePattern = RegExp(
    r'^(\d{2}:\d{2})\s*-\s*(\d{2}:\d{2})$',
  );

  @override
  void dispose() {
    _ruleIdController.dispose();
    _quietHoursController.dispose();
    super.dispose();
  }

  String? _normalizeQuietHours(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return null;
    }
    final match = _rangePattern.firstMatch(trimmed);
    if (match != null) {
      return jsonEncode(<String, String>{
        'start': match.group(1)!,
        'end': match.group(2)!,
      });
    }
    return trimmed;
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(l10n.packsRuleDialogTitle),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _ruleIdController,
              decoration: InputDecoration(
                labelText: l10n.packsRuleIdLabel,
                hintText: l10n.packsRuleIdHint,
                border: const OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            DropdownButtonFormField<String>(
              initialValue: _selectedLevel,
              decoration: InputDecoration(
                labelText: l10n.packsAutonomyLevelLabel,
                border: const OutlineInputBorder(),
              ),
              items: const <DropdownMenuItem<String>>[
                DropdownMenuItem(value: 'L0', child: Text('L0')),
                DropdownMenuItem(value: 'L1', child: Text('L1')),
                DropdownMenuItem(value: 'L2', child: Text('L2')),
                DropdownMenuItem(value: 'L3', child: Text('L3')),
              ],
              onChanged: (value) {
                if (value != null) {
                  setState(() => _selectedLevel = value);
                }
              },
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _quietHoursController,
              decoration: InputDecoration(
                labelText: l10n.packsQuietHoursLabel,
                hintText: l10n.packsQuietHoursHint,
                border: const OutlineInputBorder(),
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          onPressed: () {
            final ruleId = _ruleIdController.text.trim();
            Navigator.of(context).pop(
              _RuleDraft(
                ruleId: ruleId.isEmpty ? null : ruleId,
                maxAutonomyLevel: _selectedLevel,
                quietHoursJson: _normalizeQuietHours(
                  _quietHoursController.text,
                ),
              ),
            );
          },
          child: Text(l10n.saveAction),
        ),
      ],
    );
  }
}
