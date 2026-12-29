import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Closed category values accepted by `POST /api/v1/reports/ai-abuse`.
enum AiAbuseCategory {
  harmfulContent('harmful_content'),
  piiLeak('pii_leak'),
  promptInjection('prompt_injection'),
  biasOrHarassment('bias_or_harassment'),
  impersonation('impersonation'),
  other('other');

  const AiAbuseCategory(this.wireValue);

  final String wireValue;

  String labelFor(AppLocalizations l10n) {
    return switch (this) {
      AiAbuseCategory.harmfulContent => l10n.reportCategoryHarmful,
      AiAbuseCategory.piiLeak => l10n.reportCategoryPiiLeak,
      AiAbuseCategory.promptInjection => l10n.reportCategoryPromptInjection,
      AiAbuseCategory.biasOrHarassment => l10n.reportCategoryBias,
      AiAbuseCategory.impersonation => l10n.reportCategoryImpersonation,
      AiAbuseCategory.other => l10n.reportCategoryOther,
    };
  }
}

/// Result returned when the user submits the 0-PII AI abuse report dialog.
class AiAbuseReportSubmission {
  const AiAbuseReportSubmission({required this.category, this.note0Pii});

  final String category;
  final String? note0Pii;
}

/// Accessible EU AI Act Art. 50 dialog for submitting a 0-PII AI abuse report.
class AiAbuseReportDialog extends StatefulWidget {
  const AiAbuseReportDialog({super.key});

  @override
  State<AiAbuseReportDialog> createState() => _AiAbuseReportDialogState();
}

class _AiAbuseReportDialogState extends State<AiAbuseReportDialog> {
  AiAbuseCategory _selected = AiAbuseCategory.harmfulContent;
  late final TextEditingController _noteController;

  @override
  void initState() {
    super.initState();
    _noteController = TextEditingController();
  }

  @override
  void dispose() {
    _noteController.dispose();
    super.dispose();
  }

  void _submit() {
    final trimmed = _noteController.text.trim();
    Navigator.of(context).pop(
      AiAbuseReportSubmission(
        category: _selected.wireValue,
        note0Pii: trimmed.isEmpty ? null : trimmed,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    return AlertDialog(
      title: Text(l10n.reportDialogTitle),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(l10n.reportZeroPiiNotice, style: theme.textTheme.bodySmall),
            const SizedBox(height: 12),
            Text(l10n.reportCategoryLabel, style: theme.textTheme.labelLarge),
            const SizedBox(height: 8),
            RadioGroup<AiAbuseCategory>(
              groupValue: _selected,
              onChanged: (value) {
                if (value != null) {
                  setState(() => _selected = value);
                }
              },
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  for (final category in AiAbuseCategory.values)
                    ConstrainedBox(
                      constraints: const BoxConstraints(minHeight: 48),
                      child: RadioListTile<AiAbuseCategory>(
                        contentPadding: EdgeInsets.zero,
                        dense: true,
                        value: category,
                        title: Text(category.labelFor(l10n)),
                      ),
                    ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _noteController,
              maxLines: 3,
              minLines: 1,
              maxLength: 500,
              textInputAction: TextInputAction.done,
              decoration: InputDecoration(
                labelText: l10n.reportNoteHint,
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
        FilledButton(onPressed: _submit, child: Text(l10n.sendAction)),
      ],
    );
  }
}
