import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/security/flag_secure_channel.dart';
import '../../core/security/l3_crypto.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'approvals_controller.dart';

/// Sensitive human-approval inbox module (mapped to tab 2: Pendientes).
/// Enables Android `FLAG_SECURE` while active and enforces always-visible
/// security warnings (Punycode, integrity mismatch, TERCEROS taint,
/// UNKNOWN_EXTERNAL_OUTCOME).
class ApprovalsInboxPage extends ConsumerStatefulWidget {
  const ApprovalsInboxPage({
    this.flagSecureChannel = const FlagSecureChannel(),
    super.key,
  });

  final FlagSecureChannel flagSecureChannel;

  @override
  ConsumerState<ApprovalsInboxPage> createState() => _ApprovalsInboxPageState();
}

class _ApprovalsInboxPageState extends ConsumerState<ApprovalsInboxPage> {
  final Map<String, Map<String, TextEditingController>> _editControllers =
      <String, Map<String, TextEditingController>>{};
  final Map<String, Map<String, bool>> _editBoolValues =
      <String, Map<String, bool>>{};
  final Map<String, Map<String, Object?>> _originalFieldValues =
      <String, Map<String, Object?>>{};
  final Map<String, Map<String, String>> _fieldTypes =
      <String, Map<String, String>>{};
  final Map<String, TextEditingController> _inquiryControllers =
      <String, TextEditingController>{};
  final Map<String, TextEditingController> _evidenceControllers =
      <String, TextEditingController>{};

  @override
  void initState() {
    super.initState();
    widget.flagSecureChannel.setSecure(true);
  }

  @override
  void dispose() {
    for (final fieldMap in _editControllers.values) {
      for (final controller in fieldMap.values) {
        controller.dispose();
      }
    }
    _editControllers.clear();
    _editBoolValues.clear();
    _originalFieldValues.clear();
    _fieldTypes.clear();
    for (final controller in _inquiryControllers.values) {
      controller.dispose();
    }
    _inquiryControllers.clear();
    for (final controller in _evidenceControllers.values) {
      controller.dispose();
    }
    _evidenceControllers.clear();
    widget.flagSecureChannel.setSecure(false);
    super.dispose();
  }

  void _pruneStaleControllers(List<L3ActionSummaryDto> actions) {
    final activeIds = actions.map((a) => a.actionId).toSet();
    final staleEditIds = _editControllers.keys
        .where((id) => !activeIds.contains(id))
        .toList(growable: false);
    for (final id in staleEditIds) {
      for (final controller in _editControllers.remove(id)!.values) {
        controller.dispose();
      }
      _editBoolValues.remove(id);
      _originalFieldValues.remove(id);
      _fieldTypes.remove(id);
    }
    final staleBoolIds = _editBoolValues.keys
        .where((id) => !activeIds.contains(id))
        .toList(growable: false);
    for (final id in staleBoolIds) {
      _editBoolValues.remove(id);
      _originalFieldValues.remove(id);
      _fieldTypes.remove(id);
    }
    final staleInquiryIds = _inquiryControllers.keys
        .where((id) => !activeIds.contains(id))
        .toList(growable: false);
    for (final id in staleInquiryIds) {
      _inquiryControllers.remove(id)!.dispose();
    }
    final staleEvidenceIds = _evidenceControllers.keys
        .where((id) => !activeIds.contains(id))
        .toList(growable: false);
    for (final id in staleEvidenceIds) {
      _evidenceControllers.remove(id)!.dispose();
    }
  }

  Map<String, Object?> _decodeObjectOrEmpty(String? raw) {
    if (raw == null || raw.isEmpty) {
      return const <String, Object?>{};
    }
    try {
      return L3Crypto.decodeStrictNoFloatJsonObject(raw);
    } on FormatException {
      return const <String, Object?>{};
    }
  }

  String _resolveFieldType(Object? fieldSpec) {
    if (fieldSpec is Map<Object?, Object?>) {
      final raw = fieldSpec['type'] ?? fieldSpec['field_type'];
      if (raw == 'integer' || raw == 'boolean' || raw == 'string') {
        return raw as String;
      }
    }
    return 'string';
  }

  TextEditingController _getEditController(
    String actionId,
    String fieldKey,
    String fieldType,
    Object? initialValue,
  ) {
    final fieldMap = _editControllers.putIfAbsent(
      actionId,
      () => <String, TextEditingController>{},
    );
    final origMap = _originalFieldValues.putIfAbsent(
      actionId,
      () => <String, Object?>{},
    );
    final typeMap = _fieldTypes.putIfAbsent(
      actionId,
      () => <String, String>{},
    );
    typeMap[fieldKey] = fieldType;
    origMap.putIfAbsent(
      fieldKey,
      () => fieldType == 'integer' && initialValue is int
          ? initialValue
          : (initialValue?.toString() ?? ''),
    );
    return fieldMap.putIfAbsent(
      fieldKey,
      () => TextEditingController(text: initialValue?.toString() ?? ''),
    );
  }

  bool _getEditBoolValue(
    String actionId,
    String fieldKey,
    bool initialValue,
  ) {
    final boolMap = _editBoolValues.putIfAbsent(
      actionId,
      () => <String, bool>{},
    );
    final origMap = _originalFieldValues.putIfAbsent(
      actionId,
      () => <String, Object?>{},
    );
    final typeMap = _fieldTypes.putIfAbsent(
      actionId,
      () => <String, String>{},
    );
    typeMap[fieldKey] = 'boolean';
    origMap.putIfAbsent(fieldKey, () => initialValue);
    return boolMap.putIfAbsent(fieldKey, () => initialValue);
  }

  TextEditingController _getInquiryController(String actionId) {
    return _inquiryControllers.putIfAbsent(
      actionId,
      TextEditingController.new,
    );
  }

  TextEditingController _getEvidenceController(String actionId) {
    return _evidenceControllers.putIfAbsent(
      actionId,
      TextEditingController.new,
    );
  }

  ({Map<String, Object?>? patch, bool valid}) _collectEditedPatch(
    String actionId,
  ) {
    final fieldMap = _editControllers[actionId];
    final boolMap = _editBoolValues[actionId];
    final origMap = _originalFieldValues[actionId];
    final typeMap = _fieldTypes[actionId];
    if (origMap == null || typeMap == null) {
      return (patch: null, valid: true);
    }
    final patch = <String, Object?>{};
    for (final entry in typeMap.entries) {
      final fieldKey = entry.key;
      final fieldType = entry.value;
      final original = origMap[fieldKey];
      if (fieldType == 'boolean') {
        final current = boolMap?[fieldKey];
        if (current != null && current != original) {
          patch[fieldKey] = current;
        }
      } else if (fieldType == 'integer') {
        final text = fieldMap?[fieldKey]?.text.trim() ?? '';
        final parsed = int.tryParse(text);
        if (parsed == null) {
          return (patch: null, valid: false);
        }
        if (parsed != original) {
          patch[fieldKey] = parsed;
        }
      } else {
        final current = fieldMap?[fieldKey]?.text ?? '';
        if (current != original) {
          patch[fieldKey] = current;
        }
      }
    }
    return (patch: patch.isEmpty ? null : patch, valid: true);
  }

  String _statusLabel(AppLocalizations l10n, String status) {
    return switch (status) {
      'PENDING_REVIEW' => l10n.approvalsStatusPending,
      'WAITING_DATA' => l10n.approvalsStatusWaitingData,
      'UNKNOWN_EXTERNAL_OUTCOME' => l10n.approvalsStatusUnknownOutcome,
      'EXECUTING_L3' => l10n.approvalsStatusExecuting,
      'EXECUTED' => l10n.approvalsStatusExecuted,
      'REJECTED' => l10n.approvalsStatusRejected,
      'RECONCILED_NOT_EXECUTED' => l10n.approvalsStatusReconciledNotExecuted,
      _ => status,
    };
  }

  String _errorMessage(AppLocalizations l10n, ApprovalsErrorCode code) {
    return switch (code) {
      ApprovalsErrorCode.integrityMismatch =>
        l10n.approvalsErrorIntegrityMismatch,
      ApprovalsErrorCode.unprocessableEdit =>
        l10n.approvalsErrorUnprocessableEdit,
      ApprovalsErrorCode.unauthorized => l10n.approvalsErrorUnauthorized,
      ApprovalsErrorCode.conflict => l10n.approvalsErrorConflict,
      ApprovalsErrorCode.rateLimited => l10n.approvalsErrorRateLimited,
      ApprovalsErrorCode.signerUnavailable =>
        l10n.approvalsErrorSignerUnavailable,
      ApprovalsErrorCode.sessionRequired => l10n.approvalsErrorSessionRequired,
      ApprovalsErrorCode.invalidActionState => l10n.approvalsErrorInvalidState,
      ApprovalsErrorCode.invalidInput => l10n.approvalsErrorInvalidInput,
      ApprovalsErrorCode.networkOrServer => l10n.approvalsErrorNetworkOrServer,
    };
  }

  Widget _buildBanner({
    Key? key,
    required Color background,
    required Color foreground,
    required IconData icon,
    required String message,
  }) {
    return Semantics(
      liveRegion: true,
      child: Container(
        key: key,
        width: double.infinity,
        padding: const EdgeInsets.all(NukaTokens.s12),
        decoration: BoxDecoration(
          color: background,
          borderRadius: BorderRadius.circular(NukaTokens.rSm),
          border: Border.all(color: foreground.withValues(alpha: 0.35)),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, size: 18, color: foreground),
            const SizedBox(width: NukaTokens.s8),
            Expanded(
              child: Text(
                message,
                style: TextStyle(
                  color: foreground,
                  fontSize: 13,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildActionCard(
    BuildContext context,
    AppLocalizations l10n,
    ApprovalsState state,
    L3ActionSummaryDto action,
  ) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final warnBg = isDark ? NukaTokens.darkWarnBg : NukaTokens.lightWarnBg;
    final warnFg = isDark ? NukaTokens.darkWarnFg : NukaTokens.lightWarnFg;
    final dangerBg =
        isDark ? NukaTokens.darkDangerBg : NukaTokens.lightDangerBg;
    final dangerFg =
        isDark ? NukaTokens.darkDangerFg : NukaTokens.lightDangerFg;

    final targetDisplay = action.targetDisplay ?? '';
    final targetAscii = action.targetAsciiPunycode ?? targetDisplay;
    final targetWarnings = L3Crypto.detectTargetWarnings(
      targetDisplay,
      targetAscii,
    );

    final isPending = action.status == 'PENDING_REVIEW';
    final isWaitingData = action.status == 'WAITING_DATA';
    final isUnknownOutcome = action.status == 'UNKNOWN_EXTERNAL_OUTCOME';

    final hasIntegrityData = action.canonicalArgsJson != null &&
        action.originalCanonicalArgsSha256 != null;
    final integrityValid = hasIntegrityData &&
        L3Crypto.verifyOriginalCanonicalArgsSha256(
          action.canonicalArgsJson!,
          action.originalCanonicalArgsSha256!,
        );
    final integrityFailed = isPending && !integrityValid;

    final originalArgs = _decodeObjectOrEmpty(action.canonicalArgsJson);
    final editableFields = _decodeObjectOrEmpty(action.editableFieldsJson);
    final notifier = ref.read(approvalsControllerProvider.notifier);

    return Card(
      key: ValueKey('approval_card_${action.actionId}'),
      margin: const EdgeInsets.only(bottom: NukaTokens.s16),
      child: Padding(
        padding: const EdgeInsets.all(NukaTokens.s16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: NukaTokens.s8,
              runSpacing: NukaTokens.s8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  action.toolName,
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Chip(
                  label: Text(_statusLabel(l10n, action.status)),
                  visualDensity: VisualDensity.compact,
                ),
                if (action.dataClassification != null)
                  Chip(
                    label: Text(
                      '${l10n.approvalsClassificationLabel}: ${action.dataClassification}',
                    ),
                    visualDensity: VisualDensity.compact,
                  ),
              ],
            ),
            if (action.isTainted == true) ...[
              const SizedBox(height: NukaTokens.s8),
              _buildBanner(
                background: warnBg,
                foreground: warnFg,
                icon: Icons.shield_outlined,
                message: l10n.approvalsTaintedNotice,
              ),
            ],
            if (targetDisplay.isNotEmpty || targetAscii.isNotEmpty) ...[
              const SizedBox(height: NukaTokens.s8),
              Text(
                '${l10n.approvalsTargetLabel}: $targetDisplay',
                style: theme.textTheme.bodyMedium,
              ),
            ],
            if (targetWarnings.hasAnyWarning) ...[
              const SizedBox(height: NukaTokens.s8),
              _buildBanner(
                key: ValueKey('approval_punycode_warning_${action.actionId}'),
                background: warnBg,
                foreground: warnFg,
                icon: Icons.warning_amber_rounded,
                message: '${l10n.approvalsPunycodeWarning} ($targetAscii)',
              ),
            ],
            if (integrityFailed) ...[
              const SizedBox(height: NukaTokens.s12),
              _buildBanner(
                key: ValueKey('approval_integrity_error_${action.actionId}'),
                background: dangerBg,
                foreground: dangerFg,
                icon: Icons.error_outline,
                message: l10n.approvalsIntegrityMismatchError,
              ),
            ],
            if (isPending && editableFields.isNotEmpty && integrityValid) ...[
              const SizedBox(height: NukaTokens.s12),
              Text(
                l10n.approvalsEditableFieldsTitle,
                style: theme.textTheme.labelLarge,
              ),
              const SizedBox(height: NukaTokens.s8),
              for (final entry in editableFields.entries) ...[
                Padding(
                  padding: const EdgeInsets.only(bottom: NukaTokens.s8),
                  child: switch (_resolveFieldType(entry.value)) {
                    'boolean' => SwitchListTile(
                        key: ValueKey(
                          'approval_edit_field_${action.actionId}_${entry.key}',
                        ),
                        contentPadding: EdgeInsets.zero,
                        title: Text(entry.key),
                        value: _getEditBoolValue(
                          action.actionId,
                          entry.key,
                          originalArgs[entry.key] == true,
                        ),
                        onChanged: state.isBusy
                            ? null
                            : (next) {
                                setState(() {
                                  _editBoolValues.putIfAbsent(
                                    action.actionId,
                                    () => <String, bool>{},
                                  )[entry.key] = next;
                                });
                              },
                      ),
                    'integer' => TextField(
                        key: ValueKey(
                          'approval_edit_field_${action.actionId}_${entry.key}',
                        ),
                        controller: _getEditController(
                          action.actionId,
                          entry.key,
                          'integer',
                          originalArgs[entry.key],
                        ),
                        enabled: !state.isBusy,
                        keyboardType: const TextInputType.numberWithOptions(
                          signed: true,
                        ),
                        inputFormatters: <TextInputFormatter>[
                          FilteringTextInputFormatter.allow(RegExp(r'^-?\d*$')),
                        ],
                        decoration: InputDecoration(
                          labelText: entry.key,
                        ),
                      ),
                    _ => TextField(
                        key: ValueKey(
                          'approval_edit_field_${action.actionId}_${entry.key}',
                        ),
                        controller: _getEditController(
                          action.actionId,
                          entry.key,
                          'string',
                          originalArgs[entry.key],
                        ),
                        enabled: !state.isBusy,
                        decoration: InputDecoration(
                          labelText: entry.key,
                        ),
                      ),
                  },
                ),
              ],
            ],
            if (isPending) ...[
              const SizedBox(height: NukaTokens.s12),
              Wrap(
                spacing: NukaTokens.s12,
                runSpacing: NukaTokens.s8,
                children: [
                  FilledButton(
                    key: ValueKey('approval_approve_button_${action.actionId}'),
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(48, 48),
                    ),
                    onPressed: (state.isBusy || integrityFailed)
                        ? null
                        : () {
                            final collected = _collectEditedPatch(
                              action.actionId,
                            );
                            if (!collected.valid) {
                              return;
                            }
                            notifier.approveAction(
                              action.actionId,
                              editedPatch: collected.patch,
                            );
                          },
                    child: Text(l10n.approvalsApproveAction),
                  ),
                  OutlinedButton(
                    key: ValueKey('approval_reject_button_${action.actionId}'),
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(48, 48),
                    ),
                    onPressed: state.isBusy
                        ? null
                        : () => notifier.rejectAction(action.actionId),
                    child: Text(l10n.approvalsRejectAction),
                  ),
                ],
              ),
            ],
            if (isWaitingData) ...[
              const SizedBox(height: NukaTokens.s12),
              if (action.aiInquiry != null &&
                  action.aiInquiry!.isNotEmpty) ...[
                Text(
                  '${l10n.approvalsInquiryPromptLabel}: ${action.aiInquiry}',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w500,
                  ),
                ),
                const SizedBox(height: NukaTokens.s8),
              ],
              TextField(
                key: ValueKey('approval_inquiry_input_${action.actionId}'),
                controller: _getInquiryController(action.actionId),
                enabled: !state.isBusy,
                decoration: InputDecoration(
                  labelText: l10n.approvalsInquiryInputLabel,
                  hintText: l10n.approvalsInquiryInputHint,
                ),
              ),
              const SizedBox(height: NukaTokens.s8),
              FilledButton(
                key: ValueKey('approval_inquiry_submit_${action.actionId}'),
                style: FilledButton.styleFrom(
                  minimumSize: const Size(48, 48),
                ),
                onPressed: state.isBusy
                    ? null
                    : () => notifier.respondInquiry(
                          action.actionId,
                          _getInquiryController(action.actionId).text,
                        ),
                child: Text(l10n.approvalsInquirySubmitAction),
              ),
            ],
            if (isUnknownOutcome) ...[
              const SizedBox(height: NukaTokens.s12),
              _buildBanner(
                background: dangerBg,
                foreground: dangerFg,
                icon: Icons.help_outline,
                message: l10n.approvalsUnknownOutcomeWarning,
              ),
              const SizedBox(height: NukaTokens.s8),
              TextField(
                key: ValueKey('approval_evidence_input_${action.actionId}'),
                controller: _getEvidenceController(action.actionId),
                enabled: !state.isBusy,
                decoration: InputDecoration(
                  labelText: l10n.approvalsEvidenceNoteLabel,
                  hintText: l10n.approvalsEvidenceNoteHint,
                ),
              ),
              const SizedBox(height: NukaTokens.s8),
              Wrap(
                spacing: NukaTokens.s12,
                runSpacing: NukaTokens.s8,
                children: [
                  FilledButton(
                    key: ValueKey(
                      'approval_reconcile_executed_${action.actionId}',
                    ),
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(48, 48),
                    ),
                    onPressed: state.isBusy
                        ? null
                        : () => notifier.reconcileAction(
                              action.actionId,
                              outcome: 'CONFIRMED_EXECUTED',
                              evidenceNote0Pii:
                                  _getEvidenceController(action.actionId).text,
                            ),
                    child: Text(l10n.approvalsReconcileExecutedAction),
                  ),
                  OutlinedButton(
                    key: ValueKey(
                      'approval_reconcile_not_executed_${action.actionId}',
                    ),
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(48, 48),
                    ),
                    onPressed: state.isBusy
                        ? null
                        : () => notifier.reconcileAction(
                              action.actionId,
                              outcome: 'CONFIRMED_NOT_EXECUTED',
                              evidenceNote0Pii:
                                  _getEvidenceController(action.actionId).text,
                            ),
                    child: Text(l10n.approvalsReconcileNotExecutedAction),
                  ),
                ],
              ),
            ],
            const SizedBox(height: NukaTokens.s8),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              childrenPadding: const EdgeInsets.only(bottom: NukaTokens.s8),
              title: Text(
                l10n.viewTechnicalDetails,
                style: theme.textTheme.bodySmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              children: [
                Align(
                  alignment: Alignment.centerLeft,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${l10n.approvalsTechActionId}: ${action.actionId}',
                        style: const TextStyle(
                          fontFamily: NukaTokens.fontMono,
                          fontSize: 12,
                        ),
                      ),
                      Text(
                        '${l10n.approvalsTechToolName}: ${action.toolName}',
                        style: const TextStyle(
                          fontFamily: NukaTokens.fontMono,
                          fontSize: 12,
                        ),
                      ),
                      if (action.originalCanonicalArgsSha256 != null)
                        Text(
                          '${l10n.approvalsTechOriginalHash}: ${action.originalCanonicalArgsSha256}',
                          style: const TextStyle(
                            fontFamily: NukaTokens.fontMono,
                            fontSize: 12,
                          ),
                        ),
                      if (action.expiresAt != null)
                        Text(
                          '${l10n.approvalsTechExpiresAt}: ${action.expiresAt}',
                          style: const TextStyle(
                            fontFamily: NukaTokens.fontMono,
                            fontSize: 12,
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final state = ref.watch(approvalsControllerProvider);
    final isDark = theme.brightness == Brightness.dark;
    final dangerBg =
        isDark ? NukaTokens.darkDangerBg : NukaTokens.lightDangerBg;
    final dangerFg =
        isDark ? NukaTokens.darkDangerFg : NukaTokens.lightDangerFg;

    _pruneStaleControllers(state.actions);

    return SafeArea(
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 720),
          child: state.isLoading && state.actions.isEmpty
              ? const Center(child: CircularProgressIndicator())
              : state.actions.isEmpty
                  ? SingleChildScrollView(
                      key: const ValueKey('approvals_empty_state'),
                      padding: const EdgeInsets.all(NukaTokens.s24),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.verified_user_outlined,
                            size: 40,
                            color: theme.colorScheme.primary,
                          ),
                          const SizedBox(height: NukaTokens.s12),
                          Text(
                            l10n.pendingEmptyTitle,
                            style: theme.textTheme.titleMedium,
                            textAlign: TextAlign.center,
                          ),
                          const SizedBox(height: NukaTokens.s8),
                          Text(
                            l10n.pendingEmptySubtitle,
                            style: theme.textTheme.bodySmall,
                            textAlign: TextAlign.center,
                          ),
                          if (state.errorCode != null) ...[
                            const SizedBox(height: NukaTokens.s16),
                            _buildBanner(
                              key: const ValueKey('approvals_error_banner'),
                              background: dangerBg,
                              foreground: dangerFg,
                              icon: Icons.error_outline,
                              message: _errorMessage(l10n, state.errorCode!),
                            ),
                          ],
                        ],
                      ),
                    )
                  : SingleChildScrollView(
                      padding: const EdgeInsets.all(NukaTokens.s16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      l10n.approvalsTitle,
                                      style: theme.textTheme.headlineSmall,
                                    ),
                                    const SizedBox(height: NukaTokens.s4),
                                    Text(
                                      l10n.approvalsSubtitle,
                                      style: theme.textTheme.bodySmall,
                                    ),
                                  ],
                                ),
                              ),
                              IconButton(
                                key: const ValueKey('approvals_refresh_button'),
                                tooltip: l10n.approvalsRefreshTooltip,
                                constraints: const BoxConstraints(
                                  minWidth: 48,
                                  minHeight: 48,
                                ),
                                onPressed: state.isBusy
                                    ? null
                                    : () => ref
                                        .read(
                                          approvalsControllerProvider.notifier,
                                        )
                                        .loadActions(),
                                icon: const Icon(Icons.refresh),
                              ),
                            ],
                          ),
                          if (state.errorCode != null) ...[
                            const SizedBox(height: NukaTokens.s12),
                            _buildBanner(
                              key: const ValueKey('approvals_error_banner'),
                              background: dangerBg,
                              foreground: dangerFg,
                              icon: Icons.error_outline,
                              message: _errorMessage(l10n, state.errorCode!),
                            ),
                          ],
                          const SizedBox(height: NukaTokens.s16),
                          for (final action in state.actions)
                            _buildActionCard(context, l10n, state, action),
                        ],
                      ),
                    ),
        ),
      ),
    );
  }
}
