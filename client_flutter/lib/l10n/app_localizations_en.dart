// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'Nuka';

  @override
  String get tabHome => 'Home';

  @override
  String get tabChat => 'Chat';

  @override
  String get tabPending => 'Pending';

  @override
  String get tabSettings => 'Settings';

  @override
  String get aiTransparencyNotice => 'You are talking to a local AI assistant.';

  @override
  String get reportAction => 'Report';

  @override
  String get forkCleanChat => 'Start clean chat';

  @override
  String get chatPlaceholder => 'Write a message to Nuka...';

  @override
  String get externalContentMarker =>
      'External content starts here · protected';

  @override
  String get voiceHoldToTalk => 'Hold to talk';

  @override
  String get voiceHandsFree => 'Hands-free';

  @override
  String get voiceStop => 'Stop';

  @override
  String get pendingEmptyTitle => 'No pending actions';

  @override
  String get pendingEmptySubtitle =>
      'When Nuka needs your confirmation, it will appear here.';

  @override
  String get viewTechnicalDetails => 'View technical details';

  @override
  String get confirmAction => 'Confirm';

  @override
  String get packsTitle => 'Packs & languages';

  @override
  String get packsEmptySubtitle =>
      'Manage your active packs and available languages.';

  @override
  String get memoryTitle => 'What Nuka remembers';

  @override
  String get memoryEmptySubtitle =>
      'View, edit, or delete your saved memories here.';

  @override
  String get settingsTitle => 'Settings';

  @override
  String get settingsThemeLabel => 'Appearance';

  @override
  String get settingsThemeLight => 'Light (default)';

  @override
  String get settingsThemeDark => 'Dark';

  @override
  String get settingsReducedMotion => 'Reduce animations';

  @override
  String get settingsServerHealth => 'Your server status';

  @override
  String get settingsVoiceSection => 'Voice';

  @override
  String get settingsPlayStoreDozeNotice =>
      'Background alerts may be delayed in this edition due to battery optimization.';

  @override
  String get mascotIdle => 'Calm';

  @override
  String get mascotListening => 'Listening';

  @override
  String get mascotThinking => 'Thinking';

  @override
  String get mascotSpeaking => 'Speaking';

  @override
  String get mascotHappy => 'Happy';

  @override
  String get mascotWaitingApproval => 'Waiting for you';

  @override
  String get mascotOffline => 'Offline';

  @override
  String get mascotSleeping => 'Resting';

  @override
  String get mascotError => 'Something went wrong';

  @override
  String get mascotPetting => 'Petting';

  @override
  String get mascotShiny => 'Hi, Shiny';

  @override
  String get sendAction => 'Send';

  @override
  String get saveAction => 'Save';

  @override
  String get cancelAction => 'Cancel';

  @override
  String get editAction => 'Edit';

  @override
  String get deleteAction => 'Delete';

  @override
  String get reportDialogTitle => 'Report AI response';

  @override
  String get reportZeroPiiNotice =>
      'This report stores no personal data. Describe the issue without names or private details.';

  @override
  String get reportCategoryLabel => 'Reason';

  @override
  String get reportCategoryHarmful => 'Harmful content';

  @override
  String get reportCategoryPiiLeak => 'Possible privacy leak';

  @override
  String get reportCategoryPromptInjection => 'External prompt manipulation';

  @override
  String get reportCategoryBias => 'Bias or harassment';

  @override
  String get reportCategoryImpersonation => 'Impersonation';

  @override
  String get reportCategoryOther => 'Other';

  @override
  String get reportNoteHint => 'Optional note without personal data';

  @override
  String get reportSubmittedSuccess => 'Report submitted securely.';

  @override
  String get memoryVerifiedBadge => 'Verified';

  @override
  String get memoryQuarantinedBadge => 'Pending review (quarantine)';

  @override
  String get memoryEditDialogTitle => 'Edit and confirm memory';

  @override
  String get rulesSectionTitle => 'Context rules';

  @override
  String get rulesEmptySubtitle => 'No rules configured.';

  @override
  String get ruleDeleteAction => 'Delete rule';

  @override
  String get connectionLocalLabel => 'Local mode';

  @override
  String get connectionOnlineLabel => 'Connected';

  @override
  String get devicesTitle => 'Paired devices';

  @override
  String get devicesSubtitle =>
      'Pair a new device using a QR code and verification code, or manage your active keys.';

  @override
  String get devicesEmptySubtitle => 'No devices paired yet.';

  @override
  String get devicesQrInputLabel => 'QR code payload (JSON)';

  @override
  String get devicesQrInputHint =>
      'Paste the JSON payload from the pairing QR code';

  @override
  String get devicesPairAction => 'Pair device';

  @override
  String get devicesSasLabel => 'Verification code (SAS)';

  @override
  String get devicesSasInstruction =>
      'Verify that this 6-digit code matches the server before continuing.';

  @override
  String get devicesOtpInputLabel => 'Server one-time code (8 digits)';

  @override
  String get devicesOtpInputHint => '00000000';

  @override
  String get devicesConfirmSasAction => 'Confirm and activate';

  @override
  String get devicesRotateKeyAction => 'Rotate key';

  @override
  String get devicesRevokeAction => 'Revoke';

  @override
  String get devicesRevokeDialogTitle => 'Revoke device';

  @override
  String get devicesRevokeDialogBody =>
      'This device will lose access immediately. You will need to pair it again to use it later.';

  @override
  String get devicesStateActive => 'Active';

  @override
  String get devicesStatePending => 'Pending confirmation';

  @override
  String get devicesStateRevoked => 'Revoked';

  @override
  String get devicesSpkiConfirmed => 'Server key confirmed';

  @override
  String get devicesSpkiPending => 'Server key pending';

  @override
  String get devicesKeyRotatedSuccess => 'Key rotated successfully.';

  @override
  String get devicesPairInvalidQrError =>
      'The QR payload is invalid or contains forbidden fields.';

  @override
  String get devicesOtpInvalidError => 'The code must be exactly 8 digits.';

  @override
  String get devicesPairingRequiredError =>
      'Start pairing from a QR code first.';

  @override
  String get devicesErrorNetworkOrServer =>
      'Unable to complete the request with the server.';

  @override
  String get devicesErrorUnauthorized =>
      'Authorization failed. Check your session or pairing code.';

  @override
  String get devicesErrorRateLimited =>
      'Too many attempts. Please wait a moment and try again.';

  @override
  String get devicesErrorConflict =>
      'The device state conflicts with this action. Refresh and try again.';

  @override
  String get devicesErrorRotationFailed =>
      'Could not rotate the device key. The current key was kept.';

  @override
  String get devicesErrorRevokeFailed => 'Could not revoke the device.';

  @override
  String get devicesErrorSignerUnavailable =>
      'Secure device key storage is unavailable on this platform.';

  @override
  String get approvalsTitle => 'Pending approvals';

  @override
  String get approvalsSubtitle =>
      'Review each sensitive action carefully before signing it with your device.';

  @override
  String get approvalsRefreshTooltip => 'Refresh inbox';

  @override
  String get approvalsStatusPending => 'Pending review';

  @override
  String get approvalsStatusWaitingData => 'Waiting for data';

  @override
  String get approvalsStatusUnknownOutcome => 'Unknown outcome';

  @override
  String get approvalsStatusExecuting => 'Executing';

  @override
  String get approvalsStatusExecuted => 'Executed';

  @override
  String get approvalsStatusRejected => 'Rejected';

  @override
  String get approvalsStatusReconciledNotExecuted => 'Confirmed not executed';

  @override
  String get approvalsApproveAction => 'Approve';

  @override
  String get approvalsApproveEditedAction => 'Approve with edits';

  @override
  String get approvalsRejectAction => 'Reject';

  @override
  String get approvalsTaintedNotice => 'Includes protected external content.';

  @override
  String get approvalsClassificationLabel => 'Classification';

  @override
  String get approvalsTargetLabel => 'Target';

  @override
  String get approvalsPunycodeWarning =>
      'Security warning: target uses Punycode characters or does not match the displayed label.';

  @override
  String get approvalsIntegrityMismatchError =>
      'Security warning: payload integrity hash does not match. Approval is disabled.';

  @override
  String get approvalsEditableFieldsTitle => 'Editable fields';

  @override
  String get approvalsInquiryPromptLabel => 'Pending question';

  @override
  String get approvalsInquiryInputLabel => 'Your answer';

  @override
  String get approvalsInquiryInputHint => 'Enter clarification to continue';

  @override
  String get approvalsInquirySubmitAction => 'Send answer';

  @override
  String get approvalsUnknownOutcomeWarning =>
      'We could not confirm whether this action completed externally. Nuka will not retry it automatically.';

  @override
  String get approvalsEvidenceNoteLabel =>
      'Verification note without personal data (optional)';

  @override
  String get approvalsEvidenceNoteHint => 'E.g., checked sent folder';

  @override
  String get approvalsReconcileExecutedAction => 'Confirm executed';

  @override
  String get approvalsReconcileNotExecutedAction => 'Confirm not executed';

  @override
  String get approvalsErrorIntegrityMismatch =>
      'Integrity verification failed. No signature was sent.';

  @override
  String get approvalsErrorUnprocessableEdit =>
      'The requested edit is not allowed. Check the edited fields.';

  @override
  String get approvalsErrorUnauthorized =>
      'Authorization failed. Check your session or device.';

  @override
  String get approvalsErrorConflict =>
      'The action state changed. Refresh the inbox.';

  @override
  String get approvalsErrorRateLimited =>
      'Too many attempts. Please wait a moment and try again.';

  @override
  String get approvalsErrorSignerUnavailable =>
      'Secure device key storage is unavailable on this platform.';

  @override
  String get approvalsErrorSessionRequired =>
      'Pair and authenticate this device before signing.';

  @override
  String get approvalsErrorInvalidState =>
      'This action no longer accepts this operation.';

  @override
  String get approvalsErrorInvalidInput =>
      'Enter a valid answer before continuing.';

  @override
  String get approvalsErrorNetworkOrServer =>
      'Unable to complete the request with the server.';

  @override
  String get approvalsTechActionId => 'Action ID';

  @override
  String get approvalsTechToolName => 'Tool';

  @override
  String get approvalsTechOriginalHash => 'Original SHA-256 hash';

  @override
  String get approvalsTechExpiresAt => 'Expires';

  @override
  String get packsRefreshTooltip => 'Refresh packs and rules';

  @override
  String get packsSkuLabel => 'Edition (SKU)';

  @override
  String get packsActiveTitle => 'Active packs';

  @override
  String get packsNoActivePacks => 'No active packs reported.';

  @override
  String get packsB2bBoundaryNotice =>
      'B2B SKU boundary (sku-b2b-f40): pack-domotics is excluded and not available in this edition.';

  @override
  String get packsLanguagesTitle => 'Supported languages';

  @override
  String get packsNoLanguages => 'No supported languages configured.';

  @override
  String get packsStatusNative => 'Native';

  @override
  String get packsStatusUnavailable => 'Unavailable';

  @override
  String get packsStatusVerified => 'Verified';

  @override
  String get packsStatusPending => 'Pending';

  @override
  String get packsRulesLimitWarning =>
      'Limit reached: 64 active context rules (maximum allowed). Delete a rule before adding another.';

  @override
  String get packsAddRuleAction => 'Add rule';

  @override
  String get packsRuleDialogTitle => 'New context rule';

  @override
  String get packsRuleIdLabel => 'Rule ID (optional)';

  @override
  String get packsRuleIdHint => 'E.g., rule_night';

  @override
  String get packsAutonomyLevelLabel => 'Maximum autonomy level';

  @override
  String get packsQuietHoursLabel => 'Quiet hours (optional)';

  @override
  String get packsQuietHoursHint => 'E.g., 22:00-07:00 or JSON';

  @override
  String get packsQuietHoursPrefix => 'Quiet';

  @override
  String get packsErrorInvalidAutonomyLevel =>
      'Autonomy level must be L0, L1, L2, or L3.';

  @override
  String get packsErrorUnexpected =>
      'Could not refresh packs and rules. Please try again.';
}
