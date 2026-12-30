import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'devices_controller.dart';

/// Paired device management and QR -> SAS -> 8-digit OTP pairing card
/// (embedded in Ajustes / `FLAG_SECURE`).
class DeviceManagementCard extends ConsumerStatefulWidget {
  const DeviceManagementCard({super.key});

  @override
  ConsumerState<DeviceManagementCard> createState() =>
      _DeviceManagementCardState();
}

class _DeviceManagementCardState extends ConsumerState<DeviceManagementCard> {
  late final TextEditingController _qrController;
  late final TextEditingController _otpController;

  @override
  void initState() {
    super.initState();
    _qrController = TextEditingController();
    _otpController = TextEditingController();
  }

  @override
  void dispose() {
    _qrController.dispose();
    _otpController.dispose();
    super.dispose();
  }

  Future<void> _onPairPressed() async {
    final ok = await ref
        .read(devicesControllerProvider.notifier)
        .startPairingFromQr(_qrController.text);
    if (ok && mounted) {
      _otpController.clear();
    }
  }

  Future<void> _onConfirmSasPressed() async {
    final ok = await ref
        .read(devicesControllerProvider.notifier)
        .confirmSas(_otpController.text);
    if (ok && mounted) {
      _qrController.clear();
      _otpController.clear();
    }
  }

  Future<void> _confirmAndRevoke(DeviceSummaryDto device) async {
    final l10n = AppLocalizations.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(l10n.devicesRevokeDialogTitle),
        content: SingleChildScrollView(
          child: Text(l10n.devicesRevokeDialogBody),
        ),
        actions: [
          TextButton(
            key: const ValueKey('device_revoke_cancel_button'),
            style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(l10n.cancelAction),
          ),
          FilledButton(
            key: const ValueKey('device_revoke_confirm_button'),
            style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(l10n.devicesRevokeAction),
          ),
        ],
      ),
    );

    if (confirmed == true && mounted) {
      await ref
          .read(devicesControllerProvider.notifier)
          .revokeDevice(device.deviceId);
    }
  }

  String _errorText(AppLocalizations l10n, DevicesErrorCode code) {
    return switch (code) {
      DevicesErrorCode.invalidQr => l10n.devicesPairInvalidQrError,
      DevicesErrorCode.invalidOtp => l10n.devicesOtpInvalidError,
      DevicesErrorCode.pairingRequired => l10n.devicesPairingRequiredError,
      DevicesErrorCode.networkOrServer => l10n.devicesErrorNetworkOrServer,
      DevicesErrorCode.unauthorized => l10n.devicesErrorUnauthorized,
      DevicesErrorCode.rateLimited => l10n.devicesErrorRateLimited,
      DevicesErrorCode.conflict => l10n.devicesErrorConflict,
      DevicesErrorCode.rotationFailed => l10n.devicesErrorRotationFailed,
      DevicesErrorCode.revokeFailed => l10n.devicesErrorRevokeFailed,
      DevicesErrorCode.signerUnavailable => l10n.devicesErrorSignerUnavailable,
    };
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final isLight = theme.brightness == Brightness.light;
    final state = ref.watch(devicesControllerProvider);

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
                    Icons.devices_outlined,
                    color: theme.colorScheme.primary,
                  ),
                ),
                Semantics(
                  header: true,
                  child: Text(
                    l10n.devicesTitle,
                    style: theme.textTheme.titleMedium,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              l10n.devicesSubtitle,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 12),
            if (state.errorCode != null) ...[
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: isLight
                      ? NukaTokens.lightDangerBg
                      : NukaTokens.darkDangerBg,
                  borderRadius: BorderRadius.circular(NukaTokens.rSm),
                ),
                child: Text(
                  _errorText(l10n, state.errorCode!),
                  key: const ValueKey('device_error_banner'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: isLight
                        ? NukaTokens.lightDangerFg
                        : NukaTokens.darkDangerFg,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              const SizedBox(height: 12),
            ],
            if (state.devices.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Text(
                  l10n.devicesEmptySubtitle,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              )
            else
              for (final device in state.devices) ...[
                _DeviceRow(
                  device: device,
                  isLight: isLight,
                  isBusy: state.isBusy,
                  onRotateKey: () => ref
                      .read(devicesControllerProvider.notifier)
                      .rotateDeviceKey(device.deviceId),
                  onRevoke: () => _confirmAndRevoke(device),
                ),
                const Divider(height: 16),
              ],
            const SizedBox(height: 8),
            TextField(
              key: const ValueKey('device_qr_input'),
              controller: _qrController,
              maxLines: 3,
              minLines: 1,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              decoration: InputDecoration(
                labelText: l10n.devicesQrInputLabel,
                hintText: l10n.devicesQrInputHint,
                border: const OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 8),
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton.icon(
                key: const ValueKey('device_pair_button'),
                style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
                onPressed: state.isBusy ? null : _onPairPressed,
                icon: const Icon(Icons.qr_code_2_outlined),
                label: Text(l10n.devicesPairAction),
              ),
            ),
            if (state.sasCode6 != null) ...[
              const SizedBox(height: 16),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: isLight
                      ? NukaTokens.lightSurface2
                      : NukaTokens.darkSurface2,
                  border: Border.all(
                    color: isLight
                        ? NukaTokens.lightControlBorder
                        : NukaTokens.darkControlBorder,
                  ),
                  borderRadius: BorderRadius.circular(NukaTokens.rSm),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      l10n.devicesSasLabel,
                      style: theme.textTheme.labelMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Semantics(
                      label: '${l10n.devicesSasLabel}: ${state.sasCode6}',
                      child: Text(
                        state.sasCode6!,
                        key: const ValueKey('device_sas_code'),
                        style: theme.textTheme.headlineSmall?.copyWith(
                          fontFamily: NukaTokens.fontMono,
                          fontWeight: FontWeight.w700,
                          letterSpacing: 3,
                        ),
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      l10n.devicesSasInstruction,
                      style: theme.textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const ValueKey('device_otp_input'),
                controller: _otpController,
                keyboardType: TextInputType.number,
                maxLength: 8,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                decoration: InputDecoration(
                  labelText: l10n.devicesOtpInputLabel,
                  hintText: l10n.devicesOtpInputHint,
                  border: const OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 8),
              Align(
                alignment: Alignment.centerLeft,
                child: FilledButton(
                  key: const ValueKey('device_confirm_sas_button'),
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(48, 48),
                  ),
                  onPressed: state.isBusy ? null : _onConfirmSasPressed,
                  child: Text(l10n.devicesConfirmSasAction),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _DeviceRow extends StatelessWidget {
  const _DeviceRow({
    required this.device,
    required this.isLight,
    required this.isBusy,
    required this.onRotateKey,
    required this.onRevoke,
  });

  final DeviceSummaryDto device;
  final bool isLight;
  final bool isBusy;
  final VoidCallback onRotateKey;
  final VoidCallback onRevoke;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    final (badgeBg, badgeFg, badgeLabel) = switch (device.pairingState) {
      'ACTIVE' => (
          isLight ? NukaTokens.lightOkBg : NukaTokens.darkOkBg,
          isLight ? NukaTokens.lightOkFg : NukaTokens.darkOkFg,
          l10n.devicesStateActive,
        ),
      'REVOKED' => (
          isLight ? NukaTokens.lightDangerBg : NukaTokens.darkDangerBg,
          isLight ? NukaTokens.lightDangerFg : NukaTokens.darkDangerFg,
          l10n.devicesStateRevoked,
        ),
      _ => (
          isLight ? NukaTokens.lightWarnBg : NukaTokens.darkWarnBg,
          isLight ? NukaTokens.lightWarnFg : NukaTokens.darkWarnFg,
          l10n.devicesStatePending,
        ),
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              device.deviceId,
              style: theme.textTheme.bodyMedium?.copyWith(
                fontFamily: NukaTokens.fontMono,
                fontWeight: FontWeight.w600,
              ),
            ),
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
          ],
        ),
        const SizedBox(height: 4),
        Text(
          '${device.hardwareAttestationTier} - '
          '${device.hostSpkiConfirmed ? l10n.devicesSpkiConfirmed : l10n.devicesSpkiPending}',
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            Semantics(
              label: '${l10n.devicesRotateKeyAction} ${device.deviceId}',
              button: true,
              child: OutlinedButton(
                key: ValueKey('device_rotate_key_${device.deviceId}'),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(48, 48),
                ),
                onPressed: isBusy ? null : onRotateKey,
                child: Text(l10n.devicesRotateKeyAction),
              ),
            ),
            Semantics(
              label: '${l10n.devicesRevokeAction} ${device.deviceId}',
              button: true,
              child: TextButton(
                key: ValueKey('device_revoke_${device.deviceId}'),
                style: TextButton.styleFrom(
                  minimumSize: const Size(48, 48),
                  foregroundColor: isLight
                      ? NukaTokens.lightDangerFg
                      : NukaTokens.darkDangerFg,
                ),
                onPressed: isBusy ? null : onRevoke,
                child: Text(l10n.devicesRevokeAction),
              ),
            ),
          ],
        ),
      ],
    );
  }
}
