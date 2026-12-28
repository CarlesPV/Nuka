import 'package:material_ui/material_ui.dart';

import '../../core/security/flag_secure_channel.dart';
import '../../l10n/app_localizations.dart';

/// Sensitive human-approval inbox module (mapped to tab 2: Pendientes).
/// Enables Android `FLAG_SECURE` while active.
class ApprovalsInboxPage extends StatefulWidget {
  const ApprovalsInboxPage({
    this.flagSecureChannel = const FlagSecureChannel(),
    super.key,
  });

  final FlagSecureChannel flagSecureChannel;

  @override
  State<ApprovalsInboxPage> createState() => _ApprovalsInboxPageState();
}

class _ApprovalsInboxPageState extends State<ApprovalsInboxPage> {
  @override
  void initState() {
    super.initState();
    widget.flagSecureChannel.setSecure(true);
  }

  @override
  void dispose() {
    widget.flagSecureChannel.setSecure(false);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);

    return SafeArea(
      child: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.verified_user_outlined,
                size: 40,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(height: 12),
              Text(
                l10n.pendingEmptyTitle,
                style: theme.textTheme.titleMedium,
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 8),
              Text(
                l10n.pendingEmptySubtitle,
                style: theme.textTheme.bodySmall,
                textAlign: TextAlign.center,
              ),
            ],
          ),
        ),
      ),
    );
  }
}
