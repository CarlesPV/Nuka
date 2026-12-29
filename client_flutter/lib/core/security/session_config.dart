// Runtime session configuration for Nuka API v1 / WSS.
// Secret tokens are strictly redacted from toString() output.
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:nuka_client/core/security/spki_pinning.dart';

class NukaSessionConfig {
  const NukaSessionConfig({
    required this.baseUri,
    required this.bearerToken,
    this.spkiPinConfig,
    this.languageCode = 'es',
  });

  final Uri baseUri;
  final String bearerToken;
  final SpkiPinConfig? spkiPinConfig;
  final String languageCode;

  /// True strictly for loopback targets permitted to use cleartext HTTP/WS in dev.
  bool get isLoopback {
    final host = baseUri.host.toLowerCase();
    return host == '127.0.0.1' ||
        host == 'localhost' ||
        host == '::1' ||
        host == '[::1]';
  }

  @override
  String toString() =>
      'NukaSessionConfig(baseUri: $baseUri, pinned: ${spkiPinConfig != null}, '
      'languageCode: $languageCode, bearerToken: [REDACTED])';
}

class SessionConfigNotifier extends Notifier<NukaSessionConfig?> {
  @override
  NukaSessionConfig? build() => null;

  void setConfig(NukaSessionConfig? config) {
    state = config;
  }

  void clear() {
    state = null;
  }
}

final sessionConfigProvider =
    NotifierProvider<SessionConfigNotifier, NukaSessionConfig?>(
  SessionConfigNotifier.new,
);
