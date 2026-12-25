import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Platform channel bridge to toggle Android `WindowManager.LayoutParams.FLAG_SECURE`
/// on sensitive screens (`Pendientes` and sensitive `Ajustes` subviews).
class FlagSecureChannel {
  const FlagSecureChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'com.nuka.client/security';

  final MethodChannel _channel;

  Future<void> setSecure(bool enabled) async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return;
    }
    try {
      await _channel.invokeMethod<void>(
        'setFlagSecure',
        <String, Object>{'enabled': enabled},
      );
    } on MissingPluginException {
      // Safe no-op in widget tests or headless environments without native host.
    }
  }
}
