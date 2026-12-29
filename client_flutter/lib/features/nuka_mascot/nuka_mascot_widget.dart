import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../app.dart';
import '../../core/mascot/nuka_mascot_state.dart';
import '../../l10n/app_localizations.dart';
import 'mascot_controller.dart';
import 'nuka_mascot_painter.dart';

/// Resolves localized everyday label for a [NukaMascotVisualState].
String nukaMascotStateLabel(
  AppLocalizations l10n,
  NukaMascotVisualState state,
) {
  return switch (state) {
    NukaMascotVisualState.idle => l10n.mascotIdle,
    NukaMascotVisualState.listening => l10n.mascotListening,
    NukaMascotVisualState.thinking => l10n.mascotThinking,
    NukaMascotVisualState.speaking => l10n.mascotSpeaking,
    NukaMascotVisualState.happy => l10n.mascotHappy,
    NukaMascotVisualState.waitingApproval => l10n.mascotWaitingApproval,
    NukaMascotVisualState.offline => l10n.mascotOffline,
    NukaMascotVisualState.sleeping => l10n.mascotSleeping,
    NukaMascotVisualState.error => l10n.mascotError,
    NukaMascotVisualState.petting => l10n.mascotPetting,
    NukaMascotVisualState.shiny => l10n.mascotShiny,
  };
}

/// Interactive, lifecycle-aware native mascot widget backed by
/// [NukaMascotPainter] and a single repeating [AnimationController].
class NukaMascotWidget extends ConsumerStatefulWidget {
  const NukaMascotWidget({
    super.key,
    this.size = 180,
    this.showBackground = false,
    this.interactive = false,
    this.overrideVisualState,
  });

  final double size;
  final bool showBackground;
  final bool interactive;
  final NukaMascotVisualState? overrideVisualState;

  @override
  ConsumerState<NukaMascotWidget> createState() => _NukaMascotWidgetState();
}

class _NukaMascotWidgetState extends ConsumerState<NukaMascotWidget>
    with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  static const Duration _cycleDuration = Duration(seconds: 60);

  late final AnimationController _controller;
  bool _isForeground = true;
  bool _isAnimatingDesired = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    _isForeground = lifecycle == null || lifecycle == AppLifecycleState.resumed;
    _controller = AnimationController(vsync: this, duration: _cycleDuration);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final nextForeground = state == AppLifecycleState.resumed;
    if (_isForeground != nextForeground) {
      _isForeground = nextForeground;
      _applyAnimationState(_isAnimatingDesired && _isForeground);
    }
  }

  void _syncAnimation(bool reducedMotion) {
    _isAnimatingDesired = !reducedMotion;
    _applyAnimationState(_isAnimatingDesired && _isForeground);
  }

  void _applyAnimationState(bool shouldRun) {
    if (shouldRun) {
      if (!_controller.isAnimating) {
        _controller.repeat();
      }
    } else {
      if (_controller.isAnimating) {
        _controller.stop();
      }
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final snapshot = ref.watch(mascotControllerProvider);
    final l10n = AppLocalizations.of(context);
    final isLightTheme = Theme.of(context).brightness == Brightness.light;
    final reducedMotion =
        effectiveReducedMotion(context, ref) || snapshot.reducedMotion;
    final visualState = widget.overrideVisualState ?? snapshot.effectiveState;

    _syncAnimation(reducedMotion);

    final semanticLabel = 'Nuka - ${nukaMascotStateLabel(l10n, visualState)}';

    Widget painted = ConstrainedBox(
      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
      child: SizedBox(
        width: widget.size,
        height: widget.size,
        child: AnimatedBuilder(
          animation: _controller,
          builder: (context, _) {
            final elapsedSeconds = reducedMotion
                ? 0.0
                : _controller.value * _cycleDuration.inMilliseconds / 1000.0;
            return CustomPaint(
              painter: NukaMascotPainter(
                visualState: visualState,
                elapsedSeconds: elapsedSeconds,
                isLightTheme: isLightTheme,
                showBackground: widget.showBackground,
                reducedMotion: reducedMotion,
              ),
            );
          },
        ),
      ),
    );

    if (widget.interactive) {
      final controller = ref.read(mascotControllerProvider.notifier);
      painted = GestureDetector(
        behavior: HitTestBehavior.opaque,
        onLongPressStart: (_) => controller.startPetting(),
        onLongPressEnd: (_) => controller.stopPetting(),
        onLongPressCancel: () => controller.stopPetting(),
        child: painted,
      );
    }

    return Semantics(
      label: semanticLabel,
      image: true,
      button: widget.interactive ? true : null,
      excludeSemantics: true,
      child: painted,
    );
  }
}
