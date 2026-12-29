import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../core/mascot/nuka_mascot_state.dart';
import '../../core/theme/nuka_tokens.dart';

/// Native `CustomPainter` implementation of the Canela suave husky mascot rig
/// synchronized 1:1 with `assets/branding_v3/nuka_mascot_rig.svg` and
/// `design/nuka_design_system.css` (Spec v5.4.0, Design System v3.0.0).
class NukaMascotPainter extends CustomPainter {
  const NukaMascotPainter({
    required this.visualState,
    required this.elapsedSeconds,
    required this.isLightTheme,
    required this.showBackground,
    required this.reducedMotion,
  });

  final NukaMascotVisualState visualState;
  final double elapsedSeconds;
  final bool isLightTheme;
  final bool showBackground;
  final bool reducedMotion;

  static const double _viewBoxSize = 140.0;
  static const double _degToRad = math.pi / 180.0;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) {
      return;
    }

    final scale = math.min(
      size.width / _viewBoxSize,
      size.height / _viewBoxSize,
    );
    final dx = (size.width - _viewBoxSize * scale) / 2.0;
    final dy = (size.height - _viewBoxSize * scale) / 2.0;

    canvas.save();
    canvas.translate(dx, dy);
    canvas.scale(scale, scale);

    if (showBackground) {
      _paintBackground(canvas);
    }

    // Back FX layers (painted around ears/head contour).
    if (visualState == NukaMascotVisualState.listening) {
      _paintListenArcs(canvas);
    } else if (visualState == NukaMascotVisualState.thinking) {
      _paintThinkBubbles(canvas);
    } else if (visualState == NukaMascotVisualState.petting) {
      _paintPetHearts(canvas);
    } else if (visualState == NukaMascotVisualState.shiny) {
      _paintShinySparkles(canvas);
    }

    // Head root (offset +5 vertically as in nuka_mascot_rig.svg).
    _paintHead(canvas);

    // Foreground status badges and floating Zzz.
    if (visualState == NukaMascotVisualState.waitingApproval) {
      _paintApprovalBadge(canvas);
    } else if (visualState == NukaMascotVisualState.offline) {
      _paintOfflineBadge(canvas);
    } else if (visualState == NukaMascotVisualState.error) {
      _paintErrorBadge(canvas);
    } else if (visualState == NukaMascotVisualState.sleeping) {
      _paintSleepZzz(canvas);
    }

    canvas.restore();
  }

  void _paintBackground(Canvas canvas) {
    const rect = Rect.fromLTWH(6, 6, 128, 128);
    final rrect = RRect.fromRectAndRadius(rect, const Radius.circular(30));

    final gradient = isLightTheme
        ? const LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [Color(0xFFF5F0E9), Color(0xFFE5DDD2)],
          )
        : const LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [Color(0xFF1E2729), Color(0xFF111618)],
          );

    canvas.drawRRect(
      rrect,
      Paint()..shader = gradient.createShader(rect),
    );

    if (isLightTheme) {
      canvas.drawRRect(
        rrect,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.5
          ..color = const Color(0xFFD4C9BC),
      );
    }
  }

  // Sinusoidal ease-in-out helper in [0, 1].
  double _wave01(double periodSec, [double offsetSec = 0.0]) {
    if (reducedMotion) {
      return 0.5;
    }
    final phase = ((elapsedSeconds + offsetSec) % periodSec) / periodSec;
    return 0.5 - 0.5 * math.cos(phase * 2.0 * math.pi);
  }

  // Cyclic phase in [0, 1).
  double _cycle(double periodSec, [double offsetSec = 0.0]) {
    if (reducedMotion) {
      return 0.0;
    }
    final value = (elapsedSeconds + offsetSec) % periodSec;
    return (value < 0 ? value + periodSec : value) / periodSec;
  }

  double _lerp(double a, double b, double t) => a + (b - a) * t;

  void _paintHead(Canvas canvas) {
    double headRotDeg = 0.0;
    const double headDx = 0.0;
    double headDy = 0.0;
    double headScale = 1.0;

    double earLRotDeg = 0.0;
    double earLDx = 0.0;
    double earLDy = 0.0;
    double earRRotDeg = 0.0;
    double earRDx = 0.0;
    double earRDy = 0.0;

    switch (visualState) {
      case NukaMascotVisualState.idle:
        final b = _wave01(3.4);
        headDy = _lerp(0.0, -2.0, b);
        headScale = _lerp(1.0, 1.015, b);
        if (!reducedMotion) {
          final twitch = _cycle(9.0);
          if (twitch >= 0.86 && twitch <= 0.92) {
            final u = (twitch - 0.86) / 0.06;
            final tri = u < 0.5 ? u * 2.0 : (1.0 - u) * 2.0;
            earRRotDeg = 7.0 * tri;
            earRDy = -1.5 * tri;
          }
        }
      case NukaMascotVisualState.listening:
        final tilt = _wave01(2.2);
        headRotDeg = _lerp(3.5, 5.5, tilt);
        headDy = _lerp(-1.0, -2.0, tilt);
        if (reducedMotion) {
          earLRotDeg = -4.0;
          earLDy = -1.5;
          earRRotDeg = 5.0;
          earRDy = -1.5;
        } else {
          final pl = _cycle(1.2);
          final pr = _cycle(1.2, 0.1);
          earLRotDeg = _perkCurve(pl, -6.0, -2.0);
          earLDy = _perkCurve(pl, -2.0, -1.0);
          earRRotDeg = _perkCurve(pr, 8.0, 3.0);
          earRDy = _perkCurve(pr, -2.5, -1.0);
        }
      case NukaMascotVisualState.thinking:
        final tilt = reducedMotion ? 0.0 : _wave01(2.6);
        headRotDeg = _lerp(-8.0, -12.0, tilt);
        headDy = _lerp(-1.0, -2.0, tilt);
      case NukaMascotVisualState.speaking:
        if (!reducedMotion) {
          final p = _cycle(0.78);
          if (p < 0.25) {
            final u = p / 0.25;
            headDy = _lerp(0.0, -2.4, u);
            headScale = _lerp(1.0, 1.016, u);
          } else if (p < 0.5) {
            final u = (p - 0.25) / 0.25;
            headDy = _lerp(-2.4, 0.0, u);
            headScale = _lerp(1.016, 0.996, u);
          } else if (p < 0.75) {
            final u = (p - 0.5) / 0.25;
            headDy = _lerp(0.0, -1.4, u);
            headScale = _lerp(0.996, 1.01, u);
          } else {
            final u = (p - 0.75) / 0.25;
            headDy = _lerp(-1.4, 0.0, u);
            headScale = _lerp(1.01, 1.0, u);
          }
        }
      case NukaMascotVisualState.happy:
        if (!reducedMotion) {
          final p = _cycle(0.72);
          final b = math.sin(p * 2.0 * math.pi).abs();
          headDy = -2.2 * b;
          headScale = 1.0 + 0.015 * b;
        }
        earLRotDeg = -3.0;
        earLDy = -1.0;
        earRRotDeg = 3.0;
        earRDy = -1.0;
      case NukaMascotVisualState.waitingApproval:
        final nod = reducedMotion ? 0.0 : _wave01(2.4);
        headDy = _lerp(0.0, 2.0, nod);
        headScale = _lerp(1.01, 1.025, nod);
        earLRotDeg = -4.0;
        earLDy = -1.5;
        earRRotDeg = 4.0;
        earRDy = -1.5;
      case NukaMascotVisualState.offline:
        final b = _wave01(4.2);
        headDy = _lerp(0.0, -1.2, b);
        headScale = _lerp(1.0, 1.008, b);
      case NukaMascotVisualState.sleeping:
        final b = _wave01(4.6);
        headDy = _lerp(2.0, 0.0, b);
        headScale = _lerp(0.99, 1.012, b);
        earLRotDeg = -12.0;
        earLDy = 2.0;
        earRRotDeg = 12.0;
        earRDy = 2.0;
      case NukaMascotVisualState.error:
        if (reducedMotion) {
          headRotDeg = 7.0;
          headDy = 1.0;
        } else {
          final p = (elapsedSeconds / 0.6).clamp(0.0, 1.0);
          if (p < 0.3) {
            final u = p / 0.3;
            headRotDeg = _lerp(0.0, 9.0, u);
            headDy = _lerp(0.0, 1.0, u);
          } else if (p < 0.65) {
            final u = (p - 0.3) / 0.35;
            headRotDeg = _lerp(9.0, 5.0, u);
            headDy = 1.0;
          } else {
            final u = (p - 0.65) / 0.35;
            headRotDeg = _lerp(5.0, 7.0, u);
            headDy = 1.0;
          }
        }
        earLRotDeg = -8.0;
        earLDy = 1.0;
        earRRotDeg = 24.0;
        earRDx = 2.0;
        earRDy = 5.0;
      case NukaMascotVisualState.petting:
        final rock = reducedMotion ? 0.5 : _wave01(1.1);
        headRotDeg = _lerp(-3.5, 3.5, rock);
        headDy = _lerp(2.0, 3.0, rock);
        headScale = _lerp(1.02, 1.03, rock);
        earLRotDeg = -16.0;
        earLDx = -1.0;
        earLDy = 3.0;
        earRRotDeg = 16.0;
        earRDx = 1.0;
        earRDy = 3.0;
      case NukaMascotVisualState.shiny:
        if (!reducedMotion) {
          final p = _cycle(0.9);
          if (p < 0.25) {
            final u = p / 0.25;
            headRotDeg = _lerp(0.0, -5.0, u);
            headDy = _lerp(0.0, -3.0, u);
            headScale = _lerp(1.0, 1.03, u);
          } else if (p < 0.5) {
            final u = (p - 0.25) / 0.25;
            headRotDeg = _lerp(-5.0, 0.0, u);
            headDy = _lerp(-3.0, 0.0, u);
            headScale = _lerp(1.03, 1.01, u);
          } else if (p < 0.75) {
            final u = (p - 0.5) / 0.25;
            headRotDeg = _lerp(0.0, 5.0, u);
            headDy = _lerp(0.0, -3.0, u);
            headScale = _lerp(1.01, 1.03, u);
          } else {
            final u = (p - 0.75) / 0.25;
            headRotDeg = _lerp(5.0, 0.0, u);
            headDy = _lerp(-3.0, 0.0, u);
            headScale = _lerp(1.03, 1.0, u);
          }
          final pl = _cycle(0.7);
          final pr = _cycle(0.7, 0.15);
          earLRotDeg = _perkCurve(pl, -6.0, -2.0);
          earLDy = _perkCurve(pl, -2.0, -1.0);
          earRRotDeg = _perkCurve(pr, 8.0, 3.0);
          earRDy = _perkCurve(pr, -2.5, -1.0);
        } else {
          earLRotDeg = -3.0;
          earLDy = -1.0;
          earRRotDeg = 3.0;
          earRDy = -1.0;
        }
    }

    canvas.save();
    canvas.translate(0.0, 5.0);

    // Apply head transform around pivot (70, 76).
    canvas.translate(70.0 + headDx, 76.0 + headDy);
    canvas.rotate(headRotDeg * _degToRad);
    canvas.scale(headScale, headScale);
    canvas.translate(-70.0, -76.0);

    // Left ear (pivot 48, 44).
    canvas.save();
    canvas.translate(48.0 + earLDx, 44.0 + earLDy);
    canvas.rotate(earLRotDeg * _degToRad);
    canvas.translate(-48.0, -44.0);
    _paintLeftEar(canvas);
    canvas.restore();

    // Right ear (pivot 92, 44).
    canvas.save();
    canvas.translate(92.0 + earRDx, 44.0 + earRDy);
    canvas.rotate(earRRotDeg * _degToRad);
    canvas.translate(-92.0, -44.0);
    _paintRightEar(canvas);
    canvas.restore();

    // Main fur head silhouette.
    _paintHeadFurAndMask(canvas);

    // Cheek blush (visible in petting).
    if (visualState == NukaMascotVisualState.petting) {
      final blushPaint = Paint()
        ..color = const Color(0xFFF48A94).withValues(alpha: 0.42);
      canvas.drawOval(
        Rect.fromCenter(center: const Offset(47, 76), width: 12, height: 6.4),
        blushPaint,
      );
      canvas.drawOval(
        Rect.fromCenter(center: const Offset(93, 76), width: 12, height: 6.4),
        blushPaint,
      );
    }

    // Eye sets (5 variants).
    switch (visualState) {
      case NukaMascotVisualState.happy:
      case NukaMascotVisualState.petting:
        _paintEyesHappy(canvas);
      case NukaMascotVisualState.sleeping:
        _paintEyesSleep(canvas);
      case NukaMascotVisualState.error:
        _paintEyesConfused(canvas);
      case NukaMascotVisualState.shiny:
        _paintEyesShiny(canvas);
      case NukaMascotVisualState.idle:
      case NukaMascotVisualState.listening:
      case NukaMascotVisualState.thinking:
      case NukaMascotVisualState.speaking:
      case NukaMascotVisualState.waitingApproval:
      case NukaMascotVisualState.offline:
        _paintEyesNormal(canvas);
    }

    // Snow nose.
    _paintSnowNose(canvas);

    // Mouth sets (4 variants).
    switch (visualState) {
      case NukaMascotVisualState.error:
        _paintMouthConfused(canvas);
      case NukaMascotVisualState.speaking:
        _paintMouthTalk(canvas);
      case NukaMascotVisualState.shiny:
        _paintMouthShinyTongue(canvas);
      case NukaMascotVisualState.idle:
      case NukaMascotVisualState.listening:
      case NukaMascotVisualState.thinking:
      case NukaMascotVisualState.happy:
      case NukaMascotVisualState.waitingApproval:
      case NukaMascotVisualState.offline:
      case NukaMascotVisualState.sleeping:
      case NukaMascotVisualState.petting:
        _paintMouthIdle(canvas);
    }

    canvas.restore();
  }

  double _perkCurve(double p, double peak, double mid) {
    if (p < 0.35) {
      return _lerp(0.0, peak, p / 0.35);
    } else if (p < 0.70) {
      return _lerp(peak, mid, (p - 0.35) / 0.35);
    } else {
      return _lerp(mid, 0.0, (p - 0.70) / 0.30);
    }
  }

  Shader _earShader(Rect bounds) {
    return const LinearGradient(
      begin: Alignment.topCenter,
      end: Alignment.bottomCenter,
      colors: [Color(0xFF432D22), Color(0xFF84604E), Color(0xFFA17D69)],
      stops: [0.0, 0.52, 1.0],
    ).createShader(bounds);
  }

  void _paintLeftEar(Canvas canvas) {
    final outer = Path()
      ..moveTo(37, 54)
      ..quadraticBezierTo(34.5, 36, 37, 18)
      ..quadraticBezierTo(37.8, 13.8, 42, 15.8)
      ..quadraticBezierTo(53, 24.5, 62.5, 40)
      ..close();
    canvas.drawPath(outer, Paint()..shader = _earShader(outer.getBounds()));

    final inner = Path()
      ..moveTo(41, 49.5)
      ..quadraticBezierTo(39.5, 36, 40.8, 23)
      ..quadraticBezierTo(41.5, 20.5, 44, 22)
      ..quadraticBezierTo(51, 29.5, 57.2, 40.5)
      ..close();
    canvas.drawPath(inner, Paint()..color = const Color(0xFFEBE0D6));

    final tuft1 = Path()
      ..moveTo(41.2, 46)
      ..quadraticBezierTo(46.5, 41.2, 51.5, 45);
    canvas.drawPath(
      tuft1,
      Paint()
        ..color = const Color(0xFFFAF8F5)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.3
        ..strokeCap = StrokeCap.round,
    );

    final tuft2 = Path()
      ..moveTo(42, 39.2)
      ..quadraticBezierTo(45.8, 36.2, 49, 39);
    canvas.drawPath(
      tuft2,
      Paint()
        ..color = const Color(0xFFFAF8F5)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.75
        ..strokeCap = StrokeCap.round,
    );
  }

  void _paintRightEar(Canvas canvas) {
    final outer = Path()
      ..moveTo(103, 54)
      ..quadraticBezierTo(105.5, 36, 103, 18)
      ..quadraticBezierTo(102.2, 13.8, 98, 15.8)
      ..quadraticBezierTo(87, 24.5, 77.5, 40)
      ..close();
    canvas.drawPath(outer, Paint()..shader = _earShader(outer.getBounds()));

    final inner = Path()
      ..moveTo(99, 49.5)
      ..quadraticBezierTo(100.5, 36, 99.2, 23)
      ..quadraticBezierTo(98.5, 20.5, 96, 22)
      ..quadraticBezierTo(89, 29.5, 82.8, 40.5)
      ..close();
    canvas.drawPath(inner, Paint()..color = const Color(0xFFEBE0D6));

    final tuft1 = Path()
      ..moveTo(98.8, 46)
      ..quadraticBezierTo(93.5, 41.2, 88.5, 45);
    canvas.drawPath(
      tuft1,
      Paint()
        ..color = const Color(0xFFFAF8F5)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.3
        ..strokeCap = StrokeCap.round,
    );

    final tuft2 = Path()
      ..moveTo(98, 39.2)
      ..quadraticBezierTo(94.2, 36.2, 91, 39);
    canvas.drawPath(
      tuft2,
      Paint()
        ..color = const Color(0xFFFAF8F5)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.75
        ..strokeCap = StrokeCap.round,
    );
  }

  void _paintHeadFurAndMask(Canvas canvas) {
    final furPath = Path()
      ..moveTo(33, 62)
      ..cubicTo(33, 43.5, 48.5, 33.5, 70, 33.5)
      ..cubicTo(91.5, 33.5, 107, 43.5, 107, 62)
      ..quadraticBezierTo(114.2, 69, 113.5, 73)
      ..quadraticBezierTo(112.5, 76.5, 107.2, 79.2)
      ..quadraticBezierTo(111.5, 83.2, 109.5, 86.2)
      ..quadraticBezierTo(107.2, 90, 96, 94)
      ..cubicTo(88.5, 105, 79.5, 112, 70, 112.5)
      ..cubicTo(60.5, 112, 51.5, 105, 44, 94)
      ..quadraticBezierTo(32.8, 90, 30.5, 86.2)
      ..quadraticBezierTo(28.5, 83.2, 32.8, 79.2)
      ..quadraticBezierTo(27.5, 76.5, 26.5, 73)
      ..quadraticBezierTo(25.8, 69, 33, 62)
      ..close();

    final furBounds = furPath.getBounds();
    final furShader = const RadialGradient(
      center: Alignment(0.0, -0.12),
      radius: 0.61,
      colors: [Color(0xFFA8836F), Color(0xFF84604E), Color(0xFF50372B)],
      stops: [0.0, 0.68, 1.0],
    ).createShader(furBounds);
    canvas.drawPath(furPath, Paint()..shader = furShader);

    final maskPath = Path()
      ..moveTo(35.5, 73.2)
      ..cubicTo(36, 58, 44, 52.5, 54, 53.5)
      ..cubicTo(60, 54, 64.2, 55.8, 66, 49)
      ..cubicTo(67.5, 43.2, 68.5, 40, 70, 40)
      ..cubicTo(71.5, 40, 72.5, 43.2, 74, 49)
      ..cubicTo(75.8, 55.8, 80, 54, 86, 53.5)
      ..cubicTo(96, 52.5, 104, 58, 104.5, 73.2)
      ..quadraticBezierTo(109.8, 75.8, 108.6, 78.6)
      ..quadraticBezierTo(106.5, 81.2, 102.2, 83.6)
      ..quadraticBezierTo(105.6, 86, 104.4, 88.2)
      ..quadraticBezierTo(101.8, 90.6, 93.4, 93.2)
      ..cubicTo(86.8, 103.5, 78.5, 110.2, 70, 111)
      ..cubicTo(61.5, 110.2, 53.2, 103.5, 46.6, 93.2)
      ..quadraticBezierTo(38.2, 90.6, 35.6, 88.2)
      ..quadraticBezierTo(34.4, 86, 37.8, 83.6)
      ..quadraticBezierTo(33.5, 81.2, 31.4, 78.6)
      ..quadraticBezierTo(30.2, 75.8, 35.5, 73.2)
      ..close();
    canvas.drawPath(maskPath, Paint()..color = const Color(0xFFFAF8F5));

    final snoutPath = Path()
      ..moveTo(62, 72)
      ..quadraticBezierTo(70, 70, 78, 72)
      ..lineTo(76, 83)
      ..quadraticBezierTo(70, 85, 64, 83)
      ..close();
    canvas.drawPath(
      snoutPath,
      Paint()..color = const Color(0xFFEEE7DE).withValues(alpha: 0.58),
    );
  }

  Shader _iceEyeShader(Offset center, double radius) {
    return const LinearGradient(
      begin: Alignment.topCenter,
      end: Alignment.bottomCenter,
      colors: [Color(0xFF0369A1), Color(0xFF38BDF8), Color(0xFFBAE6FD)],
      stops: [0.0, 0.48, 1.0],
    ).createShader(Rect.fromCircle(center: center, radius: radius));
  }

  Path _eyeClipLeft() {
    return Path()
      ..moveTo(44.8, 66)
      ..cubicTo(47.2, 60.4, 56.6, 60.2, 59.8, 65.8)
      ..cubicTo(57, 70.6, 47.4, 70.6, 44.8, 66)
      ..close();
  }

  Path _eyeClipRight() {
    return Path()
      ..moveTo(95.2, 66)
      ..cubicTo(92.8, 60.4, 83.4, 60.2, 80.2, 65.8)
      ..cubicTo(83, 70.6, 92.6, 70.6, 95.2, 66)
      ..close();
  }

  void _paintEyesNormal(Canvas canvas) {
    double blinkScaleY = 1.0;
    if (!reducedMotion) {
      final period = visualState == NukaMascotVisualState.offline ? 5.2 : 4.4;
      final p = _cycle(period);
      if (p >= 0.91 && p <= 1.0) {
        final u = (p - 0.91) / 0.09;
        final tri = u < 0.5 ? u * 2.0 : (1.0 - u) * 2.0;
        blinkScaleY = _lerp(1.0, 0.07, tri);
      }
    }

    double pupilDx = 0.0;
    double pupilDy = 0.0;
    if (visualState == NukaMascotVisualState.thinking) {
      if (reducedMotion) {
        pupilDx = 2.0;
        pupilDy = -1.6;
      } else {
        final p = _cycle(2.6);
        double look = 0.0;
        if (p < 0.3) {
          look = p / 0.3;
        } else if (p <= 0.7) {
          look = 1.0;
        } else {
          look = (1.0 - p) / 0.3;
        }
        pupilDx = 2.2 * look;
        pupilDy = -1.8 * look;
      }
    }

    canvas.save();
    canvas.translate(70.0, 65.0);
    canvas.scale(1.0, blinkScaleY);
    canvas.translate(-70.0, -65.0);

    // Left eye.
    canvas.save();
    canvas.translate(52.5, 65.5);
    canvas.rotate(3.5 * _degToRad);
    canvas.translate(-52.5, -65.5);
    final maskL = Path()
      ..moveTo(43.35, 65.55)
      ..cubicTo(46.1, 59.45, 56.8, 59.4, 60.75, 65.8)
      ..cubicTo(57.45, 71.2, 46.9, 71.35, 43.7, 66.6)
      ..close();
    canvas.drawPath(maskL, Paint()..color = const Color(0xFF463127));
    canvas.save();
    canvas.clipPath(_eyeClipLeft());
    canvas.drawRect(
      const Rect.fromLTWH(43, 59, 19, 14),
      Paint()..color = const Color(0xFFFAFDFE),
    );
    _paintIrisPupil(
      canvas,
      Offset(52.6 + pupilDx, 65.6 + pupilDy),
      5.3,
      2.65,
      const Offset(54.3, 63.5),
      1.4,
      0.95,
      pupilDx,
      pupilDy,
    );
    final lidL = Path()
      ..moveTo(43, 59)
      ..lineTo(62, 59)
      ..lineTo(62, 62.9)
      ..quadraticBezierTo(52.5, 61.8, 43, 62.9)
      ..close();
    canvas.drawPath(
      lidL,
      Paint()..color = const Color(0xFF082F49).withValues(alpha: 0.16),
    );
    canvas.restore();
    canvas.restore();

    // Right eye.
    canvas.save();
    canvas.translate(87.5, 65.5);
    canvas.rotate(-3.5 * _degToRad);
    canvas.translate(-87.5, -65.5);
    final maskR = Path()
      ..moveTo(96.65, 65.55)
      ..cubicTo(93.9, 59.45, 83.2, 59.4, 79.25, 65.8)
      ..cubicTo(82.55, 71.2, 93.1, 71.35, 96.3, 66.6)
      ..close();
    canvas.drawPath(maskR, Paint()..color = const Color(0xFF463127));
    canvas.save();
    canvas.clipPath(_eyeClipRight());
    canvas.drawRect(
      const Rect.fromLTWH(78, 59, 19, 14),
      Paint()..color = const Color(0xFFFAFDFE),
    );
    _paintIrisPupil(
      canvas,
      Offset(87.4 + pupilDx, 65.6 + pupilDy),
      5.3,
      2.65,
      const Offset(89.1, 63.5),
      1.4,
      0.95,
      pupilDx,
      pupilDy,
    );
    final lidR = Path()
      ..moveTo(78, 59)
      ..lineTo(97, 59)
      ..lineTo(97, 62.9)
      ..quadraticBezierTo(87.5, 61.8, 78, 62.9)
      ..close();
    canvas.drawPath(
      lidR,
      Paint()..color = const Color(0xFF082F49).withValues(alpha: 0.16),
    );
    canvas.restore();
    canvas.restore();

    canvas.restore();
  }

  void _paintIrisPupil(
    Canvas canvas,
    Offset center,
    double irisR,
    double pupilR,
    Offset highlightBase,
    double highlightR,
    double strokeWidth,
    double dx,
    double dy,
  ) {
    canvas.drawCircle(
      center,
      irisR,
      Paint()..shader = _iceEyeShader(center, irisR),
    );
    canvas.drawCircle(
      center,
      irisR,
      Paint()
        ..color = const Color(0xFF075985)
        ..style = PaintingStyle.stroke
        ..strokeWidth = strokeWidth,
    );
    canvas.drawCircle(
      center,
      pupilR,
      Paint()..color = const Color(0xFF0F172A),
    );
    canvas.drawCircle(
      Offset(highlightBase.dx + dx, highlightBase.dy + dy),
      highlightR,
      Paint()..color = const Color(0xFFFFFFFF),
    );
  }

  void _paintEyesHappy(Canvas canvas) {
    final p = Paint()
      ..color = const Color(0xFF382822)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.5
      ..strokeCap = StrokeCap.round;

    final left = Path()
      ..moveTo(45, 66)
      ..quadraticBezierTo(52.5, 58.5, 60, 65.5);
    final right = Path()
      ..moveTo(80, 65.5)
      ..quadraticBezierTo(87.5, 58.5, 95, 66);
    canvas.drawPath(left, p);
    canvas.drawPath(right, p);
  }

  void _paintEyesSleep(Canvas canvas) {
    final p = Paint()
      ..color = const Color(0xFF382822)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.4
      ..strokeCap = StrokeCap.round;

    final left = Path()
      ..moveTo(45, 65)
      ..quadraticBezierTo(52.5, 71, 60, 65);
    final right = Path()
      ..moveTo(80, 65)
      ..quadraticBezierTo(87.5, 71, 95, 65);
    canvas.drawPath(left, p);
    canvas.drawPath(right, p);
  }

  void _paintEyesConfused(Canvas canvas) {
    // Left squinted eye + straight slanted brow.
    final maskL = Path()
      ..moveTo(43.4, 66.0)
      ..cubicTo(46.2, 61.4, 56.8, 61.4, 60.6, 66.0)
      ..cubicTo(57.2, 70.4, 47.0, 70.6, 43.8, 67.0)
      ..close();
    canvas.drawPath(maskL, Paint()..color = const Color(0xFF463127));
    final clipL = Path()
      ..moveTo(44.8, 66.2)
      ..cubicTo(47.2, 62.2, 56.6, 62.2, 59.6, 66.1)
      ..cubicTo(56.8, 69.8, 47.4, 69.8, 44.8, 66.2)
      ..close();
    canvas.save();
    canvas.clipPath(clipL);
    canvas.drawRect(
      const Rect.fromLTWH(43, 60, 19, 12),
      Paint()..color = const Color(0xFFFAFDFE),
    );
    _paintIrisPupil(
      canvas,
      const Offset(51.4, 66.1),
      4.5,
      2.25,
      const Offset(52.8, 64.5),
      1.2,
      0.9,
      0,
      0,
    );
    canvas.restore();
    canvas.drawLine(
      const Offset(44.2, 60.8),
      const Offset(60.2, 62.6),
      Paint()
        ..color = const Color(0xFF84604E)
        ..strokeWidth = 2.1
        ..strokeCap = StrokeCap.round,
    );

    // Right wide eye + raised arched brow.
    final maskR = Path()
      ..moveTo(96.6, 65.2)
      ..cubicTo(93.8, 57.8, 83.2, 57.8, 79.2, 65.6)
      ..cubicTo(82.5, 71.8, 93.0, 71.8, 96.3, 66.6)
      ..close();
    canvas.drawPath(maskR, Paint()..color = const Color(0xFF463127));
    final clipR = Path()
      ..moveTo(95.2, 65.6)
      ..cubicTo(92.8, 59.0, 83.4, 59.0, 80.2, 65.6)
      ..cubicTo(83.0, 71.0, 92.6, 71.0, 95.2, 65.6)
      ..close();
    canvas.save();
    canvas.clipPath(clipR);
    canvas.drawRect(
      const Rect.fromLTWH(78, 57, 19, 16),
      Paint()..color = const Color(0xFFFAFDFE),
    );
    _paintIrisPupil(
      canvas,
      const Offset(86.2, 65.4),
      5.3,
      2.65,
      const Offset(87.8, 63.3),
      1.4,
      0.95,
      0,
      0,
    );
    canvas.restore();
    final browR = Path()
      ..moveTo(79.5, 57.2)
      ..quadraticBezierTo(87.5, 53.6, 95.5, 58.2);
    canvas.drawPath(
      browR,
      Paint()
        ..color = const Color(0xFF84604E)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.8
        ..strokeCap = StrokeCap.round,
    );
  }

  void _paintEyesShiny(Canvas canvas) {
    // Left playful wink.
    final wink = Path()
      ..moveTo(45, 66)
      ..quadraticBezierTo(52.5, 58.5, 60, 65.5);
    canvas.drawPath(
      wink,
      Paint()
        ..color = const Color(0xFF382822)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.6
        ..strokeCap = StrokeCap.round,
    );

    // Right sparkling ice eye.
    canvas.save();
    canvas.translate(87.5, 65.5);
    canvas.rotate(-3.5 * _degToRad);
    canvas.translate(-87.5, -65.5);
    final maskR = Path()
      ..moveTo(96.65, 65.55)
      ..cubicTo(93.9, 59.45, 83.2, 59.4, 79.25, 65.8)
      ..cubicTo(82.55, 71.2, 93.1, 71.35, 96.3, 66.6)
      ..close();
    canvas.drawPath(maskR, Paint()..color = const Color(0xFF463127));
    canvas.save();
    canvas.clipPath(_eyeClipRight());
    canvas.drawRect(
      const Rect.fromLTWH(78, 59, 19, 14),
      Paint()..color = const Color(0xFFFAFDFE),
    );
    _paintIrisPupil(
      canvas,
      const Offset(87.4, 65.6),
      5.3,
      2.65,
      const Offset(89.1, 63.4),
      1.55,
      0.95,
      0,
      0,
    );
    final lidR = Path()
      ..moveTo(78, 59)
      ..lineTo(97, 59)
      ..lineTo(97, 62.9)
      ..quadraticBezierTo(87.5, 61.8, 78, 62.9)
      ..close();
    canvas.drawPath(
      lidR,
      Paint()..color = const Color(0xFF082F49).withValues(alpha: 0.16),
    );
    canvas.drawCircle(
      const Offset(85.8, 67.2),
      0.75,
      Paint()..color = const Color(0xFFE0F2FE).withValues(alpha: 0.9),
    );
    canvas.restore();
    canvas.restore();
  }

  void _paintSnowNose(Canvas canvas) {
    final outer = Path()
      ..moveTo(62.5, 81)
      ..quadraticBezierTo(70, 77, 77.5, 81)
      ..quadraticBezierTo(74.5, 88.5, 70, 88.5)
      ..quadraticBezierTo(65.5, 88.5, 62.5, 81)
      ..close();
    canvas.drawPath(outer, Paint()..color = const Color(0xFF4A3028));

    final snow = Path()
      ..moveTo(67, 80.5)
      ..quadraticBezierTo(70, 79, 73, 80.5)
      ..quadraticBezierTo(72.2, 87, 70, 87)
      ..quadraticBezierTo(67.8, 87, 67, 80.5)
      ..close();
    canvas.drawPath(snow, Paint()..color = const Color(0xFFD68E94));

    canvas.save();
    canvas.translate(66.2, 83);
    canvas.rotate(-20 * _degToRad);
    canvas.drawOval(
      Rect.fromCenter(center: Offset.zero, width: 2.4, height: 1.6),
      Paint()..color = const Color(0xFF2C1A14),
    );
    canvas.restore();

    canvas.save();
    canvas.translate(73.8, 83);
    canvas.rotate(20 * _degToRad);
    canvas.drawOval(
      Rect.fromCenter(center: Offset.zero, width: 2.4, height: 1.6),
      Paint()..color = const Color(0xFF2C1A14),
    );
    canvas.restore();

    canvas.drawOval(
      Rect.fromCenter(center: const Offset(69.5, 80.3), width: 3.6, height: 1.4),
      Paint()..color = const Color(0xFFF3C8CC).withValues(alpha: 0.75),
    );
  }

  void _paintMouthIdle(Canvas canvas) {
    canvas.drawLine(
      const Offset(70, 88.4),
      const Offset(70, 91.6),
      Paint()
        ..color = const Color(0xFF493228)
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round,
    );
    final smile = Path()
      ..moveTo(58.5, 91.2)
      ..cubicTo(61.5, 95.2, 66.8, 95.4, 70, 91.8)
      ..cubicTo(73.2, 95.4, 78.5, 95.2, 81.5, 91.2);
    canvas.drawPath(
      smile,
      Paint()
        ..color = const Color(0xFF493228)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.9
        ..strokeCap = StrokeCap.round,
    );
    final chin = Path()
      ..moveTo(65.5, 96.4)
      ..quadraticBezierTo(70, 98.2, 74.5, 96.4);
    canvas.drawPath(
      chin,
      Paint()
        ..color = const Color(0xFFDDD2C7)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..strokeCap = StrokeCap.round,
    );
  }

  void _paintMouthConfused(Canvas canvas) {
    canvas.drawLine(
      const Offset(70, 88.4),
      const Offset(70, 91.6),
      Paint()
        ..color = const Color(0xFF493228)
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round,
    );
    final wavy = Path()
      ..moveTo(61, 93.4)
      ..quadraticBezierTo(66, 91.2, 70, 92.4)
      ..quadraticBezierTo(74.5, 93.8, 79, 91.2);
    canvas.drawPath(
      wavy,
      Paint()
        ..color = const Color(0xFF493228)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.9
        ..strokeCap = StrokeCap.round,
    );
  }

  Shader _tongueShader(Rect bounds) {
    return const LinearGradient(
      begin: Alignment.topCenter,
      end: Alignment.bottomCenter,
      colors: [Color(0xFFF59AA6), Color(0xFFE56F82), Color(0xFFC94E63)],
      stops: [0.0, 0.60, 1.0],
    ).createShader(bounds);
  }

  void _paintMouthTalk(Canvas canvas) {
    final jawScale = reducedMotion ? 0.85 : _lerp(0.35, 1.06, _wave01(0.36));
    canvas.save();
    canvas.translate(70, 92);
    canvas.scale(1.0, jawScale);
    canvas.translate(-70, -92);

    canvas.drawLine(
      const Offset(70, 88.4),
      const Offset(70, 91.6),
      Paint()
        ..color = const Color(0xFF493228)
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round,
    );
    final cavity = Path()
      ..moveTo(61.5, 92.2)
      ..cubicTo(63.5, 99.8, 66.8, 102.6, 70, 102.6)
      ..cubicTo(73.2, 102.6, 76.5, 99.8, 78.5, 92.2)
      ..cubicTo(75.4, 94.5, 72.3, 94.3, 70, 92.2)
      ..cubicTo(67.7, 94.3, 64.6, 94.5, 61.5, 92.2)
      ..close();
    canvas.drawPath(cavity, Paint()..color = const Color(0xFF2D1512));

    final teeth = Path()
      ..moveTo(64.2, 93.4)
      ..lineTo(65.3, 95.2)
      ..lineTo(66.3, 93.6)
      ..close()
      ..moveTo(73.7, 93.6)
      ..lineTo(74.7, 95.2)
      ..lineTo(75.8, 93.4)
      ..close();
    canvas.drawPath(
      teeth,
      Paint()..color = const Color(0xFFFFFBF5).withValues(alpha: 0.9),
    );

    final tongue = Path()
      ..moveTo(64.8, 97.6)
      ..cubicTo(66.2, 95.6, 73.8, 95.6, 75.2, 97.6)
      ..cubicTo(74.4, 101.2, 72.3, 102.5, 70, 102.5)
      ..cubicTo(67.7, 102.5, 65.6, 101.2, 64.8, 97.6)
      ..close();
    canvas.drawPath(
      tongue,
      Paint()..shader = _tongueShader(tongue.getBounds()),
    );
    canvas.drawLine(
      const Offset(70, 96.5),
      const Offset(70, 100.8),
      Paint()
        ..color = const Color(0xFFB64357).withValues(alpha: 0.65)
        ..strokeWidth = 0.9
        ..strokeCap = StrokeCap.round,
    );
    canvas.restore();
  }

  void _paintMouthShinyTongue(Canvas canvas) {
    final pantScale = reducedMotion ? 1.0 : _lerp(0.94, 1.08, _wave01(0.45));
    canvas.save();
    canvas.translate(70, 92);
    canvas.scale(1.0, pantScale);
    canvas.translate(-70, -92);

    canvas.drawLine(
      const Offset(70, 88.4),
      const Offset(70, 91.6),
      Paint()
        ..color = const Color(0xFF493228)
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round,
    );
    final cavity = Path()
      ..moveTo(61, 92)
      ..cubicTo(63, 98.4, 66.5, 100.5, 70, 100.5)
      ..cubicTo(73.5, 100.5, 77, 98.4, 79, 92)
      ..cubicTo(75.5, 94.4, 72.4, 94.1, 70, 92)
      ..cubicTo(67.6, 94.1, 64.5, 94.4, 61, 92)
      ..close();
    canvas.drawPath(cavity, Paint()..color = const Color(0xFF2D1512));

    final tongue = Path()
      ..moveTo(65, 94.5)
      ..cubicTo(65, 93, 75, 93, 75, 94.5)
      ..lineTo(74.4, 101.2)
      ..cubicTo(74.1, 104.5, 72.2, 106.4, 70, 106.4)
      ..cubicTo(67.8, 106.4, 65.9, 104.5, 65.6, 101.2)
      ..close();
    canvas.drawPath(
      tongue,
      Paint()..shader = _tongueShader(tongue.getBounds()),
    );
    canvas.drawPath(
      tongue,
      Paint()
        ..color = const Color(0xFFBD495D)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.7,
    );
    canvas.drawLine(
      const Offset(70, 94.8),
      const Offset(70, 102.4),
      Paint()
        ..color = const Color(0xFFB64357).withValues(alpha: 0.65)
        ..strokeWidth = 1.0
        ..strokeCap = StrokeCap.round,
    );
    canvas.drawOval(
      Rect.fromCenter(center: const Offset(67.8, 98.5), width: 2.2, height: 4.4),
      Paint()..color = const Color(0xFFFFD1D8).withValues(alpha: 0.55),
    );
    canvas.restore();
  }

  void _paintListenArcs(Canvas canvas) {
    final w = reducedMotion ? 1.0 : _wave01(1.3);
    final opacity = _lerp(0.25, 0.95, w);
    final s = _lerp(0.92, 1.06, w);
    final color = (isLightTheme
            ? NukaTokens.fxListenLight
            : NukaTokens.fxListenDark)
        .withValues(alpha: opacity);

    canvas.save();
    canvas.translate(70, 45);
    canvas.scale(s, s);
    canvas.translate(-70, -45);
    final p = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.2
      ..strokeCap = StrokeCap.round;
    canvas.drawPath(
      Path()
        ..moveTo(23, 35)
        ..quadraticBezierTo(18, 27, 23, 19),
      p,
    );
    canvas.drawPath(
      Path()
        ..moveTo(117, 35)
        ..quadraticBezierTo(122, 27, 117, 19),
      p,
    );
    canvas.restore();
  }

  void _paintThinkBubbles(Canvas canvas) {
    final c1 = isLightTheme
        ? NukaTokens.fxThink1Light
        : NukaTokens.fxThink1Dark;
    final c2 = isLightTheme
        ? NukaTokens.fxThink2Light
        : NukaTokens.fxThink2Dark;
    final c3 = isLightTheme
        ? NukaTokens.fxThink3Light
        : NukaTokens.fxThink3Dark;

    final w1 = reducedMotion ? 1.0 : _wave01(2.2, 0.0);
    final w2 = reducedMotion ? 1.0 : _wave01(2.2, 0.35);
    final w3 = reducedMotion ? 1.0 : _wave01(2.2, 0.70);

    _drawPopBubble(canvas, const Offset(98, 36), w1, (c) {
      c.drawCircle(
        const Offset(98, 36),
        2.2,
        Paint()..color = c1.withValues(alpha: _lerp(0.3, 1.0, w1)),
      );
    });
    _drawPopBubble(canvas, const Offset(104, 29), w2, (c) {
      c.drawCircle(
        const Offset(104, 29),
        3.2,
        Paint()..color = c2.withValues(alpha: _lerp(0.3, 1.0, w2)),
      );
    });
    _drawPopBubble(canvas, const Offset(111, 19), w3, (c) {
      final cloud = Path()
        ..moveTo(107, 22)
        ..cubicTo(105, 22, 104, 20.5, 104.6, 19)
        ..cubicTo(104.2, 17.2, 105.7, 15.8, 107.5, 16.1)
        ..cubicTo(108.4, 14.6, 110.8, 14.5, 112, 15.8)
        ..cubicTo(113.8, 15.2, 115.8, 16.5, 115.8, 18.4)
        ..cubicTo(117.1, 19, 117.2, 21.1, 115.6, 21.8)
        ..cubicTo(115.3, 22, 114.9, 22, 114.5, 22)
        ..close();
      c.drawPath(
        cloud,
        Paint()..color = c3.withValues(alpha: _lerp(0.3, 1.0, w3)),
      );
    });
  }

  void _drawPopBubble(
    Canvas canvas,
    Offset origin,
    double wave,
    void Function(Canvas) draw,
  ) {
    final s = _lerp(0.85, 1.08, wave);
    final dy = _lerp(1.0, -1.5, wave);
    canvas.save();
    canvas.translate(origin.dx, origin.dy + dy);
    canvas.scale(s, s);
    canvas.translate(-origin.dx, -origin.dy);
    draw(canvas);
    canvas.restore();
  }

  void _paintApprovalBadge(Canvas canvas) {
    final w = reducedMotion ? 1.0 : _wave01(1.8);
    final s = _lerp(0.95, 1.08, w);
    final opacity = _lerp(0.85, 1.0, w);

    canvas.save();
    canvas.translate(113, 26);
    canvas.scale(s, s);
    canvas.translate(-113, -26);
    canvas.drawCircle(
      const Offset(113, 26),
      8.5,
      Paint()..color = NukaTokens.amberAccent.withValues(alpha: opacity),
    );
    _paintCenteredGlyph(
      canvas,
      '?',
      const Offset(113, 26),
      11.5,
      FontWeight.w800,
      const Color(0xFF111618).withValues(alpha: opacity),
    );
    canvas.restore();
  }

  void _paintOfflineBadge(Canvas canvas) {
    canvas.drawCircle(
      const Offset(113, 26),
      8.5,
      Paint()..color = const Color(0xFF475569),
    );
    final cloud = Path()
      ..moveTo(108.5, 28.5)
      ..lineTo(117.5, 28.5)
      ..cubicTo(118.6, 28.5, 119.2, 27.6, 119, 26.6)
      ..cubicTo(118.8, 25.8, 118.1, 25.3, 117.3, 25.3)
      ..cubicTo(117.1, 23.6, 115.6, 22.4, 113.9, 22.6)
      ..cubicTo(112.8, 22.7, 111.9, 23.4, 111.5, 24.3)
      ..cubicTo(110.2, 24.1, 108.9, 25, 108.7, 26.3)
      ..cubicTo(107.8, 26.6, 107.6, 28.5, 108.5, 28.5)
      ..close();
    canvas.drawPath(
      cloud,
      Paint()
        ..color = const Color(0xFFE2E8F0)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.3
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round,
    );
    canvas.drawLine(
      const Offset(108, 21.5),
      const Offset(118, 30.5),
      Paint()
        ..color = const Color(0xFFF8FAFC)
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round,
    );
  }

  void _paintErrorBadge(Canvas canvas) {
    canvas.drawCircle(
      const Offset(113, 26),
      8.5,
      Paint()..color = NukaTokens.roseAccent,
    );
    _paintCenteredGlyph(
      canvas,
      '!',
      const Offset(113, 26),
      11.5,
      FontWeight.w800,
      const Color(0xFFFFFFFF),
    );
  }

  void _paintSleepZzz(Canvas canvas) {
    final baseColor = isLightTheme
        ? NukaTokens.fxZzzLight
        : NukaTokens.fxZzzDark;
    _drawFloatingZ(canvas, 'z', const Offset(103, 30), 11, baseColor, 0.0);
    _drawFloatingZ(canvas, 'Z', const Offset(112, 19), 14, baseColor, 1.1);
  }

  void _drawFloatingZ(
    Canvas canvas,
    String text,
    Offset pos,
    double fontSize,
    Color baseColor,
    double offsetSec,
  ) {
    final p = reducedMotion ? 0.4 : _cycle(2.8, offsetSec);
    final opacity = p < 0.4
        ? _lerp(0.0, 0.95, p / 0.4)
        : _lerp(0.95, 0.0, (p - 0.4) / 0.6);
    final dx = _lerp(0.0, 6.0, p);
    final dy = _lerp(4.0, -10.0, p);
    final s = _lerp(0.8, 1.1, p);

    canvas.save();
    canvas.translate(pos.dx + dx, pos.dy + dy);
    canvas.scale(s, s);
    _paintCenteredGlyph(
      canvas,
      text,
      Offset.zero,
      fontSize,
      FontWeight.w700,
      baseColor.withValues(alpha: opacity),
    );
    canvas.restore();
  }

  void _paintPetHearts(Canvas canvas) {
    final baseColor = isLightTheme
        ? NukaTokens.fxPetLight
        : NukaTokens.fxPetDark;
    _drawFloatingHeart(canvas, const Offset(24, 31), 1.0, baseColor, 0.0);
    _drawFloatingHeart(canvas, const Offset(115, 26), 0.88, baseColor, 0.6);
  }

  void _drawFloatingHeart(
    Canvas canvas,
    Offset center,
    double sizeFactor,
    Color baseColor,
    double offsetSec,
  ) {
    final p = reducedMotion ? 0.45 : _cycle(1.5, offsetSec);
    final opacity = p < 0.45
        ? _lerp(0.0, 0.95, p / 0.45)
        : _lerp(0.95, 0.0, (p - 0.45) / 0.55);
    final dy = _lerp(4.0, -9.0, p);
    final s = _lerp(0.7, 1.15, p) * sizeFactor;

    canvas.save();
    canvas.translate(center.dx, center.dy + dy);
    canvas.scale(s, s);
    final heart = Path()
      ..moveTo(0, -1)
      ..cubicTo(0, -3.5, 3, -3.5, 3, -1)
      ..cubicTo(3, 1, 0, 3, 0, 3)
      ..cubicTo(0, 3, -3, 1, -3, -1)
      ..cubicTo(-3, -3.5, 0, -3.5, 0, -1)
      ..close();
    canvas.drawPath(
      heart,
      Paint()..color = baseColor.withValues(alpha: opacity),
    );
    canvas.restore();
  }

  void _paintShinySparkles(Canvas canvas) {
    final baseColor = isLightTheme
        ? NukaTokens.fxShinyLight
        : NukaTokens.fxShinyDark;
    _drawSparkle(canvas, const Offset(24, 32), 7.0, 2.0, baseColor, 0.0);
    _drawSparkle(canvas, const Offset(116, 26), 7.0, 2.0, baseColor, 0.35);
    _drawSparkle(canvas, const Offset(114, 104), 5.0, 1.5, baseColor, 0.65);
  }

  void _drawSparkle(
    Canvas canvas,
    Offset center,
    double outerR,
    double innerR,
    Color baseColor,
    double offsetSec,
  ) {
    final w = reducedMotion ? 1.0 : _wave01(1.1, offsetSec);
    final opacity = _lerp(0.25, 1.0, w);
    final s = _lerp(0.75, 1.2, w);
    final rot = _lerp(0.0, 18.0, w) * _degToRad;

    canvas.save();
    canvas.translate(center.dx, center.dy);
    canvas.rotate(rot);
    canvas.scale(s, s);
    final star = Path()
      ..moveTo(0, -outerR)
      ..lineTo(innerR, -innerR)
      ..lineTo(outerR, 0)
      ..lineTo(innerR, innerR)
      ..lineTo(0, outerR)
      ..lineTo(-innerR, innerR)
      ..lineTo(-outerR, 0)
      ..lineTo(-innerR, -innerR)
      ..close();
    canvas.drawPath(
      star,
      Paint()..color = baseColor.withValues(alpha: opacity),
    );
    canvas.restore();
  }

  void _paintCenteredGlyph(
    Canvas canvas,
    String text,
    Offset center,
    double fontSize,
    FontWeight weight,
    Color color,
  ) {
    final tp = TextPainter(
      text: TextSpan(
        text: text,
        style: TextStyle(
          color: color,
          fontSize: fontSize,
          fontWeight: weight,
          height: 1.0,
        ),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    tp.paint(
      canvas,
      Offset(center.dx - tp.width / 2.0, center.dy - tp.height / 2.0),
    );
    tp.dispose();
  }

  @override
  bool shouldRepaint(covariant NukaMascotPainter oldDelegate) {
    return oldDelegate.visualState != visualState ||
        oldDelegate.elapsedSeconds != elapsedSeconds ||
        oldDelegate.isLightTheme != isLightTheme ||
        oldDelegate.showBackground != showBackground ||
        oldDelegate.reducedMotion != reducedMotion;
  }
}
