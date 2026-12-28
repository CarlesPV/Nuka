// Nuka Design Tokens (v3.0.0 - Paleta A "Hielo", Light Default)
// Fuente de verdad sincronizada 1:1 con assets/branding_v3/tokens.json (Spec v5.4.0)
// Activos de marca y diseño: All Rights Reserved (ver LICENSE y NOTICE)
import 'package:material_ui/material_ui.dart';

abstract final class NukaTokens {
  static const String designSystemVersion = '3.0.0';
  static const String specVersion = '5.4.0';
  static const String paletteName = 'Paleta A (Hielo)';

  // Typography (OFL local bundled, 0 runtime font fetch)
  static const String fontSans = 'Plus Jakarta Sans';
  static const String fontDisplay = 'Plus Jakarta Sans';
  static const String fontMono = 'JetBrains Mono';

  // Radius
  static const double rXs = 8;
  static const double rSm = 12;
  static const double rMd = 16;
  static const double rLg = 20;
  static const double rXl = 26;
  static const double rSquircle = 30;
  static const double rPill = 999;

  // Spacing scale [4, 8, 12, 16, 20, 24, 32, 40]
  static const List<double> spacing = [4, 8, 12, 16, 20, 24, 32, 40];
  static const double s4 = 4;
  static const double s8 = 8;
  static const double s12 = 12;
  static const double s16 = 16;
  static const double s20 = 20;
  static const double s24 = 24;
  static const double s32 = 32;
  static const double s40 = 40;

  // Light theme (default)
  static const Color lightBg = Color(0xFFF3EEE7);
  static const Color lightBgElevated = Color(0xFFF8F4EE);
  static const Color lightSurface = Color(0xFFECE5DC);
  static const Color lightSurface2 = Color(0xFFE3DAD0);
  static const Color lightCardSolid = Color(0xFFFCFAF7);
  static const Color lightBorder = Color.fromRGBO(38, 30, 26, 0.09);
  static const Color lightBorderStrong = Color.fromRGBO(38, 30, 26, 0.16);
  static const Color lightControlBorder = Color(0xFF7D7067);
  static const Color lightFg = Color(0xFF231C18);
  static const Color lightFgSecondary = Color(0xFF4C4039);
  static const Color lightMuted = Color(0xFF584D46);
  static const Color lightPrimary = Color(0xFF075985);
  static const Color lightPrimaryHover = Color(0xFF0C4A6E);
  static const Color lightPrimaryFg = Color(0xFFFFFFFF);
  static const Color lightUserBubbleBg = Color(0xFFDFF0FA);
  static const Color lightUserBubbleFg = Color(0xFF132C3B);
  static const Color lightWarmAccent = Color(0xFF6D4532);
  static const Color lightWarnBg = Color(0xFFFEF6E4);
  static const Color lightWarnFg = Color(0xFF78350F);
  static const Color lightDangerBg = Color(0xFFFFF1F2);
  static const Color lightDangerFg = Color(0xFF9F1239);
  static const Color lightOkBg = Color(0xFFECFDF5);
  static const Color lightOkFg = Color(0xFF065F46);

  // Dark theme (secondary)
  static const Color darkBg = Color(0xFF0F1415);
  static const Color darkBgElevated = Color(0xFF141A1C);
  static const Color darkSurface = Color(0xFF1B2325);
  static const Color darkSurface2 = Color(0xFF222C2F);
  static const Color darkCardSolid = Color(0xFF171E20);
  static const Color darkBorder = Color.fromRGBO(245, 242, 237, 0.08);
  static const Color darkBorderStrong = Color.fromRGBO(245, 242, 237, 0.15);
  static const Color darkControlBorder = Color(0xFF6E7B7D);
  static const Color darkFg = Color(0xFFF5F2ED);
  static const Color darkFgSecondary = Color(0xFFD4CEC6);
  static const Color darkMuted = Color(0xFFACBABD);
  static const Color darkPrimary = Color(0xFF38BDF8);
  static const Color darkPrimaryHover = Color(0xFF5CCBFF);
  static const Color darkPrimaryFg = Color(0xFF081216);
  static const Color darkUserBubbleBg = Color(0xFF153546);
  static const Color darkUserBubbleFg = Color(0xFFEAF6FD);
  static const Color darkWarmAccent = Color(0xFFCE9D82);
  static const Color darkWarnBg = Color.fromRGBO(245, 158, 11, 0.12);
  static const Color darkWarnFg = Color(0xFFFCD34D);
  static const Color darkDangerBg = Color.fromRGBO(225, 29, 72, 0.13);
  static const Color darkDangerFg = Color(0xFFFDA4AF);
  static const Color darkOkBg = Color.fromRGBO(16, 185, 129, 0.12);
  static const Color darkOkFg = Color(0xFF6EE7B7);

  // Semantic WCAG AA text foreground aliases (Light theme)
  static const Color amber = lightWarnFg;
  static const Color rose = lightDangerFg;
  static const Color emerald = lightOkFg;

  // Semantic badge/accent fills synchronized 1:1 with tokens.json semanticAccents & CSS
  static const Color amberAccent = Color(0xFFF59E0B);
  static const Color roseAccent = Color(0xFFE11D48);
  static const Color emeraldAccent = Color(0xFF10B981);

  // Mascot FX colors - WCAG >= 3:1 verified on light (#F3EEE7 / #F5F0E9 / #E5DDD2) and dark (#0F1415 / #1E2729 / #111618)
  static const Color fxListenLight = Color(0xFF0369A1);
  static const Color fxThink1Light = Color(0xFF64748B);
  static const Color fxThink2Light = Color(0xFF556578);
  static const Color fxThink3Light = Color(0xFF475569);
  static const Color fxZzzLight = Color(0xFF556578);
  static const Color fxPetLight = Color(0xFFE11D48);
  static const Color fxShinyLight = Color(0xFFB45309);

  static const Color fxListenDark = Color(0xFF7DD3FC);
  static const Color fxThink1Dark = Color(0xFF94A3B8);
  static const Color fxThink2Dark = Color(0xFFCBD5E1);
  static const Color fxThink3Dark = Color(0xFFE2E8F0);
  static const Color fxZzzDark = Color(0xFF94A3B8);
  static const Color fxPetDark = Color(0xFFFB7185);
  static const Color fxShinyDark = Color(0xFFFBBF24);
}
