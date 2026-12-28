import 'package:material_ui/material_ui.dart';

import 'nuka_tokens.dart';

/// Builds Nuka Design System v3.0 (Paleta A "Hielo") Material 3 themes.
/// Light theme (`NukaTokens.lightBg`) is the default; dark theme is secondary.
///
/// Accessibility guarantees (EAA Dir. 2019/882, EN 301 549, WCAG 2.2 AA/AAA):
/// - `ColorScheme.outline` uses `lightControlBorder` / `darkControlBorder` (>= 3:1 SC 1.4.11).
/// - Keyboard focus indicators meet WCAG 2.2 SC 2.4.11 / 2.4.13 (>= 2 px solid ring, >= 3:1).
/// - Minimum interactive touch/pointer targets enforce >= 48x48 dp (SC 2.5.8).
/// - Dedicated `highContrastLight()` and `highContrastDark()` themes support OS forced contrast.
abstract final class NukaTheme {
  static ThemeData light() {
    const colorScheme = ColorScheme(
      brightness: Brightness.light,
      primary: NukaTokens.lightPrimary,
      onPrimary: NukaTokens.lightPrimaryFg,
      primaryContainer: NukaTokens.lightUserBubbleBg,
      onPrimaryContainer: NukaTokens.lightUserBubbleFg,
      secondary: NukaTokens.lightWarmAccent,
      onSecondary: NukaTokens.lightPrimaryFg,
      error: NukaTokens.lightDangerFg,
      onError: NukaTokens.lightPrimaryFg,
      errorContainer: NukaTokens.lightDangerBg,
      onErrorContainer: NukaTokens.lightDangerFg,
      surface: NukaTokens.lightBg,
      onSurface: NukaTokens.lightFg,
      surfaceContainerLowest: NukaTokens.lightCardSolid,
      surfaceContainerLow: NukaTokens.lightBgElevated,
      surfaceContainer: NukaTokens.lightSurface,
      surfaceContainerHigh: NukaTokens.lightSurface2,
      onSurfaceVariant: NukaTokens.lightFgSecondary,
      outline: NukaTokens.lightControlBorder,
      outlineVariant: NukaTokens.lightBorder,
    );

    return _buildTheme(
      colorScheme: colorScheme,
      scaffoldBackgroundColor: NukaTokens.lightBg,
      cardColor: NukaTokens.lightCardSolid,
      navBackgroundColor: NukaTokens.lightBgElevated,
      navIndicatorColor: NukaTokens.lightUserBubbleBg,
      mutedColor: NukaTokens.lightMuted,
      dividerColor: NukaTokens.lightBorder,
      focusRingColor: NukaTokens.lightPrimaryHover,
      highContrast: false,
    );
  }

  static ThemeData dark() {
    const colorScheme = ColorScheme(
      brightness: Brightness.dark,
      primary: NukaTokens.darkPrimary,
      onPrimary: NukaTokens.darkPrimaryFg,
      primaryContainer: NukaTokens.darkUserBubbleBg,
      onPrimaryContainer: NukaTokens.darkUserBubbleFg,
      secondary: NukaTokens.darkWarmAccent,
      onSecondary: NukaTokens.darkPrimaryFg,
      error: NukaTokens.darkDangerFg,
      onError: NukaTokens.darkPrimaryFg,
      errorContainer: NukaTokens.darkDangerBg,
      onErrorContainer: NukaTokens.darkDangerFg,
      surface: NukaTokens.darkBg,
      onSurface: NukaTokens.darkFg,
      surfaceContainerLowest: NukaTokens.darkCardSolid,
      surfaceContainerLow: NukaTokens.darkBgElevated,
      surfaceContainer: NukaTokens.darkSurface,
      surfaceContainerHigh: NukaTokens.darkSurface2,
      onSurfaceVariant: NukaTokens.darkFgSecondary,
      outline: NukaTokens.darkControlBorder,
      outlineVariant: NukaTokens.darkBorder,
    );

    return _buildTheme(
      colorScheme: colorScheme,
      scaffoldBackgroundColor: NukaTokens.darkBg,
      cardColor: NukaTokens.darkCardSolid,
      navBackgroundColor: NukaTokens.darkBgElevated,
      navIndicatorColor: NukaTokens.darkUserBubbleBg,
      mutedColor: NukaTokens.darkMuted,
      dividerColor: NukaTokens.darkBorder,
      focusRingColor: NukaTokens.darkPrimaryHover,
      highContrast: false,
    );
  }

  /// High-contrast Light theme for OS forced/increased contrast accessibility mode.
  static ThemeData highContrastLight() {
    const colorScheme = ColorScheme(
      brightness: Brightness.light,
      primary: NukaTokens.lightPrimaryHover,
      onPrimary: NukaTokens.lightPrimaryFg,
      primaryContainer: NukaTokens.lightUserBubbleBg,
      onPrimaryContainer: NukaTokens.lightUserBubbleFg,
      secondary: NukaTokens.lightWarmAccent,
      onSecondary: NukaTokens.lightPrimaryFg,
      error: NukaTokens.lightDangerFg,
      onError: NukaTokens.lightPrimaryFg,
      errorContainer: NukaTokens.lightDangerBg,
      onErrorContainer: NukaTokens.lightDangerFg,
      surface: NukaTokens.lightBg,
      onSurface: NukaTokens.lightFg,
      surfaceContainerLowest: NukaTokens.lightCardSolid,
      surfaceContainerLow: NukaTokens.lightBgElevated,
      surfaceContainer: NukaTokens.lightSurface,
      surfaceContainerHigh: NukaTokens.lightSurface2,
      onSurfaceVariant: NukaTokens.lightFg,
      outline: NukaTokens.lightFg,
      outlineVariant: NukaTokens.lightControlBorder,
    );

    return _buildTheme(
      colorScheme: colorScheme,
      scaffoldBackgroundColor: NukaTokens.lightBg,
      cardColor: NukaTokens.lightCardSolid,
      navBackgroundColor: NukaTokens.lightBgElevated,
      navIndicatorColor: NukaTokens.lightUserBubbleBg,
      mutedColor: NukaTokens.lightFgSecondary,
      dividerColor: NukaTokens.lightControlBorder,
      focusRingColor: NukaTokens.lightFg,
      highContrast: true,
    );
  }

  /// High-contrast Dark theme for OS forced/increased contrast accessibility mode.
  static ThemeData highContrastDark() {
    const colorScheme = ColorScheme(
      brightness: Brightness.dark,
      primary: NukaTokens.darkPrimaryHover,
      onPrimary: NukaTokens.darkPrimaryFg,
      primaryContainer: NukaTokens.darkUserBubbleBg,
      onPrimaryContainer: NukaTokens.darkUserBubbleFg,
      secondary: NukaTokens.darkWarmAccent,
      onSecondary: NukaTokens.darkPrimaryFg,
      error: NukaTokens.darkDangerFg,
      onError: NukaTokens.darkPrimaryFg,
      errorContainer: NukaTokens.darkDangerBg,
      onErrorContainer: NukaTokens.darkDangerFg,
      surface: NukaTokens.darkBg,
      onSurface: NukaTokens.darkFg,
      surfaceContainerLowest: NukaTokens.darkCardSolid,
      surfaceContainerLow: NukaTokens.darkBgElevated,
      surfaceContainer: NukaTokens.darkSurface,
      surfaceContainerHigh: NukaTokens.darkSurface2,
      onSurfaceVariant: NukaTokens.darkFg,
      outline: NukaTokens.darkFg,
      outlineVariant: NukaTokens.darkControlBorder,
    );

    return _buildTheme(
      colorScheme: colorScheme,
      scaffoldBackgroundColor: NukaTokens.darkBg,
      cardColor: NukaTokens.darkCardSolid,
      navBackgroundColor: NukaTokens.darkBgElevated,
      navIndicatorColor: NukaTokens.darkUserBubbleBg,
      mutedColor: NukaTokens.darkFgSecondary,
      dividerColor: NukaTokens.darkControlBorder,
      focusRingColor: NukaTokens.darkFg,
      highContrast: true,
    );
  }

  static ThemeData _buildTheme({
    required ColorScheme colorScheme,
    required Color scaffoldBackgroundColor,
    required Color cardColor,
    required Color navBackgroundColor,
    required Color navIndicatorColor,
    required Color mutedColor,
    required Color dividerColor,
    required Color focusRingColor,
    required bool highContrast,
  }) {
    final baseTextTheme = colorScheme.brightness == Brightness.light
        ? Typography.material2021().black
        : Typography.material2021().white;

    final focusRingWidth = highContrast ? 3.0 : 2.0;

    WidgetStateProperty<BorderSide?> focusAwareSide({
      BorderSide? resting,
    }) {
      return WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.focused)) {
          return BorderSide(color: focusRingColor, width: focusRingWidth);
        }
        return resting;
      });
    }

    return ThemeData(
      useMaterial3: true,
      brightness: colorScheme.brightness,
      colorScheme: colorScheme,
      scaffoldBackgroundColor: scaffoldBackgroundColor,
      fontFamily: NukaTokens.fontSans,
      dividerColor: dividerColor,
      focusColor: focusRingColor.withValues(alpha: 0.16),
      hoverColor: colorScheme.primary.withValues(alpha: 0.08),
      materialTapTargetSize: MaterialTapTargetSize.padded,
      textTheme: baseTextTheme.apply(
        fontFamily: NukaTokens.fontSans,
        bodyColor: colorScheme.onSurface,
        displayColor: colorScheme.onSurface,
      ).copyWith(
        bodySmall: baseTextTheme.bodySmall?.copyWith(
          fontFamily: NukaTokens.fontSans,
          color: mutedColor,
        ),
        labelMedium: baseTextTheme.labelMedium?.copyWith(
          fontFamily: NukaTokens.fontSans,
          color: colorScheme.onSurfaceVariant,
        ),
      ),
      appBarTheme: AppBarTheme(
        backgroundColor: scaffoldBackgroundColor,
        foregroundColor: colorScheme.onSurface,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
      ),
      cardTheme: CardThemeData(
        color: cardColor,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(NukaTokens.rMd),
          side: BorderSide(
            color: highContrast ? colorScheme.outline : dividerColor,
            width: highContrast ? 1.5 : 1.0,
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: ButtonStyle(
          minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
          side: focusAwareSide(
            resting: BorderSide(color: colorScheme.outline, width: 1.5),
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: ButtonStyle(
          minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
          side: focusAwareSide(),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: ButtonStyle(
          minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
          side: focusAwareSide(),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(NukaTokens.rSm),
          borderSide: BorderSide(color: colorScheme.outline, width: 1.5),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(NukaTokens.rSm),
          borderSide: BorderSide(color: focusRingColor, width: focusRingWidth),
        ),
        errorBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(NukaTokens.rSm),
          borderSide: BorderSide(color: colorScheme.error, width: 1.5),
        ),
        focusedErrorBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(NukaTokens.rSm),
          borderSide: BorderSide(color: colorScheme.error, width: focusRingWidth),
        ),
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: navBackgroundColor,
        indicatorColor: navIndicatorColor,
        elevation: 0,
        labelBehavior: NavigationDestinationLabelBehavior.alwaysShow,
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            color: selected ? colorScheme.primary : mutedColor,
          );
        }),
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            fontFamily: NukaTokens.fontSans,
            fontSize: 12,
            fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
            color: selected ? colorScheme.primary : mutedColor,
          );
        }),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: navBackgroundColor,
        indicatorColor: navIndicatorColor,
        labelType: NavigationRailLabelType.all,
        selectedIconTheme: IconThemeData(color: colorScheme.primary),
        unselectedIconTheme: IconThemeData(color: mutedColor),
        selectedLabelTextStyle: TextStyle(
          fontFamily: NukaTokens.fontSans,
          fontSize: 12,
          fontWeight: FontWeight.w600,
          color: colorScheme.primary,
        ),
        unselectedLabelTextStyle: TextStyle(
          fontFamily: NukaTokens.fontSans,
          fontSize: 12,
          fontWeight: FontWeight.w500,
          color: mutedColor,
        ),
      ),
      navigationDrawerTheme: NavigationDrawerThemeData(
        backgroundColor: navBackgroundColor,
        indicatorColor: navIndicatorColor,
      ),
      scrollbarTheme: const ScrollbarThemeData(
        thumbVisibility: WidgetStatePropertyAll(true),
      ),
    );
  }
}
