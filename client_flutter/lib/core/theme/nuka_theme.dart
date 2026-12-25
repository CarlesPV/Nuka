import 'package:flutter/material.dart';

import 'nuka_tokens.dart';

/// Builds Nuka Design System v3.0 (Paleta A "Hielo") Material 3 themes.
/// Light theme (`NukaTokens.lightBg`) is the default; dark theme is secondary.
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
      outline: NukaTokens.lightBorderStrong,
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
      outline: NukaTokens.darkBorderStrong,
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
  }) {
    final baseTextTheme = colorScheme.brightness == Brightness.light
        ? Typography.material2021().black
        : Typography.material2021().white;

    return ThemeData(
      useMaterial3: true,
      brightness: colorScheme.brightness,
      colorScheme: colorScheme,
      scaffoldBackgroundColor: scaffoldBackgroundColor,
      fontFamily: NukaTokens.fontSans,
      dividerColor: dividerColor,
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
          side: BorderSide(color: dividerColor),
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
    );
  }
}
