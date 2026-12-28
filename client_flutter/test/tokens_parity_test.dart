import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/core/theme/nuka_tokens.dart';

const Map<String, String> _mascotFxKeyMap = {
  'listenArcs': 'fxListen',
  'thinkB1': 'fxThink1',
  'thinkB2': 'fxThink2',
  'thinkCloud': 'fxThink3',
  'sleepZzz': 'fxZzz',
  'petHearts': 'fxPet',
  'shinySparkles': 'fxShiny',
};

const Map<String, String> _expectedAliases = {
  'amber': 'lightWarnFg',
  'rose': 'lightDangerFg',
  'emerald': 'lightOkFg',
};

String _capFirst(String input) =>
    input.isEmpty ? input : '${input[0].toUpperCase()}${input.substring(1)}';

String _normalizeRgba(num r, num g, num b, num a) {
  final aStr = a.toDouble().toStringAsFixed(4)
      .replaceAll(RegExp(r'0+$'), '')
      .replaceAll(RegExp(r'\.$'), '');
  return 'rgba(${r.toInt()},${g.toInt()},${b.toInt()},${aStr.isEmpty ? "0" : aStr})';
}

String _normalizeJsonColor(String raw) {
  final s = raw.trim();
  if (s.startsWith('#') && s.length == 7) {
    return s.toUpperCase();
  }
  final rgbaMatch = RegExp(
    r'^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\)$',
    caseSensitive: false,
  ).firstMatch(s);
  if (rgbaMatch != null) {
    return _normalizeRgba(
      int.parse(rgbaMatch.group(1)!),
      int.parse(rgbaMatch.group(2)!),
      int.parse(rgbaMatch.group(3)!),
      double.parse(rgbaMatch.group(4)!),
    );
  }
  throw FormatException('Unsupported color format in tokens.json: $raw');
}

Color _parseHexColor(String hex) {
  final clean = hex.replaceFirst('#', '');
  return Color(int.parse('FF$clean', radix: 16));
}

double _relativeLuminance(Color color) {
  double linearize(double channel) {
    return channel <= 0.04045
        ? channel / 12.92
        : math.pow((channel + 0.055) / 1.055, 2.4).toDouble();
  }

  return 0.2126 * linearize(color.r) +
      0.7152 * linearize(color.g) +
      0.0722 * linearize(color.b);
}

double _contrastRatio(Color fg, Color bg) {
  final l1 = _relativeLuminance(fg);
  final l2 = _relativeLuminance(bg);
  final hi = math.max(l1, l2);
  final lo = math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

void main() {
  late Map<String, dynamic> tokens;
  late String dartSource;
  late String canonicalDartSource;

  setUpAll(() {
    tokens = jsonDecode(
      File('../assets/branding_v3/tokens.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    dartSource = File('lib/core/theme/nuka_tokens.dart').readAsStringSync();
    canonicalDartSource =
        File('../assets/branding_v3/nuka_tokens.dart').readAsStringSync();
  });

  test('lib/core/theme/nuka_tokens.dart is exact 1:1 copy of assets/branding_v3/nuka_tokens.dart', () {
    expect(dartSource.replaceAll('\r\n', '\n'), equals(canonicalDartSource.replaceAll('\r\n', '\n')));
  });

  test('metadata and scale tokens match tokens.json', () {
    expect(NukaTokens.designSystemVersion, equals(tokens['designSystemVersion']));
    expect(NukaTokens.specVersion, equals(tokens['specVersion']));
    expect(NukaTokens.paletteName, equals(tokens['paletteName']));

    final radius = tokens['radius'] as Map<String, dynamic>;
    expect(NukaTokens.rXs, equals((radius['xs'] as num).toDouble()));
    expect(NukaTokens.rSm, equals((radius['sm'] as num).toDouble()));
    expect(NukaTokens.rMd, equals((radius['md'] as num).toDouble()));
    expect(NukaTokens.rLg, equals((radius['lg'] as num).toDouble()));
    expect(NukaTokens.rXl, equals((radius['xl'] as num).toDouble()));
    expect(NukaTokens.rSquircle, equals((radius['squircle'] as num).toDouble()));
    expect(NukaTokens.rPill, equals((radius['pill'] as num).toDouble()));

    final spacing = (tokens['spacing'] as List<dynamic>)
        .map((e) => (e as num).toDouble())
        .toList();
    expect(NukaTokens.spacing, equals(spacing));
  });

  test('every color constant has bidirectional 1:1 parity with tokens.json', () {
    final expectedColors = <String, String>{};
    final semanticAccents = tokens['semanticAccents'] as Map<String, dynamic>;
    for (final entry in semanticAccents.entries) {
      expectedColors['${entry.key}Accent'] =
          _normalizeJsonColor(entry.value as String);
    }

    final themes = tokens['themes'] as Map<String, dynamic>;
    for (final themeName in const ['light', 'dark']) {
      final theme = themes[themeName] as Map<String, dynamic>;
      for (final entry in theme.entries) {
        if (entry.key == 'mascotFx') {
          final fxMap = entry.value as Map<String, dynamic>;
          final suffix = _capFirst(themeName);
          for (final fxEntry in fxMap.entries) {
            final dartPrefix = _mascotFxKeyMap[fxEntry.key];
            expect(dartPrefix, isNotNull, reason: 'Unmapped mascotFx: $themeName.${fxEntry.key}');
            expectedColors['$dartPrefix$suffix'] =
                _normalizeJsonColor(fxEntry.value as String);
          }
        } else {
          expectedColors['$themeName${_capFirst(entry.key)}'] =
              _normalizeJsonColor(entry.value as String);
        }
      }
    }

    final dartColors = <String, String>{};
    final dartAliases = <String, String>{};

    final hexRe = RegExp(
      r'static\s+const\s+Color\s+(\w+)\s*=\s*Color\(0x([0-9A-Fa-f]{8})\);',
    );
    final rgboRe = RegExp(
      r'static\s+const\s+Color\s+(\w+)\s*=\s*Color\.fromRGBO\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\);',
    );
    final aliasRe = RegExp(
      r'static\s+const\s+Color\s+(\w+)\s*=\s*(\w+)\s*;',
    );

    for (final m in hexRe.allMatches(dartSource)) {
      dartColors[m.group(1)!] = '#${m.group(2)!.substring(2).toUpperCase()}';
    }
    for (final m in rgboRe.allMatches(dartSource)) {
      dartColors[m.group(1)!] = _normalizeRgba(
        int.parse(m.group(2)!),
        int.parse(m.group(3)!),
        int.parse(m.group(4)!),
        double.parse(m.group(5)!),
      );
    }
    for (final m in aliasRe.allMatches(dartSource)) {
      dartAliases[m.group(1)!] = m.group(2)!;
    }

    expect(dartColors, equals(expectedColors));
    expect(dartAliases, equals(_expectedAliases));
  });

  test('WCAG 2.2 AA/AAA contrast >= 4.5:1 across all surfaces and >= 3.0:1 controlBorder (SC 1.4.11)', () {
    const lightSurfaces = <(String, Color)>[
      ('bg', NukaTokens.lightBg),
      ('bgElevated', NukaTokens.lightBgElevated),
      ('surface', NukaTokens.lightSurface),
      ('surface2', NukaTokens.lightSurface2),
      ('cardSolid', NukaTokens.lightCardSolid),
    ];
    const darkSurfaces = <(String, Color)>[
      ('bg', NukaTokens.darkBg),
      ('bgElevated', NukaTokens.darkBgElevated),
      ('surface', NukaTokens.darkSurface),
      ('surface2', NukaTokens.darkSurface2),
      ('cardSolid', NukaTokens.darkCardSolid),
    ];

    final checks = <(String, Color, Color)>[
      for (final (name, bg) in lightSurfaces) ...[
        ('light fg/$name', NukaTokens.lightFg, bg),
        ('light fgSecondary/$name', NukaTokens.lightFgSecondary, bg),
        ('light muted/$name', NukaTokens.lightMuted, bg),
        ('light primary/$name', NukaTokens.lightPrimary, bg),
        ('light warmAccent/$name', NukaTokens.lightWarmAccent, bg),
      ],
      ('light primaryFg/primary', NukaTokens.lightPrimaryFg, NukaTokens.lightPrimary),
      ('light primaryFg/primaryHover', NukaTokens.lightPrimaryFg, NukaTokens.lightPrimaryHover),
      ('light primary/userBubbleBg', NukaTokens.lightPrimary, NukaTokens.lightUserBubbleBg),
      ('light userBubbleFg/Bg', NukaTokens.lightUserBubbleFg, NukaTokens.lightUserBubbleBg),
      ('light warnFg/warnBg', NukaTokens.lightWarnFg, NukaTokens.lightWarnBg),
      ('light dangerFg/dangerBg', NukaTokens.lightDangerFg, NukaTokens.lightDangerBg),
      ('light okFg/okBg', NukaTokens.lightOkFg, NukaTokens.lightOkBg),
      for (final (name, bg) in darkSurfaces) ...[
        ('dark fg/$name', NukaTokens.darkFg, bg),
        ('dark fgSecondary/$name', NukaTokens.darkFgSecondary, bg),
        ('dark muted/$name', NukaTokens.darkMuted, bg),
        ('dark primary/$name', NukaTokens.darkPrimary, bg),
        ('dark warmAccent/$name', NukaTokens.darkWarmAccent, bg),
      ],
      ('dark primaryFg/primary', NukaTokens.darkPrimaryFg, NukaTokens.darkPrimary),
      ('dark primaryFg/primaryHover', NukaTokens.darkPrimaryFg, NukaTokens.darkPrimaryHover),
      ('dark primary/userBubbleBg', NukaTokens.darkPrimary, NukaTokens.darkUserBubbleBg),
      ('dark userBubbleFg/Bg', NukaTokens.darkUserBubbleFg, NukaTokens.darkUserBubbleBg),
    ];

    for (final (label, fg, bg) in checks) {
      final ratio = _contrastRatio(fg, bg);
      expect(
        ratio,
        greaterThanOrEqualTo(4.5),
        reason: '$label contrast ${ratio.toStringAsFixed(2)}:1 < 4.5:1',
      );
    }

    for (final (name, bg) in lightSurfaces) {
      final ratio = _contrastRatio(NukaTokens.lightControlBorder, bg);
      expect(
        ratio,
        greaterThanOrEqualTo(3.0),
        reason: 'light controlBorder/$name contrast ${ratio.toStringAsFixed(2)}:1 < 3.0:1',
      );
    }
    for (final (name, bg) in darkSurfaces) {
      final ratio = _contrastRatio(NukaTokens.darkControlBorder, bg);
      expect(
        ratio,
        greaterThanOrEqualTo(3.0),
        reason: 'dark controlBorder/$name contrast ${ratio.toStringAsFixed(2)}:1 < 3.0:1',
      );
    }
  });

  test('WCAG 2.1 >= 3.0:1 for all mascot fx_* colors on light and dark canvases', () {
    final themes = tokens['themes'] as Map<String, dynamic>;
    final lightFx = (themes['light'] as Map<String, dynamic>)['mascotFx']
        as Map<String, dynamic>;
    final darkFx = (themes['dark'] as Map<String, dynamic>)['mascotFx']
        as Map<String, dynamic>;

    for (final bgHex in const ['#F3EEE7', '#F5F0E9', '#E5DDD2']) {
      final bg = _parseHexColor(bgHex);
      for (final entry in lightFx.entries) {
        final fg = _parseHexColor(entry.value as String);
        final ratio = _contrastRatio(fg, bg);
        expect(
          ratio,
          greaterThanOrEqualTo(3.0),
          reason:
              'light.${entry.key} on $bgHex contrast ${ratio.toStringAsFixed(2)}:1 < 3.0:1',
        );
      }
    }

    for (final bgHex in const ['#0F1415', '#1E2729', '#111618']) {
      final bg = _parseHexColor(bgHex);
      for (final entry in darkFx.entries) {
        final fg = _parseHexColor(entry.value as String);
        final ratio = _contrastRatio(fg, bg);
        expect(
          ratio,
          greaterThanOrEqualTo(3.0),
          reason:
              'dark.${entry.key} on $bgHex contrast ${ratio.toStringAsFixed(2)}:1 < 3.0:1',
        );
      }
    }
  });
}
