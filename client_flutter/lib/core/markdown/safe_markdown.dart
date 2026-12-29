// Safe Markdown AST parser and renderer with zero HTML execution.
// Enforces Barrier 1 hygiene on the client:
// - Strips 100% of <think>...</think> blocks (including obfuscated/unclosed).
// - Allows only https:, http:, and mailto: link schemes.
// - Renders all raw HTML verbatim as harmless escaped text.
import 'package:material_ui/material_ui.dart';
import 'package:nuka_client/core/theme/nuka_tokens.dart';

const int _maxThinkOpenTagScanBytes = 512;
const int _unclosedOpenTag = -2;
final RegExp _encodedCrlfPattern = RegExp(r'%0[ad]', caseSensitive: false);

int _foldAsciiAndFullwidth(int codeUnit) {
  if (codeUnit >= 0xFF01 && codeUnit <= 0xFF5E) {
    return codeUnit - 0xFEE0;
  }
  return codeUnit;
}

int _findTagStart(String input, int from) {
  final ascii = input.indexOf('<', from);
  final full = input.indexOf('\uFF1C', from);
  if (ascii == -1) {
    return full;
  }
  if (full == -1) {
    return ascii;
  }
  return ascii < full ? ascii : full;
}

bool _isInvisibleOrSpace(int codeUnit) {
  return codeUnit == 0x20 ||
      codeUnit == 0x09 ||
      codeUnit == 0x0A ||
      codeUnit == 0x0D ||
      codeUnit == 0x0C ||
      codeUnit == 0x0B ||
      codeUnit == 0x00A0 ||
      codeUnit == 0x00AD ||
      codeUnit == 0x034F ||
      codeUnit == 0x061C ||
      codeUnit == 0x180E ||
      (codeUnit >= 0x200B && codeUnit <= 0x200F) ||
      (codeUnit >= 0x202A && codeUnit <= 0x202E) ||
      (codeUnit >= 0x2060 && codeUnit <= 0x2064) ||
      (codeUnit >= 0x2066 && codeUnit <= 0x206F) ||
      codeUnit == 0xFEFF;
}

/// Checks if a `<think ...>` opening or `</think>` closing tag starts at
/// [start] (pointing to `'<'` or `'\uFF1C'`). Returns the index immediately
/// after `'>'`/`'\uFF1E'` if matched, `_unclosedOpenTag` when an opening
/// `<think` hits a valid boundary without closing `'>'` within 512 bytes,
/// or `-1` otherwise.
int _matchThinkTag(String input, int start, {required bool closing}) {
  final len = input.length;
  final limit = (start + _maxThinkOpenTagScanBytes) < len
      ? start + _maxThinkOpenTagScanBytes
      : len;
  var i = start + 1;

  while (i < limit && _isInvisibleOrSpace(input.codeUnitAt(i))) {
    i++;
  }
  if (closing) {
    if (i >= limit || _foldAsciiAndFullwidth(input.codeUnitAt(i)) != 0x2F) {
      return -1;
    }
    i++;
    while (i < limit && _isInvisibleOrSpace(input.codeUnitAt(i))) {
      i++;
    }
  }

  const target = 'think';
  var t = 0;
  while (t < target.length) {
    if (i >= limit) {
      return -1;
    }
    final cu = input.codeUnitAt(i);
    if (_isInvisibleOrSpace(cu)) {
      i++;
      continue;
    }
    final folded = _foldAsciiAndFullwidth(cu);
    final lower = (folded >= 0x41 && folded <= 0x5A) ? folded + 32 : folded;
    if (lower != target.codeUnitAt(t)) {
      return -1;
    }
    i++;
    t++;
  }

  // Must hit tag boundary (whitespace, invisible, '/', or '>').
  if (i >= limit) {
    return closing ? -1 : _unclosedOpenTag;
  }
  final rawBoundary = input.codeUnitAt(i);
  final boundary = _foldAsciiAndFullwidth(rawBoundary);
  if (boundary != 0x3E &&
      boundary != 0x2F &&
      !_isInvisibleOrSpace(rawBoundary)) {
    return -1;
  }

  if (closing) {
    while (i < limit && _isInvisibleOrSpace(input.codeUnitAt(i))) {
      i++;
    }
    if (i < limit && _foldAsciiAndFullwidth(input.codeUnitAt(i)) == 0x3E) {
      return i + 1;
    }
    return -1;
  }

  // Opening tag: scan up to 512 bytes for closing '>' (or fullwidth '＞').
  // Fail closed if no closing bracket is found.
  while (i < limit) {
    if (_foldAsciiAndFullwidth(input.codeUnitAt(i)) == 0x3E) {
      return i + 1;
    }
    i++;
  }
  return _unclosedOpenTag;
}

bool _isSelfClosingThinkTag(String input, int start, int end) {
  var prev = end - 2;
  while (prev > start && _isInvisibleOrSpace(input.codeUnitAt(prev))) {
    prev--;
  }
  return prev > start && _foldAsciiAndFullwidth(input.codeUnitAt(prev)) == 0x2F;
}

/// Strips `<think>...</think>` blocks case-insensitively, tolerating
/// invisible/zero-width characters, fullwidth ASCII obfuscation, nested tags,
/// and attributes up to 512 bytes.
/// Fail-closed: drops everything from an unclosed `<think>` tag to EOF.
String stripThinkingBlocks(String input) {
  if (input.isEmpty || (!input.contains('<') && !input.contains('\uFF1C'))) {
    return input;
  }
  final out = StringBuffer();
  var i = 0;
  final len = input.length;

  while (i < len) {
    final lt = _findTagStart(input, i);
    if (lt == -1) {
      out.write(input.substring(i));
      break;
    }
    out.write(input.substring(i, lt));

    final openEnd = _matchThinkTag(input, lt, closing: false);
    if (openEnd == _unclosedOpenTag) {
      // Fail-closed: unterminated <think opening tag drops everything to EOF.
      break;
    }
    if (openEnd == -1) {
      out.write(input[lt]);
      i = lt + 1;
      continue;
    }

    // Handle self-closing <think/>.
    if (_isSelfClosingThinkTag(input, lt, openEnd)) {
      i = openEnd;
      continue;
    }

    // Track nesting depth to strip nested <think>...</think> blocks cleanly.
    var depth = 1;
    var search = openEnd;
    while (search < len && depth > 0) {
      final nextLt = _findTagStart(input, search);
      if (nextLt == -1) {
        break;
      }
      final nestedOpen = _matchThinkTag(input, nextLt, closing: false);
      if (nestedOpen == _unclosedOpenTag) {
        // Fail-closed: unterminated nested opening tag.
        depth = 1;
        search = len;
        break;
      }
      if (nestedOpen != -1) {
        if (!_isSelfClosingThinkTag(input, nextLt, nestedOpen)) {
          depth++;
        }
        search = nestedOpen;
        continue;
      }
      final candidateClose = _matchThinkTag(input, nextLt, closing: true);
      if (candidateClose != -1) {
        depth--;
        search = candidateClose;
        continue;
      }
      search = nextLt + 1;
    }

    if (depth > 0) {
      // Fail-closed: unclosed <think> drops everything to EOF.
      break;
    }
    i = search;
  }

  return out.toString();
}

/// Validates markdown link targets. Permits strictly `https:`, `http:`, and
/// `mailto:` without control characters, C1/bidi overrides, whitespace,
/// backslashes, `//`, userInfo, or mailto injection parameters.
String? sanitizeMarkdownLinkUrl(String rawUrl) {
  final trimmed = rawUrl.trim();
  if (trimmed.isEmpty || trimmed.startsWith('//')) {
    return null;
  }
  for (var i = 0; i < trimmed.length; i++) {
    final cu = trimmed.codeUnitAt(i);
    if (cu <= 0x20 ||
        cu == 0x7F ||
        (cu >= 0x80 && cu <= 0x9F) ||
        cu == 0x5C ||
        (cu >= 0x202A && cu <= 0x202E) ||
        (cu >= 0x2066 && cu <= 0x2069)) {
      return null;
    }
  }
  final uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme) {
    return null;
  }
  final scheme = uri.scheme.toLowerCase();
  if (scheme == 'https' || scheme == 'http') {
    if (uri.host.isEmpty || uri.userInfo.isNotEmpty) {
      return null;
    }
    return uri.toString();
  }
  if (scheme == 'mailto') {
    if (uri.path.isEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        trimmed.contains(',') ||
        _encodedCrlfPattern.hasMatch(trimmed)) {
      return null;
    }
    return uri.toString();
  }
  return null;
}

sealed class SafeMdInline {
  const SafeMdInline();
}

final class SafeMdTextInline extends SafeMdInline {
  const SafeMdTextInline(this.text);
  final String text;
}

final class SafeMdBoldInline extends SafeMdInline {
  const SafeMdBoldInline(this.text);
  final String text;
}

final class SafeMdItalicInline extends SafeMdInline {
  const SafeMdItalicInline(this.text);
  final String text;
}

final class SafeMdCodeInline extends SafeMdInline {
  const SafeMdCodeInline(this.code);
  final String code;
}

final class SafeMdLinkInline extends SafeMdInline {
  const SafeMdLinkInline({required this.label, required this.safeUrl});
  final String label;
  final String safeUrl;
}

sealed class SafeMdBlock {
  const SafeMdBlock();
}

final class SafeMdHeadingBlock extends SafeMdBlock {
  const SafeMdHeadingBlock({required this.level, required this.inlines});
  final int level;
  final List<SafeMdInline> inlines;
}

final class SafeMdCodeBlock extends SafeMdBlock {
  const SafeMdCodeBlock({required this.language, required this.code});
  final String language;
  final String code;
}

final class SafeMdListItemBlock extends SafeMdBlock {
  const SafeMdListItemBlock({
    required this.ordered,
    required this.marker,
    required this.inlines,
  });
  final bool ordered;
  final String marker;
  final List<SafeMdInline> inlines;
}

final class SafeMdBlockquoteBlock extends SafeMdBlock {
  const SafeMdBlockquoteBlock({required this.inlines});
  final List<SafeMdInline> inlines;
}

final class SafeMdParagraphBlock extends SafeMdBlock {
  const SafeMdParagraphBlock({required this.inlines});
  final List<SafeMdInline> inlines;
}

final RegExp _orderedListPrefix = RegExp(r'^(\d+)\.\s+(.*)$');
final RegExp _headingPrefix = RegExp(r'^(#{1,6})\s+(.*)$');

List<SafeMdInline> _parseInlines(String text) {
  final out = <SafeMdInline>[];
  final plain = StringBuffer();
  var i = 0;
  final len = text.length;
  var noTick = false;
  var noDoubleStar = false;
  var noStar = false;
  var noBracket = false;
  var noParen = false;

  void flushPlain() {
    if (plain.isNotEmpty) {
      out.add(SafeMdTextInline(plain.toString()));
      plain.clear();
    }
  }

  while (i < len) {
    final ch = text[i];

    // Inline code: `...`
    if (ch == '`' && !noTick) {
      final end = text.indexOf('`', i + 1);
      if (end != -1) {
        flushPlain();
        out.add(SafeMdCodeInline(text.substring(i + 1, end)));
        i = end + 1;
        continue;
      }
      noTick = true;
    }

    // Bold: **...**
    if (ch == '*' && i + 1 < len && text[i + 1] == '*' && !noDoubleStar) {
      final end = text.indexOf('**', i + 2);
      if (end != -1 && end > i + 2) {
        flushPlain();
        out.add(SafeMdBoldInline(text.substring(i + 2, end)));
        i = end + 2;
        continue;
      }
      if (end == -1) {
        noDoubleStar = true;
      }
    }

    // Italic: *...*
    if (ch == '*' && !noStar) {
      final end = text.indexOf('*', i + 1);
      if (end != -1 && end > i + 1) {
        flushPlain();
        out.add(SafeMdItalicInline(text.substring(i + 1, end)));
        i = end + 1;
        continue;
      }
      if (end == -1) {
        noStar = true;
      }
    }

    // Link: [label](url)
    if (ch == '[' && !noBracket && !noParen) {
      final closeBracket = text.indexOf(']', i + 1);
      if (closeBracket == -1) {
        noBracket = true;
      } else if (closeBracket + 1 < len && text[closeBracket + 1] == '(') {
        final closeParen = text.indexOf(')', closeBracket + 2);
        if (closeParen == -1) {
          noParen = true;
        } else {
          final label = text.substring(i + 1, closeBracket);
          final rawUrl = text.substring(closeBracket + 2, closeParen);
          final safeUrl = sanitizeMarkdownLinkUrl(rawUrl);
          flushPlain();
          if (safeUrl != null) {
            out.add(SafeMdLinkInline(label: label, safeUrl: safeUrl));
          } else {
            // Drop dangerous URI completely and keep label as plain text.
            out.add(SafeMdTextInline(label));
          }
          i = closeParen + 1;
          continue;
        }
      }
    }

    plain.write(ch);
    i++;
  }

  flushPlain();
  return out;
}

/// Parses sanitized markdown into an immutable AST after stripping `<think>`
/// blocks. Raw HTML tags remain literal text.
List<SafeMdBlock> parseSafeMarkdown(String raw) {
  final cleaned = stripThinkingBlocks(raw);
  final lines = cleaned.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n');
  final blocks = <SafeMdBlock>[];
  final paragraphBuffer = <String>[];

  void flushParagraph() {
    if (paragraphBuffer.isNotEmpty) {
      blocks.add(
        SafeMdParagraphBlock(
          inlines: _parseInlines(paragraphBuffer.join('\n')),
        ),
      );
      paragraphBuffer.clear();
    }
  }

  var i = 0;
  while (i < lines.length) {
    final line = lines[i];
    final trimmed = line.trim();

    if (trimmed.isEmpty) {
      flushParagraph();
      i++;
      continue;
    }

    // Fenced code block.
    if (trimmed.startsWith('```')) {
      flushParagraph();
      final language = trimmed.substring(3).trim();
      final codeLines = <String>[];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.add(lines[i]);
        i++;
      }
      if (i < lines.length) {
        i++;
      }
      blocks.add(
        SafeMdCodeBlock(language: language, code: codeLines.join('\n')),
      );
      continue;
    }

    // Heading.
    final headingMatch = _headingPrefix.firstMatch(trimmed);
    if (headingMatch != null) {
      flushParagraph();
      blocks.add(
        SafeMdHeadingBlock(
          level: headingMatch.group(1)!.length,
          inlines: _parseInlines(headingMatch.group(2)!),
        ),
      );
      i++;
      continue;
    }

    // Blockquote.
    if (trimmed.startsWith('>')) {
      flushParagraph();
      final content = trimmed.substring(1).trimLeft();
      blocks.add(SafeMdBlockquoteBlock(inlines: _parseInlines(content)));
      i++;
      continue;
    }

    // Unordered list item.
    if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      flushParagraph();
      blocks.add(
        SafeMdListItemBlock(
          ordered: false,
          marker: '-',
          inlines: _parseInlines(trimmed.substring(2)),
        ),
      );
      i++;
      continue;
    }

    // Ordered list item.
    final orderedMatch = _orderedListPrefix.firstMatch(trimmed);
    if (orderedMatch != null) {
      flushParagraph();
      blocks.add(
        SafeMdListItemBlock(
          ordered: true,
          marker: '${orderedMatch.group(1)!}.',
          inlines: _parseInlines(orderedMatch.group(2)!),
        ),
      );
      i++;
      continue;
    }

    paragraphBuffer.add(line);
    i++;
  }

  flushParagraph();
  return blocks;
}

/// Renders safe parsed markdown with zero HTML execution and strict link
/// scheme allowlisting.
class SafeMarkdownView extends StatelessWidget {
  const SafeMarkdownView({
    super.key,
    required this.source,
    this.onLinkTap,
    this.baseStyle,
  });

  final String source;
  final void Function(String safeUrl)? onLinkTap;
  final TextStyle? baseStyle;

  @override
  Widget build(BuildContext context) {
    final blocks = parseSafeMarkdown(source);
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final bodyStyle = baseStyle ??
        theme.textTheme.bodyMedium?.copyWith(color: scheme.onSurface) ??
        TextStyle(color: scheme.onSurface, fontSize: 15);

    if (blocks.isEmpty) {
      return const SizedBox.shrink();
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        for (var idx = 0; idx < blocks.length; idx++) ...[
          if (idx > 0) const SizedBox(height: NukaTokens.s8),
          _buildBlock(context, blocks[idx], bodyStyle),
        ],
      ],
    );
  }

  Widget _buildBlock(
    BuildContext context,
    SafeMdBlock block,
    TextStyle bodyStyle,
  ) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return switch (block) {
      SafeMdHeadingBlock(:final level, :final inlines) => Text.rich(
          TextSpan(
            style: bodyStyle.copyWith(
              fontWeight: FontWeight.w700,
              fontSize: switch (level) {
                1 => (bodyStyle.fontSize ?? 15) + 6,
                2 => (bodyStyle.fontSize ?? 15) + 4,
                3 => (bodyStyle.fontSize ?? 15) + 2,
                _ => (bodyStyle.fontSize ?? 15) + 1,
              },
            ),
            children: _buildInlineSpans(context, inlines, bodyStyle),
          ),
        ),
      SafeMdCodeBlock(:final language, :final code) => Container(
          width: double.infinity,
          padding: const EdgeInsets.all(NukaTokens.s12),
          decoration: BoxDecoration(
            color: scheme.surfaceContainerHighest,
            borderRadius: BorderRadius.circular(NukaTokens.rSm),
            border: Border.all(color: scheme.outlineVariant),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              if (language.isNotEmpty) ...[
                Text(
                  language,
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                    fontFamily: NukaTokens.fontMono,
                  ),
                ),
                const SizedBox(height: NukaTokens.s4),
              ],
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: SelectableText(
                  code,
                  style: bodyStyle.copyWith(
                    fontFamily: NukaTokens.fontMono,
                    fontSize: (bodyStyle.fontSize ?? 15) - 1,
                    color: scheme.onSurface,
                  ),
                ),
              ),
            ],
          ),
        ),
      SafeMdListItemBlock(:final marker, :final inlines) => Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SizedBox(
              width: 24,
              child: Text(
                marker,
                style: bodyStyle.copyWith(fontWeight: FontWeight.w600),
              ),
            ),
            Expanded(
              child: Text.rich(
                TextSpan(
                  style: bodyStyle,
                  children: _buildInlineSpans(context, inlines, bodyStyle),
                ),
              ),
            ),
          ],
        ),
      SafeMdBlockquoteBlock(:final inlines) => Container(
          padding: const EdgeInsets.only(
            left: NukaTokens.s12,
            top: NukaTokens.s4,
            bottom: NukaTokens.s4,
          ),
          decoration: BoxDecoration(
            border: Border(
              left: BorderSide(color: scheme.primary, width: 3),
            ),
          ),
          child: Text.rich(
            TextSpan(
              style: bodyStyle.copyWith(
                color: scheme.onSurfaceVariant,
                fontStyle: FontStyle.italic,
              ),
              children: _buildInlineSpans(context, inlines, bodyStyle),
            ),
          ),
        ),
      SafeMdParagraphBlock(:final inlines) => Text.rich(
          TextSpan(
            style: bodyStyle,
            children: _buildInlineSpans(context, inlines, bodyStyle),
          ),
        ),
    };
  }

  List<InlineSpan> _buildInlineSpans(
    BuildContext context,
    List<SafeMdInline> inlines,
    TextStyle bodyStyle,
  ) {
    final scheme = Theme.of(context).colorScheme;
    return [
      for (final inline in inlines)
        switch (inline) {
          SafeMdTextInline(:final text) => TextSpan(text: text),
          SafeMdBoldInline(:final text) => TextSpan(
              text: text,
              style: const TextStyle(fontWeight: FontWeight.w700),
            ),
          SafeMdItalicInline(:final text) => TextSpan(
              text: text,
              style: const TextStyle(fontStyle: FontStyle.italic),
            ),
          SafeMdCodeInline(:final code) => TextSpan(
              text: code,
              style: TextStyle(
                fontFamily: NukaTokens.fontMono,
                backgroundColor: scheme.surfaceContainerHighest,
                color: scheme.onSurface,
              ),
            ),
          SafeMdLinkInline(:final label, :final safeUrl) => WidgetSpan(
              alignment: PlaceholderAlignment.baseline,
              baseline: TextBaseline.alphabetic,
              child: Semantics(
                link: true,
                label: label,
                child: InkWell(
                  onTap: () => onLinkTap?.call(safeUrl),
                  child: Text(
                    label,
                    style: bodyStyle.copyWith(
                      color: scheme.primary,
                      decoration: TextDecoration.underline,
                      decorationColor: scheme.primary,
                    ),
                  ),
                ),
              ),
            ),
        },
    ];
  }
}
