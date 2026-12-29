import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/markdown/safe_markdown.dart';
import '../../core/theme/nuka_tokens.dart';
import '../../l10n/app_localizations.dart';
import 'ai_abuse_report_dialog.dart';
import 'chat_controller.dart';
import 'voice_controls_bar.dart';

/// Assistant chat feature module (mapped to tab 1: Chat), including EU AI Act
/// Art. 50 disclosure, 0-PII abuse reporting, monotonic taint warning, safe
/// markdown streaming, composer bar, and PTT voice controls.
///
/// Reflows cleanly at 200% text scale (WCAG 1.4.4 / 1.4.10).
class AssistantChatPage extends ConsumerStatefulWidget {
  const AssistantChatPage({super.key});

  @override
  ConsumerState<AssistantChatPage> createState() => _AssistantChatPageState();
}

class _AssistantChatPageState extends ConsumerState<AssistantChatPage> {
  late final TextEditingController _inputController;
  late final ScrollController _scrollController;

  @override
  void initState() {
    super.initState();
    _inputController = TextEditingController();
    _scrollController = ScrollController();
  }

  @override
  void dispose() {
    _inputController.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  void _scrollToBottom() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scrollController.hasClients) {
        return;
      }
      _scrollController.animateTo(
        _scrollController.position.maxScrollExtent,
        duration: const Duration(milliseconds: 180),
        curve: Curves.easeOut,
      );
    });
  }

  void _sendCurrentText() {
    final text = _inputController.text.trim();
    if (text.isEmpty) {
      return;
    }
    final lang = Localizations.localeOf(context).languageCode;
    _inputController.clear();
    unawaited(
      ref
          .read(chatControllerProvider.notifier)
          .sendMessage(text, languageCode: lang),
    );
    _scrollToBottom();
  }

  Future<void> _openReportDialog() async {
    final l10n = AppLocalizations.of(context);
    final submission = await showDialog<AiAbuseReportSubmission>(
      context: context,
      builder: (_) => const AiAbuseReportDialog(),
    );
    if (submission == null || !mounted) {
      return;
    }
    try {
      await ref
          .read(chatControllerProvider.notifier)
          .submitAiAbuseReport(
            category: submission.category,
            note0Pii: submission.note0Pii,
          );
      if (!mounted) {
        return;
      }
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(l10n.reportSubmittedSuccess)));
    } on Object {
      if (!mounted) {
        return;
      }
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(l10n.mascotError)));
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final isLight = theme.brightness == Brightness.light;
    final chatState = ref.watch(chatControllerProvider);

    final showStreamingBubble =
        chatState.isStreaming && chatState.streamingText.isNotEmpty;
    final itemCount = chatState.messages.length + (showStreamingBubble ? 1 : 0);

    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Expanded(
              child: CustomScrollView(
                controller: _scrollController,
                slivers: [
                  SliverToBoxAdapter(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Semantics(
                          container: true,
                          child: Card(
                            child: Padding(
                              padding: const EdgeInsets.all(12),
                              child: Wrap(
                                spacing: 8,
                                runSpacing: 4,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: [
                                  ExcludeSemantics(
                                    child: Icon(
                                      Icons.info_outline,
                                      size: 18,
                                      color: theme.colorScheme.primary,
                                    ),
                                  ),
                                  Text(
                                    l10n.aiTransparencyNotice,
                                    style: theme.textTheme.bodySmall,
                                  ),
                                  TextButton(
                                    onPressed: _openReportDialog,
                                    child: Text(l10n.reportAction),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            OutlinedButton.icon(
                              onPressed: () => ref
                                  .read(chatControllerProvider.notifier)
                                  .forkClean(),
                              icon: const Icon(Icons.add_comment_outlined),
                              label: Text(l10n.forkCleanChat),
                            ),
                            if (chatState.isStreaming)
                              FilledButton.tonalIcon(
                                onPressed: () => ref
                                    .read(chatControllerProvider.notifier)
                                    .cancelTurn(),
                                icon: const Icon(Icons.stop_circle_outlined),
                                label: Text(l10n.voiceStop),
                              ),
                          ],
                        ),
                        if (chatState.isTainted) ...[
                          const SizedBox(height: 8),
                          Semantics(
                            container: true,
                            liveRegion: true,
                            child: Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 12,
                                vertical: 10,
                              ),
                              decoration: BoxDecoration(
                                color: isLight
                                    ? NukaTokens.lightWarnBg
                                    : NukaTokens.darkWarnBg,
                                borderRadius: BorderRadius.circular(
                                  NukaTokens.rSm,
                                ),
                              ),
                              child: Row(
                                children: [
                                  ExcludeSemantics(
                                    child: Icon(
                                      Icons.shield_outlined,
                                      size: 18,
                                      color: isLight
                                          ? NukaTokens.lightWarnFg
                                          : NukaTokens.darkWarnFg,
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      l10n.externalContentMarker,
                                      style: theme.textTheme.bodySmall
                                          ?.copyWith(
                                            color: isLight
                                                ? NukaTokens.lightWarnFg
                                                : NukaTokens.darkWarnFg,
                                            fontWeight: FontWeight.w600,
                                          ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ],
                        if (chatState.errorMessage != null) ...[
                          const SizedBox(height: 8),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            decoration: BoxDecoration(
                              color: isLight
                                  ? NukaTokens.lightDangerBg
                                  : NukaTokens.darkDangerBg,
                              borderRadius: BorderRadius.circular(
                                NukaTokens.rSm,
                              ),
                            ),
                            child: Text(
                              chatState.errorMessage!,
                              style: theme.textTheme.bodySmall?.copyWith(
                                color: isLight
                                    ? NukaTokens.lightDangerFg
                                    : NukaTokens.darkDangerFg,
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(height: 12),
                      ],
                    ),
                  ),
                  if (itemCount == 0)
                    SliverToBoxAdapter(
                      child: Padding(
                        padding: const EdgeInsets.symmetric(vertical: 24),
                        child: Center(
                          child: Text(
                            l10n.mascotIdle,
                            style: theme.textTheme.titleMedium,
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ),
                    )
                  else
                    SliverList.builder(
                      itemCount: itemCount,
                      itemBuilder: (context, index) {
                        if (index < chatState.messages.length) {
                          return _MessageBubble(
                            message: chatState.messages[index],
                            isLight: isLight,
                          );
                        }
                        return _AssistantMarkdownBubble(
                          markdownSource: chatState.streamingText,
                        );
                      },
                    ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Row(
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                Expanded(
                  child: TextField(
                    controller: _inputController,
                    keyboardType: TextInputType.text,
                    textInputAction: TextInputAction.send,
                    maxLines: 1,
                    decoration: InputDecoration(
                      hintText: l10n.chatPlaceholder,
                      border: const OutlineInputBorder(),
                    ),
                    onSubmitted: (_) => _sendCurrentText(),
                  ),
                ),
                const SizedBox(width: 8),
                IconButton(
                  icon: const Icon(Icons.send),
                  tooltip: l10n.sendAction,
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  onPressed: _sendCurrentText,
                ),
              ],
            ),
            const SizedBox(height: 8),
            const VoiceControlsBar(),
          ],
        ),
      ),
    );
  }
}

class _MessageBubble extends StatelessWidget {
  const _MessageBubble({required this.message, required this.isLight});

  final MessageDto message;
  final bool isLight;

  @override
  Widget build(BuildContext context) {
    if (message.role == 'user') {
      final theme = Theme.of(context);
      final bubbleBg = isLight
          ? NukaTokens.lightUserBubbleBg
          : NukaTokens.darkUserBubbleBg;
      final bubbleFg = isLight
          ? NukaTokens.lightUserBubbleFg
          : NukaTokens.darkUserBubbleFg;

      return Align(
        alignment: Alignment.centerRight,
        child: Container(
          margin: const EdgeInsets.only(bottom: 8, left: 32),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            color: bubbleBg,
            borderRadius: BorderRadius.circular(NukaTokens.rMd),
          ),
          child: Text(
            message.content,
            style: theme.textTheme.bodyMedium?.copyWith(color: bubbleFg),
          ),
        ),
      );
    }

    return _AssistantMarkdownBubble(markdownSource: message.content);
  }
}

class _AssistantMarkdownBubble extends StatelessWidget {
  const _AssistantMarkdownBubble({required this.markdownSource});

  final String markdownSource;

  @override
  Widget build(BuildContext context) {
    return Align(
      alignment: Alignment.centerLeft,
      child: Card(
        margin: const EdgeInsets.only(bottom: 8, right: 24),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          child: SafeMarkdownView(source: markdownSource),
        ),
      ),
    );
  }
}
