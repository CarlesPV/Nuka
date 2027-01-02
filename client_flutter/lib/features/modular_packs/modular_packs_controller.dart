import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/api/nuka_api_client.dart';
import '../../core/api/nuka_api_repository.dart';

/// Maximum number of context autonomy rules allowed per user (RF-25).
const int kMaxContextRules = 64;

/// Allowed autonomy levels for context rules.
const Set<String> kAllowedAutonomyLevels = <String>{'L0', 'L1', 'L2', 'L3'};

/// B2B SKU identifier used to enforce the `pack-domotics` exclusion boundary.
const String kB2bSkuId = 'sku-b2b-f40';

/// Stable machine error codes mapped to localized copy in `ModularPacksCard`.
const String kPacksErrorRulesLimitReached = 'RULES_LIMIT_REACHED';
const String kPacksErrorInvalidAutonomyLevel = 'INVALID_AUTONOMY_LEVEL';
const String kPacksErrorUnexpected = 'UNEXPECTED_ERROR';

/// Extracts `rule_id` from a serialized context rule JSON string, if valid.
String? extractContextRuleId(String raw) {
  try {
    final decoded = jsonDecode(raw);
    if (decoded is Map<String, dynamic>) {
      final id = decoded['rule_id'];
      if (id is String && id.isNotEmpty) {
        return id;
      }
    }
  } on Object {
    // Opaque or malformed rule payloads are treated as having no extractable ID.
  }
  return null;
}

/// Immutable state for modular packs, capabilities, languages, and context rules.
class ModularPacksState {
  const ModularPacksState({
    this.sku = '',
    this.activePacks = const <String>[],
    this.supportedLanguages = const <SupportedLanguageDto>[],
    this.rules = const <String>[],
    this.isLoading = false,
    this.errorMessage,
  });

  final String sku;
  final List<String> activePacks;
  final List<SupportedLanguageDto> supportedLanguages;
  final List<String> rules;
  final bool isLoading;
  final String? errorMessage;

  bool get isB2bSku => sku == kB2bSkuId;

  bool get isRulesLimitReached => rules.length >= kMaxContextRules;

  ModularPacksState copyWith({
    String? sku,
    List<String>? activePacks,
    List<SupportedLanguageDto>? supportedLanguages,
    List<String>? rules,
    bool? isLoading,
    String? errorMessage,
    bool clearErrorMessage = false,
  }) {
    return ModularPacksState(
      sku: sku ?? this.sku,
      activePacks: activePacks ?? this.activePacks,
      supportedLanguages: supportedLanguages ?? this.supportedLanguages,
      rules: rules ?? this.rules,
      isLoading: isLoading ?? this.isLoading,
      errorMessage: clearErrorMessage
          ? null
          : (errorMessage ?? this.errorMessage),
    );
  }
}

/// Manages `/api/v1/capabilities` and `/api/v1/rules` for RF-25.
class ModularPacksController extends Notifier<ModularPacksState> {
  bool _disposed = false;

  @override
  ModularPacksState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
    });
    unawaited(refresh());
    return const ModularPacksState(isLoading: true);
  }

  NukaApiRepository get _repo => ref.read(nukaApiRepositoryProvider);

  Future<void> refresh() async {
    try {
      final capabilities = await _repo.getCapabilities();
      final rulesResp = await _repo.listRules(limit: 100);
      if (_disposed) {
        return;
      }
      state = state.copyWith(
        sku: capabilities.sku,
        activePacks: List<String>.unmodifiable(capabilities.activePacks),
        supportedLanguages: List<SupportedLanguageDto>.unmodifiable(
          capabilities.supportedLanguages,
        ),
        rules: List<String>.unmodifiable(rulesResp.rulesJson),
        isLoading: false,
        clearErrorMessage: true,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(isLoading: false, errorMessage: err.message);
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isLoading: false,
          errorMessage: kPacksErrorUnexpected,
        );
      }
    }
  }

  Future<void> upsertRule({
    String? ruleId,
    required String maxAutonomyLevel,
    String? quietHoursJson,
  }) async {
    final normalizedLevel = maxAutonomyLevel.trim().toUpperCase();
    if (!kAllowedAutonomyLevels.contains(normalizedLevel)) {
      if (!_disposed) {
        state = state.copyWith(
          errorMessage: kPacksErrorInvalidAutonomyLevel,
        );
      }
      return;
    }

    final trimmedRuleId = ruleId?.trim();
    final effectiveRuleId = (trimmedRuleId == null || trimmedRuleId.isEmpty)
        ? null
        : trimmedRuleId;

    final alreadyExists =
        effectiveRuleId != null &&
        state.rules.any(
          (raw) => extractContextRuleId(raw) == effectiveRuleId,
        );

    // Fail-closed 64-rule cap before issuing any write request.
    if (!alreadyExists && state.rules.length >= kMaxContextRules) {
      if (!_disposed) {
        state = state.copyWith(
          errorMessage: kPacksErrorRulesLimitReached,
        );
      }
      return;
    }

    final trimmedQuietHours = quietHoursJson?.trim();
    final effectiveQuietHours =
        (trimmedQuietHours == null || trimmedQuietHours.isEmpty)
        ? null
        : trimmedQuietHours;

    try {
      await _repo.putRule(
        ruleId: effectiveRuleId,
        maxAutonomyLevel: normalizedLevel,
        quietHoursJson: effectiveQuietHours,
      );
      if (_disposed) {
        return;
      }
      final rulesResp = await _repo.listRules(limit: 100);
      if (_disposed) {
        return;
      }
      state = state.copyWith(
        rules: List<String>.unmodifiable(rulesResp.rulesJson),
        clearErrorMessage: true,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorMessage: err.message);
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(errorMessage: kPacksErrorUnexpected);
      }
    }
  }

  Future<void> deleteRule(String ruleId) async {
    final trimmed = ruleId.trim();
    if (trimmed.isEmpty) {
      return;
    }
    try {
      await _repo.deleteRule(trimmed);
      if (_disposed) {
        return;
      }
      final rulesResp = await _repo.listRules(limit: 100);
      if (_disposed) {
        return;
      }
      state = state.copyWith(
        rules: List<String>.unmodifiable(rulesResp.rulesJson),
        clearErrorMessage: true,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorMessage: err.message);
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(errorMessage: kPacksErrorUnexpected);
      }
    }
  }
}

final modularPacksControllerProvider =
    NotifierProvider<ModularPacksController, ModularPacksState>(
      ModularPacksController.new,
    );
