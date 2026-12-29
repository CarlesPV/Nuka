import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/api/nuka_api_client.dart';
import '../../core/api/nuka_api_repository.dart';

/// Immutable state for user memories and context autonomy rules.
class MemoryState {
  const MemoryState({
    this.memories = const <MemorySummaryDto>[],
    this.rules = const <String>[],
    this.isLoading = false,
    this.errorMessage,
  });

  final List<MemorySummaryDto> memories;
  final List<String> rules;
  final bool isLoading;
  final String? errorMessage;

  MemoryState copyWith({
    List<MemorySummaryDto>? memories,
    List<String>? rules,
    bool? isLoading,
    String? errorMessage,
    bool clearErrorMessage = false,
  }) {
    return MemoryState(
      memories: memories ?? this.memories,
      rules: rules ?? this.rules,
      isLoading: isLoading ?? this.isLoading,
      errorMessage: clearErrorMessage
          ? null
          : (errorMessage ?? this.errorMessage),
    );
  }
}

/// Manages CRUD actions for `/api/v1/memories` and `/api/v1/rules`.
class MemoryController extends Notifier<MemoryState> {
  bool _disposed = false;

  @override
  MemoryState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
    });
    unawaited(refresh());
    return const MemoryState(isLoading: true);
  }

  NukaApiRepository get _repo => ref.read(nukaApiRepositoryProvider);

  Future<void> refresh() async {
    try {
      final memoriesResp = await _repo.listMemories();
      final rulesResp = await _repo.listRules();
      if (_disposed) {
        return;
      }
      state = state.copyWith(
        memories: List<MemorySummaryDto>.unmodifiable(memoriesResp.memories),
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
        state = state.copyWith(isLoading: false);
      }
    }
  }

  Future<void> updateMemory(String id, String content) async {
    final trimmed = content.trim();
    if (trimmed.isEmpty) {
      return;
    }
    try {
      final updated = await _repo.updateMemory(id, trimmed);
      if (_disposed) {
        return;
      }
      final next = state.memories
          .map((m) => m.memoryId == id ? updated : m)
          .toList(growable: false);
      state = state.copyWith(
        memories: List<MemorySummaryDto>.unmodifiable(next),
        clearErrorMessage: true,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorMessage: err.message);
      }
    }
  }

  Future<void> deleteMemory(String id) async {
    try {
      await _repo.deleteMemory(id);
      if (_disposed) {
        return;
      }
      final next = state.memories
          .where((m) => m.memoryId != id)
          .toList(growable: false);
      state = state.copyWith(
        memories: List<MemorySummaryDto>.unmodifiable(next),
        clearErrorMessage: true,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorMessage: err.message);
      }
    }
  }

  Future<void> deleteRule(String ruleId) async {
    try {
      await _repo.deleteRule(ruleId);
      if (_disposed) {
        return;
      }
      await refresh();
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorMessage: err.message);
      }
    }
  }
}

final memoryControllerProvider =
    NotifierProvider<MemoryController, MemoryState>(MemoryController.new);
