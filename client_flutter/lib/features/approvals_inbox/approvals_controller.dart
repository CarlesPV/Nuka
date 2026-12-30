import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/api/nuka_api_client.dart';
import '../../core/api/nuka_api_repository.dart';
import '../../core/security/l3_crypto.dart';
import '../../core/security/pairing_crypto.dart';
import '../../core/security/session_config.dart';
import '../nuka_mascot/mascot_controller.dart';

/// Deterministic UTC clock provider for L3 signing timestamps.
/// Tests override this provider to avoid wall-clock nondeterminism.
final approvalsClockProvider = Provider<DateTime Function()>(
  (ref) => () => DateTime.now().toUtc(),
);

/// Closed set of safe, localized error codes exposed to the approvals UI.
/// Raw server messages and ProblemDetails payloads are never reflected.
enum ApprovalsErrorCode {
  integrityMismatch,
  unprocessableEdit,
  unauthorized,
  conflict,
  rateLimited,
  signerUnavailable,
  sessionRequired,
  invalidActionState,
  invalidInput,
  networkOrServer,
}

ApprovalsErrorCode _mapApiError(NukaApiException err) {
  return switch (err.statusCode) {
    401 || 403 => ApprovalsErrorCode.unauthorized,
    409 => ApprovalsErrorCode.conflict,
    422 => ApprovalsErrorCode.unprocessableEdit,
    429 => ApprovalsErrorCode.rateLimited,
    _ => ApprovalsErrorCode.networkOrServer,
  };
}

/// Immutable state for the L3 HITL approval inbox.
class ApprovalsState {
  const ApprovalsState({
    this.actions = const <L3ActionSummaryDto>[],
    this.isLoading = false,
    this.isBusy = false,
    this.errorCode,
  });

  final List<L3ActionSummaryDto> actions;
  final bool isLoading;
  final bool isBusy;
  final ApprovalsErrorCode? errorCode;

  /// Number of actions awaiting human input (`PENDING_REVIEW` + `WAITING_DATA`).
  int get pendingCount => actions
      .where((a) => a.status == 'PENDING_REVIEW' || a.status == 'WAITING_DATA')
      .length;

  ApprovalsState copyWith({
    List<L3ActionSummaryDto>? actions,
    bool? isLoading,
    bool? isBusy,
    ApprovalsErrorCode? errorCode,
    bool clearErrorCode = false,
  }) {
    return ApprovalsState(
      actions: actions ?? this.actions,
      isLoading: isLoading ?? this.isLoading,
      isBusy: isBusy ?? this.isBusy,
      errorCode: clearErrorCode ? null : (errorCode ?? this.errorCode),
    );
  }
}

/// Coordinates L3 inbox loading, local SHA-256 verification, RFC 7396 edits,
/// hardware ES256 signing (`APPROVE`, `APPROVE_EDITED`, `REJECT`, `INQUIRY`,
/// `RECONCILE`), and mascot pending-count synchronization.
class ApprovalsController extends Notifier<ApprovalsState> {
  bool _disposed = false;

  @override
  ApprovalsState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
    });
    unawaited(loadActions(isInitial: true));
    return const ApprovalsState(isLoading: true);
  }

  NukaApiRepository get _repo => ref.read(nukaApiRepositoryProvider);
  NukaHardwareSigner get _signer => ref.read(hardwareSignerProvider);
  DateTime Function() get _clock => ref.read(approvalsClockProvider);

  void _syncMascotPendingCount(List<L3ActionSummaryDto> actions) {
    if (_disposed) {
      return;
    }
    final count = actions
        .where((a) => a.status == 'PENDING_REVIEW' || a.status == 'WAITING_DATA')
        .length;
    ref.read(mascotControllerProvider.notifier).setPendingL3Count(count);
  }

  L3ActionSummaryDto? _findAction(String actionId) {
    for (final action in state.actions) {
      if (action.actionId == actionId) {
        return action;
      }
    }
    return null;
  }

  ({String tenantId, String deviceId})? _requireSessionIdentity() {
    final session = ref.read(sessionConfigProvider);
    final tenantId = session?.tenantId;
    final deviceId = session?.deviceId;
    if (tenantId == null ||
        tenantId.isEmpty ||
        deviceId == null ||
        deviceId.isEmpty) {
      return null;
    }
    return (tenantId: tenantId, deviceId: deviceId);
  }

  Future<void> loadActions({String? status, bool isInitial = false}) async {
    final errorBefore = isInitial ? null : state.errorCode;
    try {
      final resp = await _repo.listL3Actions(status: status);
      if (_disposed) {
        return;
      }
      final nextActions = List<L3ActionSummaryDto>.unmodifiable(resp.actions);
      state = state.copyWith(
        actions: nextActions,
        isLoading: false,
        clearErrorCode: state.errorCode == errorBefore,
      );
      _syncMascotPendingCount(nextActions);
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isLoading: false,
          errorCode: _mapApiError(err),
        );
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isLoading: false,
          errorCode: ApprovalsErrorCode.networkOrServer,
        );
      }
    }
  }

  /// Signs and submits `APPROVE` or `APPROVE_EDITED` (with RFC 7396 patch).
  /// Refuses to sign if local `original_canonical_args_sha256` verification fails.
  Future<bool> approveAction(
    String actionId, {
    Map<String, Object?>? editedPatch,
  }) async {
    final action = _findAction(actionId);
    if (action == null || action.status != 'PENDING_REVIEW') {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidActionState);
      return false;
    }

    final identity = _requireSessionIdentity();
    if (identity == null) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.sessionRequired);
      return false;
    }

    final canonicalArgsJson = action.canonicalArgsJson;
    final originalSha256 = action.originalCanonicalArgsSha256;
    final dataClassification = action.dataClassification;
    final targetAsciiPunycode = action.targetAsciiPunycode;
    final expiresAt = action.expiresAt;
    if (canonicalArgsJson == null ||
        originalSha256 == null ||
        dataClassification == null ||
        dataClassification.isEmpty ||
        targetAsciiPunycode == null ||
        targetAsciiPunycode.isEmpty ||
        expiresAt == null ||
        expiresAt.isEmpty ||
        !L3Crypto.verifyOriginalCanonicalArgsSha256(
          canonicalArgsJson,
          originalSha256,
        )) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.integrityMismatch);
      return false;
    }

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    try {
      final originalArgs = L3Crypto.decodeStrictNoFloatJsonObject(
        canonicalArgsJson,
      );
      final hasPatch = editedPatch != null && editedPatch.isNotEmpty;
      final decision = hasPatch ? 'APPROVE_EDITED' : 'APPROVE';
      final effectiveArgs = hasPatch
          ? L3Crypto.mergeRfc7396(originalArgs, editedPatch)
          : originalArgs;
      final effectiveSha256 = L3Crypto.computeCanonicalSha256Hex(effectiveArgs);
      final editedPatchJson = hasPatch
          ? utf8.decode(L3Crypto.buildRawCanonicalJsonBytes(editedPatch))
          : null;

      final nowUtc = _clock().toUtc();
      final nowEpochSecs = nowUtc.millisecondsSinceEpoch ~/ 1000;

      final sigB64 = await L3Crypto.signApproval(
        signer: _signer,
        tenantId: identity.tenantId,
        actionId: action.actionId,
        deviceId: identity.deviceId,
        decision: decision,
        toolName: action.toolName,
        dataClassification: dataClassification,
        targetAsciiPunycode: targetAsciiPunycode,
        originalCanonicalArgsSha256: originalSha256,
        effectiveCanonicalArgsSha256: effectiveSha256,
        challengeNonce: action.challengeNonce,
        editedPayload: hasPatch ? editedPatch : null,
        expiresAt: expiresAt,
        clientTimestamp: nowEpochSecs,
      );

      final resp = await _repo.resolveL3Action(
        action.actionId,
        L3ResolveRequestDto(
          v: 1,
          actionId: action.actionId,
          decision: decision,
          editedPatchJson: editedPatchJson,
          effectiveCanonicalArgsSha256: effectiveSha256,
          challengeNonce: action.challengeNonce,
          clientTimestamp: nowEpochSecs,
          clientSignatureEs256: sigB64,
        ),
      );

      if (_disposed) {
        return true;
      }
      final nextActions = state.actions
          .map(
            (a) => a.actionId == action.actionId
                ? a.copyWith(
                    status: resp.status,
                    challengeNonce: resp.challengeNonce,
                    executionLeaseId: resp.executionLeaseId,
                    externalIdempotencyKey: resp.externalIdempotencyKey,
                    decision: resp.decision ?? decision,
                    reconciledOutcome: resp.reconciledOutcome,
                    effectiveCanonicalArgsSha256: effectiveSha256,
                  )
                : a,
          )
          .toList(growable: false);
      final unmodifiable = List<L3ActionSummaryDto>.unmodifiable(nextActions);
      state = state.copyWith(
        actions: unmodifiable,
        isBusy: false,
        clearErrorCode: true,
      );
      _syncMascotPendingCount(unmodifiable);
      return true;
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: _mapApiError(err),
        );
      }
      return false;
    } on FormatException {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.unprocessableEdit,
        );
      }
      return false;
    } on UnsupportedError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.networkOrServer,
        );
      }
      return false;
    }
  }

  /// Signs and submits `REJECT` (uniform ES256 non-repudiation invariant).
  Future<bool> rejectAction(String actionId) async {
    final action = _findAction(actionId);
    if (action == null || action.status != 'PENDING_REVIEW') {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidActionState);
      return false;
    }

    final identity = _requireSessionIdentity();
    if (identity == null) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.sessionRequired);
      return false;
    }

    final originalSha256 = action.originalCanonicalArgsSha256;
    final dataClassification = action.dataClassification;
    final targetAsciiPunycode = action.targetAsciiPunycode;
    final expiresAt = action.expiresAt;
    if (originalSha256 == null ||
        originalSha256.isEmpty ||
        dataClassification == null ||
        dataClassification.isEmpty ||
        targetAsciiPunycode == null ||
        targetAsciiPunycode.isEmpty ||
        expiresAt == null ||
        expiresAt.isEmpty) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.integrityMismatch);
      return false;
    }

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    try {
      final nowUtc = _clock().toUtc();
      final nowEpochSecs = nowUtc.millisecondsSinceEpoch ~/ 1000;

      final sigB64 = await L3Crypto.signApproval(
        signer: _signer,
        tenantId: identity.tenantId,
        actionId: action.actionId,
        deviceId: identity.deviceId,
        decision: 'REJECT',
        toolName: action.toolName,
        dataClassification: dataClassification,
        targetAsciiPunycode: targetAsciiPunycode,
        originalCanonicalArgsSha256: originalSha256,
        effectiveCanonicalArgsSha256: originalSha256,
        challengeNonce: action.challengeNonce,
        editedPayload: null,
        expiresAt: expiresAt,
        clientTimestamp: nowEpochSecs,
      );

      final resp = await _repo.resolveL3Action(
        action.actionId,
        L3ResolveRequestDto(
          v: 1,
          actionId: action.actionId,
          decision: 'REJECT',
          editedPatchJson: null,
          challengeNonce: action.challengeNonce,
          clientTimestamp: nowEpochSecs,
          clientSignatureEs256: sigB64,
        ),
      );

      if (_disposed) {
        return true;
      }
      final nextActions = state.actions
          .map(
            (a) => a.actionId == action.actionId
                ? a.copyWith(
                    status: resp.status,
                    challengeNonce: resp.challengeNonce,
                    decision: resp.decision ?? 'REJECT',
                  )
                : a,
          )
          .toList(growable: false);
      final unmodifiable = List<L3ActionSummaryDto>.unmodifiable(nextActions);
      state = state.copyWith(
        actions: unmodifiable,
        isBusy: false,
        clearErrorCode: true,
      );
      _syncMascotPendingCount(unmodifiable);
      return true;
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: _mapApiError(err),
        );
      }
      return false;
    } on UnsupportedError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.networkOrServer,
        );
      }
      return false;
    }
  }

  /// Signs and submits a `WAITING_DATA` inquiry answer (`nuka-l3-inquiry-v1\0`),
  /// then refreshes the inbox to obtain the rotated challenge nonce.
  Future<bool> respondInquiry(String actionId, String responseText) async {
    final action = _findAction(actionId);
    if (action == null || action.status != 'WAITING_DATA') {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidActionState);
      return false;
    }
    final trimmed = responseText.trim();
    if (trimmed.isEmpty) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidInput);
      return false;
    }

    final identity = _requireSessionIdentity();
    if (identity == null) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.sessionRequired);
      return false;
    }

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    try {
      final nowEpochSecs = _clock().toUtc().millisecondsSinceEpoch ~/ 1000;
      final sigB64 = await L3Crypto.signInquiry(
        signer: _signer,
        tenantId: identity.tenantId,
        actionId: action.actionId,
        deviceId: identity.deviceId,
        inquiryResponse: trimmed,
        challengeNonce: action.challengeNonce,
        clientTimestamp: nowEpochSecs,
      );

      await _repo.respondL3Inquiry(
        action.actionId,
        L3InquiryResponseRequestDto(
          v: 1,
          actionId: action.actionId,
          inquiryResponse: trimmed,
          challengeNonce: action.challengeNonce,
          clientTimestamp: nowEpochSecs,
          clientSignatureEs256: sigB64,
        ),
      );

      final refreshed = await _repo.listL3Actions();
      if (_disposed) {
        return true;
      }
      final unmodifiable = List<L3ActionSummaryDto>.unmodifiable(
        refreshed.actions,
      );
      state = state.copyWith(
        actions: unmodifiable,
        isBusy: false,
        clearErrorCode: true,
      );
      _syncMascotPendingCount(unmodifiable);
      return true;
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: _mapApiError(err),
        );
      }
      return false;
    } on UnsupportedError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.networkOrServer,
        );
      }
      return false;
    }
  }

  /// Signs reconciliation of `UNKNOWN_EXTERNAL_OUTCOME` using
  /// `nuka-l3-reconcile-v1\0`. Never auto-retries L3 actions.
  Future<bool> reconcileAction(
    String actionId, {
    required String outcome,
    String? evidenceNote0Pii,
  }) async {
    final action = _findAction(actionId);
    if (action == null || action.status != 'UNKNOWN_EXTERNAL_OUTCOME') {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidActionState);
      return false;
    }
    if (outcome != 'CONFIRMED_EXECUTED' &&
        outcome != 'CONFIRMED_NOT_EXECUTED') {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidInput);
      return false;
    }

    final identity = _requireSessionIdentity();
    if (identity == null) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.sessionRequired);
      return false;
    }

    final executionLeaseId = action.executionLeaseId;
    final externalIdempotencyKey = action.externalIdempotencyKey;
    if (executionLeaseId == null ||
        executionLeaseId.isEmpty ||
        externalIdempotencyKey == null ||
        externalIdempotencyKey.isEmpty) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidActionState);
      return false;
    }

    final trimmedNote = evidenceNote0Pii?.trim();
    final effectiveNote = (trimmedNote == null || trimmedNote.isEmpty)
        ? null
        : trimmedNote;

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    try {
      final nowEpochSecs = _clock().toUtc().millisecondsSinceEpoch ~/ 1000;
      final sigB64 = await L3Crypto.signReconcile(
        signer: _signer,
        tenantId: identity.tenantId,
        actionId: action.actionId,
        deviceId: identity.deviceId,
        executionLeaseId: executionLeaseId,
        externalIdempotencyKey: externalIdempotencyKey,
        reconciledOutcome: outcome,
        evidenceNote0Pii: effectiveNote,
        clientTimestamp: nowEpochSecs,
      );

      final resp = await _repo.reconcileL3Action(
        action.actionId,
        L3ReconcileRequestDto(
          v: 1,
          actionId: action.actionId,
          reconciledOutcome: outcome,
          evidenceNote0Pii: effectiveNote,
          clientTimestamp: nowEpochSecs,
          clientSignatureEs256: sigB64,
        ),
      );

      if (_disposed) {
        return true;
      }
      final nextActions = state.actions
          .map(
            (a) => a.actionId == action.actionId
                ? a.copyWith(
                    status: resp.status,
                    reconciledOutcome: resp.reconciledOutcome ?? outcome,
                  )
                : a,
          )
          .toList(growable: false);
      final unmodifiable = List<L3ActionSummaryDto>.unmodifiable(nextActions);
      state = state.copyWith(
        actions: unmodifiable,
        isBusy: false,
        clearErrorCode: true,
      );
      _syncMascotPendingCount(unmodifiable);
      return true;
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: _mapApiError(err),
        );
      }
      return false;
    } on UnsupportedError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: ApprovalsErrorCode.networkOrServer,
        );
      }
      return false;
    }
  }

  /// Registers or updates the device blind push endpoint (UnifiedPush / ntfy).
  Future<bool> registerPushEndpoint(
    String deviceId, {
    required String provider,
    required String endpointUrl,
  }) async {
    final trimmedProvider = provider.trim();
    final trimmedUrl = endpointUrl.trim();
    if (deviceId.isEmpty || trimmedProvider.isEmpty || trimmedUrl.isEmpty) {
      state = state.copyWith(errorCode: ApprovalsErrorCode.invalidInput);
      return false;
    }
    try {
      await _repo.registerPushEndpoint(
        deviceId,
        DevicePushEndpointRequestDto(
          v: 1,
          provider: trimmedProvider,
          endpointUrl: trimmedUrl,
        ),
      );
      return true;
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(errorCode: _mapApiError(err));
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(errorCode: ApprovalsErrorCode.networkOrServer);
      }
      return false;
    }
  }
}

final approvalsControllerProvider =
    NotifierProvider<ApprovalsController, ApprovalsState>(
  ApprovalsController.new,
);
