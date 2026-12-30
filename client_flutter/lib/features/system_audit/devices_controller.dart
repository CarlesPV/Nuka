import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api/api_v1_models.dart';
import '../../core/api/nuka_api_client.dart';
import '../../core/api/nuka_api_repository.dart';
import '../../core/security/pairing_crypto.dart';
import '../../core/security/session_config.dart';
import '../../core/security/sha256.dart';
import '../../core/security/spki_pinning.dart';

final RegExp _otp8Pattern = RegExp(r'^\d{8}$');

/// Closed set of safe, localized error codes exposed to the UI.
/// Raw server error messages and ProblemDetails strings are never reflected.
enum DevicesErrorCode {
  invalidQr,
  invalidOtp,
  pairingRequired,
  networkOrServer,
  unauthorized,
  rateLimited,
  conflict,
  rotationFailed,
  revokeFailed,
  signerUnavailable,
}

DevicesErrorCode _mapApiError(
  NukaApiException err, {
  DevicesErrorCode fallback = DevicesErrorCode.networkOrServer,
}) {
  return switch (err.statusCode) {
    401 || 403 => DevicesErrorCode.unauthorized,
    409 => DevicesErrorCode.conflict,
    429 => DevicesErrorCode.rateLimited,
    _ => fallback,
  };
}

Uint8List _decodeStrictBase64Ed25519Pubkey(String value, String fieldName) {
  if (value.isEmpty) {
    throw FormatException('$fieldName must be non-empty standard base64');
  }
  final decoded = base64Decode(value);
  if (decoded.length != 32 || base64Encode(decoded) != value) {
    throw FormatException(
      '$fieldName must be canonical standard base64 encoding of 32 bytes',
    );
  }
  return Uint8List.fromList(decoded);
}

/// Builds an ephemeral SPKI-pinned repository strictly bound to a pairing QR.
///
/// When [nukaApiRepositoryProvider] is overridden with
/// [InMemoryNukaApiRepository] (offline preview / widget tests), that instance
/// is reused and never disposed by [DevicesController]. Otherwise a fresh
/// SPKI-pinned [HttpNukaApiClient] targeting `qr.serverUrl` is always created
/// so pairing requests never touch a previously configured server or pin.
final pairingRepositoryFactoryProvider =
    Provider<NukaApiRepository Function(PairingQrPayloadDto)>((ref) {
  return (PairingQrPayloadDto qr) {
    final currentRepo = ref.read(nukaApiRepositoryProvider);
    if (currentRepo is InMemoryNukaApiRepository) {
      return currentRepo;
    }
    final uri = Uri.parse(qr.serverUrl);
    if (!uri.hasScheme || uri.host.isEmpty) {
      throw const FormatException(
        'Pairing QR server_url must be an absolute URL',
      );
    }
    return HttpNukaApiRepository(
      HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: uri,
          bearerToken: '',
          spkiPinConfig: SpkiPinConfig(
            primarySha256Hex: qr.spkiSha256Primary,
            backupSha256Hex: qr.spkiSha256Backup,
          ),
          tenantId: qr.tenantId,
        ),
      ),
    );
  };
});

/// Immutable state for device pairing (QR -> SAS -> OTP) and inventory actions.
class DevicesState {
  const DevicesState({
    this.devices = const <DeviceSummaryDto>[],
    this.isLoading = false,
    this.isBusy = false,
    this.errorCode,
    this.pendingQrPayload,
    this.pendingDeviceId,
    this.sasCode6,
    this.lastRotatedDeviceId,
  });

  final List<DeviceSummaryDto> devices;
  final bool isLoading;
  final bool isBusy;
  final DevicesErrorCode? errorCode;
  final PairingQrPayloadDto? pendingQrPayload;
  final String? pendingDeviceId;
  final String? sasCode6;
  final String? lastRotatedDeviceId;

  DevicesState copyWith({
    List<DeviceSummaryDto>? devices,
    bool? isLoading,
    bool? isBusy,
    DevicesErrorCode? errorCode,
    bool clearErrorCode = false,
    PairingQrPayloadDto? pendingQrPayload,
    String? pendingDeviceId,
    String? sasCode6,
    bool clearPendingPairing = false,
    String? lastRotatedDeviceId,
  }) {
    return DevicesState(
      devices: devices ?? this.devices,
      isLoading: isLoading ?? this.isLoading,
      isBusy: isBusy ?? this.isBusy,
      errorCode: clearErrorCode ? null : (errorCode ?? this.errorCode),
      pendingQrPayload: clearPendingPairing
          ? null
          : (pendingQrPayload ?? this.pendingQrPayload),
      pendingDeviceId: clearPendingPairing
          ? null
          : (pendingDeviceId ?? this.pendingDeviceId),
      sasCode6: clearPendingPairing ? null : (sasCode6 ?? this.sasCode6),
      lastRotatedDeviceId: lastRotatedDeviceId ?? this.lastRotatedDeviceId,
    );
  }
}

/// Coordinates device pairing, key rotation, and revocation over API v1.
class DevicesController extends Notifier<DevicesState> {
  bool _disposed = false;

  @override
  DevicesState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
    });
    unawaited(refresh(isInitial: true));
    return const DevicesState(isLoading: true);
  }

  NukaApiRepository get _repo => ref.read(nukaApiRepositoryProvider);
  NukaHardwareSigner get _signer => ref.read(hardwareSignerProvider);

  Future<void> refresh({bool isInitial = false}) async {
    final errorBefore = isInitial ? null : state.errorCode;
    try {
      final resp = await _repo.listDevices();
      if (_disposed) {
        return;
      }
      state = state.copyWith(
        devices: List<DeviceSummaryDto>.unmodifiable(resp.devices),
        isLoading: false,
        clearErrorCode: state.errorCode == errorBefore,
      );
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isLoading: false,
          errorCode: _mapApiError(err),
        );
      }
    } on Object {
      if (!_disposed) {
        state = state.copyWith(isLoading: false);
      }
    }
  }

  Future<bool> startPairingFromQr(
    String rawQrJson, {
    String deviceLabel = 'Nuka Client',
    String? platform,
  }) async {
    final PairingQrPayloadDto qr;
    try {
      final decoded = jsonDecode(rawQrJson.trim());
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException('QR payload must be a JSON object');
      }
      qr = PairingQrPayloadDto.fromJson(decoded);
    } on FormatException {
      state = state.copyWith(errorCode: DevicesErrorCode.invalidQr);
      return false;
    }

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    NukaApiRepository? pairingRepo;
    var ownsPairingRepo = false;
    try {
      final pasetoPub = _decodeStrictBase64Ed25519Pubkey(
        qr.serverEd25519PasetoPubkey,
        'server_ed25519_paseto_pubkey',
      );
      final auditPub = _decodeStrictBase64Ed25519Pubkey(
        qr.serverEd25519AuditPubkey,
        'server_ed25519_audit_pubkey',
      );

      final spkiDer = await _signer.getPublicKeySpkiDer();
      final pairPayload = PairingCrypto.buildPairPayload(
        tenantId: qr.tenantId,
        serverUrl: qr.serverUrl,
        authEpoch: qr.authEpoch,
        bootstrapToken: qr.bootstrapToken,
        devicePubkeySpkiDer: spkiDer,
      );
      final digest = NukaSha256.digest(pairPayload);
      final popSigDer = await _signer.signDigestDerLowS(digest);

      final activeRepo = _repo;
      pairingRepo = ref.read(pairingRepositoryFactoryProvider)(qr);
      ownsPairingRepo = !identical(pairingRepo, activeRepo);

      final paired = await pairingRepo.pairDevice(
        DevicePairRequestDto(
          v: 1,
          bootstrapToken: qr.bootstrapToken,
          devicePubkeySpkiB64: base64Encode(spkiDer),
          attestationChainB64: const <String>[],
          popSignatureEs256: base64Encode(popSigDer),
          deviceLabel: deviceLabel,
          platform: platform,
          serverUrl: qr.serverUrl,
        ),
      );

      final sasCode6 = PairingCrypto.deriveSasCode6(
        tenantId: qr.tenantId,
        bootstrapToken: qr.bootstrapToken,
        spkiSha256Primary: qr.spkiSha256Primary,
        pasetoPubkey: pasetoPub,
        auditPubkey: auditPub,
        deviceSpkiDer: spkiDer,
      );

      if (_disposed) {
        return true;
      }

      final nextDevices = <DeviceSummaryDto>[
        ...state.devices.where((d) => d.deviceId != paired.deviceId),
        paired,
      ];
      state = state.copyWith(
        devices: List<DeviceSummaryDto>.unmodifiable(nextDevices),
        isBusy: false,
        pendingQrPayload: qr,
        pendingDeviceId: paired.deviceId,
        sasCode6: sasCode6,
        clearErrorCode: true,
      );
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
          errorCode: DevicesErrorCode.invalidQr,
        );
      }
      return false;
    } on ArgumentError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.invalidQr,
        );
      }
      return false;
    } on UnsupportedError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.networkOrServer,
        );
      }
      return false;
    } finally {
      if (ownsPairingRepo && pairingRepo != null) {
        pairingRepo.dispose();
      }
    }
  }

  Future<bool> confirmSas(String serverConfirmOtp) async {
    final qr = state.pendingQrPayload;
    final deviceId = state.pendingDeviceId;
    final sasCode6 = state.sasCode6;
    if (qr == null || deviceId == null || sasCode6 == null) {
      state = state.copyWith(errorCode: DevicesErrorCode.pairingRequired);
      return false;
    }
    final otp = serverConfirmOtp.trim();
    if (!_otp8Pattern.hasMatch(otp)) {
      state = state.copyWith(errorCode: DevicesErrorCode.invalidOtp);
      return false;
    }

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    NukaApiRepository? pairingRepo;
    var ownsPairingRepo = false;
    try {
      final payload = PairingCrypto.buildConfirmSasPayload(
        deviceId: deviceId,
        bootstrapToken: qr.bootstrapToken,
        sasCode6: sasCode6,
        serverConfirmOtp: otp,
      );
      final digest = NukaSha256.digest(payload);
      final popSigDer = await _signer.signDigestDerLowS(digest);

      final activeRepo = _repo;
      pairingRepo = ref.read(pairingRepositoryFactoryProvider)(qr);
      ownsPairingRepo = !identical(pairingRepo, activeRepo);

      final resp = await pairingRepo.confirmDeviceSas(
        deviceId,
        DeviceConfirmSasRequestDto(
          v: 1,
          bootstrapToken: qr.bootstrapToken,
          sasCode6: sasCode6,
          serverConfirmOtp: otp,
          popSignatureEs256: base64Encode(popSigDer),
        ),
      );

      final existingSession = ref.read(sessionConfigProvider);
      final pinConfig = SpkiPinConfig(
        primarySha256Hex: qr.spkiSha256Primary,
        backupSha256Hex: qr.spkiSha256Backup,
      );
      ref.read(sessionConfigProvider.notifier).setConfig(
            NukaSessionConfig(
              baseUri: Uri.parse(qr.serverUrl),
              bearerToken: resp.accessTokenPaseto,
              spkiPinConfig: pinConfig,
              languageCode: existingSession?.languageCode ?? 'es',
              tenantId: qr.tenantId,
              deviceId: resp.deviceId,
              sessionId: resp.sessionId,
              refreshToken: resp.refreshToken,
            ),
          );

      if (_disposed) {
        return true;
      }

      final activeDevice = resp.device;
      final nextDevices = state.devices
          .map((d) => d.deviceId == activeDevice.deviceId ? activeDevice : d)
          .toList(growable: true);
      if (!nextDevices.any((d) => d.deviceId == activeDevice.deviceId)) {
        nextDevices.add(activeDevice);
      }
      state = state.copyWith(
        devices: List<DeviceSummaryDto>.unmodifiable(nextDevices),
        isBusy: false,
        clearPendingPairing: true,
        clearErrorCode: true,
      );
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
          errorCode: DevicesErrorCode.invalidQr,
        );
      }
      return false;
    } on ArgumentError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.invalidQr,
        );
      }
      return false;
    } on UnsupportedError {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.networkOrServer,
        );
      }
      return false;
    } finally {
      if (ownsPairingRepo && pairingRepo != null) {
        pairingRepo.dispose();
      }
    }
  }

  Future<bool> rotateDeviceKey(
    String deviceId, {
    int? clientTimestamp,
    String? attestationChallengeHex,
  }) async {
    final tenantId = ref.read(sessionConfigProvider)?.tenantId ??
        state.pendingQrPayload?.tenantId;
    if (tenantId == null || tenantId.isEmpty) {
      state = state.copyWith(errorCode: DevicesErrorCode.pairingRequired);
      return false;
    }

    state = state.copyWith(isBusy: true, clearErrorCode: true);
    NukaPendingKeyRotation? pending;
    try {
      final oldSpkiDer = await _signer.getPublicKeySpkiDer();
      pending = await _signer.prepareKeyRotation();
      final newSpkiDer = pending.newPublicKeySpkiDer;
      final newSpkiB64 = base64Encode(newSpkiDer);
      final ts = clientTimestamp ??
          (DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000);

      final digest = PairingCrypto.buildRotateKeyDigest(
        tenantId: tenantId,
        deviceId: deviceId,
        oldPubkeySpkiSha256: NukaSha256.digestHex(oldSpkiDer),
        newPubkeySpkiSha256: NukaSha256.digestHex(newSpkiDer),
        attestationChallengeHex: attestationChallengeHex ?? '',
        clientTimestamp: ts,
      );
      final outgoingSigB64 =
          base64Encode(await _signer.signDigestDerLowS(digest));
      final incomingSigB64 =
          base64Encode(await pending.signWithIncomingKey(digest));

      final updated = await _repo.rotateDeviceKey(
        deviceId,
        DeviceRotateKeyRequestDto(
          v: 1,
          newDevicePubkeySpkiB64: newSpkiB64,
          attestationChainB64: const <String>[],
          outgoingSignatureEs256: outgoingSigB64,
          incomingSignatureEs256: incomingSigB64,
          clientTimestamp: ts,
          attestationChallengeHex: attestationChallengeHex,
        ),
      );

      await pending.commit();

      if (_disposed) {
        return true;
      }

      final nextDevices = state.devices
          .map((d) => d.deviceId == updated.deviceId ? updated : d)
          .toList(growable: false);
      state = state.copyWith(
        devices: List<DeviceSummaryDto>.unmodifiable(nextDevices),
        isBusy: false,
        lastRotatedDeviceId: deviceId,
        clearErrorCode: true,
      );
      return true;
    } on NukaApiException catch (err) {
      await pending?.abort();
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: _mapApiError(
            err,
            fallback: DevicesErrorCode.rotationFailed,
          ),
        );
      }
      return false;
    } on UnsupportedError {
      await pending?.abort();
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.signerUnavailable,
        );
      }
      return false;
    } on Object {
      await pending?.abort();
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.rotationFailed,
        );
      }
      return false;
    }
  }

  Future<bool> revokeDevice(
    String deviceId, {
    String reasonCode = 'user_requested',
  }) async {
    state = state.copyWith(isBusy: true, clearErrorCode: true);
    try {
      await _repo.revokeDevice(
        deviceId,
        DeviceRevokeRequestDto(v: 1, reasonCode: reasonCode),
      );

      if (_disposed) {
        return true;
      }

      final nextDevices = state.devices.map((d) {
        if (d.deviceId != deviceId) {
          return d;
        }
        return DeviceSummaryDto(
          deviceId: d.deviceId,
          userId: d.userId,
          pairingState: 'REVOKED',
          hardwareAttestationTier: d.hardwareAttestationTier,
          crlVerificationStatus: d.crlVerificationStatus,
          hostSpkiConfirmed: d.hostSpkiConfirmed,
          revokedAt: DateTime.now().toUtc().toIso8601String(),
        );
      }).toList(growable: false);

      state = state.copyWith(
        devices: List<DeviceSummaryDto>.unmodifiable(nextDevices),
        isBusy: false,
        clearErrorCode: true,
      );
      return true;
    } on NukaApiException catch (err) {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: _mapApiError(
            err,
            fallback: DevicesErrorCode.revokeFailed,
          ),
        );
      }
      return false;
    } on Object {
      if (!_disposed) {
        state = state.copyWith(
          isBusy: false,
          errorCode: DevicesErrorCode.revokeFailed,
        );
      }
      return false;
    }
  }
}

final devicesControllerProvider =
    NotifierProvider<DevicesController, DevicesState>(DevicesController.new);
