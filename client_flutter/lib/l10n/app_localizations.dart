import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:material_ui/material_ui.dart' show GlobalMaterialLocalizations;
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_es.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegates.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        ...GlobalMaterialLocalizations.delegates,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('es'),
  ];

  /// No description provided for @appTitle.
  ///
  /// In es, this message translates to:
  /// **'Nuka'**
  String get appTitle;

  /// No description provided for @tabHome.
  ///
  /// In es, this message translates to:
  /// **'Inicio'**
  String get tabHome;

  /// No description provided for @tabChat.
  ///
  /// In es, this message translates to:
  /// **'Chat'**
  String get tabChat;

  /// No description provided for @tabPending.
  ///
  /// In es, this message translates to:
  /// **'Pendientes'**
  String get tabPending;

  /// No description provided for @tabSettings.
  ///
  /// In es, this message translates to:
  /// **'Ajustes'**
  String get tabSettings;

  /// No description provided for @aiTransparencyNotice.
  ///
  /// In es, this message translates to:
  /// **'Hablas con una inteligencia artificial local.'**
  String get aiTransparencyNotice;

  /// No description provided for @reportAction.
  ///
  /// In es, this message translates to:
  /// **'Reportar'**
  String get reportAction;

  /// No description provided for @forkCleanChat.
  ///
  /// In es, this message translates to:
  /// **'Empezar chat limpio'**
  String get forkCleanChat;

  /// No description provided for @chatPlaceholder.
  ///
  /// In es, this message translates to:
  /// **'Escribe un mensaje para Nuka...'**
  String get chatPlaceholder;

  /// No description provided for @externalContentMarker.
  ///
  /// In es, this message translates to:
  /// **'A partir de aquí hay contenido externo · protegido'**
  String get externalContentMarker;

  /// No description provided for @voiceHoldToTalk.
  ///
  /// In es, this message translates to:
  /// **'Mantener para hablar'**
  String get voiceHoldToTalk;

  /// No description provided for @voiceHandsFree.
  ///
  /// In es, this message translates to:
  /// **'Manos libres'**
  String get voiceHandsFree;

  /// No description provided for @voiceStop.
  ///
  /// In es, this message translates to:
  /// **'Detener'**
  String get voiceStop;

  /// No description provided for @pendingEmptyTitle.
  ///
  /// In es, this message translates to:
  /// **'No tienes acciones pendientes'**
  String get pendingEmptyTitle;

  /// No description provided for @pendingEmptySubtitle.
  ///
  /// In es, this message translates to:
  /// **'Cuando Nuka necesite tu permiso, aparecerá aquí.'**
  String get pendingEmptySubtitle;

  /// No description provided for @viewTechnicalDetails.
  ///
  /// In es, this message translates to:
  /// **'Ver detalles técnicos'**
  String get viewTechnicalDetails;

  /// No description provided for @confirmAction.
  ///
  /// In es, this message translates to:
  /// **'Confirmar'**
  String get confirmAction;

  /// No description provided for @packsTitle.
  ///
  /// In es, this message translates to:
  /// **'Módulos e idiomas'**
  String get packsTitle;

  /// No description provided for @packsEmptySubtitle.
  ///
  /// In es, this message translates to:
  /// **'Gestiona tus packs activos e idiomas disponibles.'**
  String get packsEmptySubtitle;

  /// No description provided for @memoryTitle.
  ///
  /// In es, this message translates to:
  /// **'Qué recuerda Nuka'**
  String get memoryTitle;

  /// No description provided for @memoryEmptySubtitle.
  ///
  /// In es, this message translates to:
  /// **'Aquí podrás ver, editar o borrar tus recuerdos guardados.'**
  String get memoryEmptySubtitle;

  /// No description provided for @settingsTitle.
  ///
  /// In es, this message translates to:
  /// **'Ajustes'**
  String get settingsTitle;

  /// No description provided for @settingsThemeLabel.
  ///
  /// In es, this message translates to:
  /// **'Tema visual'**
  String get settingsThemeLabel;

  /// No description provided for @settingsThemeLight.
  ///
  /// In es, this message translates to:
  /// **'Claro (predeterminado)'**
  String get settingsThemeLight;

  /// No description provided for @settingsThemeDark.
  ///
  /// In es, this message translates to:
  /// **'Oscuro'**
  String get settingsThemeDark;

  /// No description provided for @settingsReducedMotion.
  ///
  /// In es, this message translates to:
  /// **'Reducir animaciones'**
  String get settingsReducedMotion;

  /// No description provided for @settingsServerHealth.
  ///
  /// In es, this message translates to:
  /// **'Estado de tu servidor'**
  String get settingsServerHealth;

  /// No description provided for @settingsVoiceSection.
  ///
  /// In es, this message translates to:
  /// **'Voz'**
  String get settingsVoiceSection;

  /// No description provided for @settingsPlayStoreDozeNotice.
  ///
  /// In es, this message translates to:
  /// **'En esta versión las notificaciones en segundo plano pueden retrasarse por ahorro de batería.'**
  String get settingsPlayStoreDozeNotice;

  /// No description provided for @mascotIdle.
  ///
  /// In es, this message translates to:
  /// **'En calma'**
  String get mascotIdle;

  /// No description provided for @mascotListening.
  ///
  /// In es, this message translates to:
  /// **'Escuchando'**
  String get mascotListening;

  /// No description provided for @mascotThinking.
  ///
  /// In es, this message translates to:
  /// **'Pensando'**
  String get mascotThinking;

  /// No description provided for @mascotSpeaking.
  ///
  /// In es, this message translates to:
  /// **'Hablando'**
  String get mascotSpeaking;

  /// No description provided for @mascotHappy.
  ///
  /// In es, this message translates to:
  /// **'Contenta'**
  String get mascotHappy;

  /// No description provided for @mascotWaitingApproval.
  ///
  /// In es, this message translates to:
  /// **'Pendiente de ti'**
  String get mascotWaitingApproval;

  /// No description provided for @mascotOffline.
  ///
  /// In es, this message translates to:
  /// **'Sin conexión'**
  String get mascotOffline;

  /// No description provided for @mascotSleeping.
  ///
  /// In es, this message translates to:
  /// **'Descansando'**
  String get mascotSleeping;

  /// No description provided for @mascotError.
  ///
  /// In es, this message translates to:
  /// **'Algo falló'**
  String get mascotError;

  /// No description provided for @mascotPetting.
  ///
  /// In es, this message translates to:
  /// **'Caricia'**
  String get mascotPetting;

  /// No description provided for @mascotShiny.
  ///
  /// In es, this message translates to:
  /// **'Hola, Shiny'**
  String get mascotShiny;

  /// No description provided for @sendAction.
  ///
  /// In es, this message translates to:
  /// **'Enviar'**
  String get sendAction;

  /// No description provided for @saveAction.
  ///
  /// In es, this message translates to:
  /// **'Guardar'**
  String get saveAction;

  /// No description provided for @cancelAction.
  ///
  /// In es, this message translates to:
  /// **'Cancelar'**
  String get cancelAction;

  /// No description provided for @editAction.
  ///
  /// In es, this message translates to:
  /// **'Editar'**
  String get editAction;

  /// No description provided for @deleteAction.
  ///
  /// In es, this message translates to:
  /// **'Borrar'**
  String get deleteAction;

  /// No description provided for @reportDialogTitle.
  ///
  /// In es, this message translates to:
  /// **'Reportar respuesta de IA'**
  String get reportDialogTitle;

  /// No description provided for @reportZeroPiiNotice.
  ///
  /// In es, this message translates to:
  /// **'Este reporte no guarda datos personales. Describe el problema sin incluir nombres ni datos privados.'**
  String get reportZeroPiiNotice;

  /// No description provided for @reportCategoryLabel.
  ///
  /// In es, this message translates to:
  /// **'Motivo'**
  String get reportCategoryLabel;

  /// No description provided for @reportCategoryHarmful.
  ///
  /// In es, this message translates to:
  /// **'Contenido dañino'**
  String get reportCategoryHarmful;

  /// No description provided for @reportCategoryPiiLeak.
  ///
  /// In es, this message translates to:
  /// **'Posible fuga de datos privados'**
  String get reportCategoryPiiLeak;

  /// No description provided for @reportCategoryPromptInjection.
  ///
  /// In es, this message translates to:
  /// **'Instrucción maliciosa externa'**
  String get reportCategoryPromptInjection;

  /// No description provided for @reportCategoryBias.
  ///
  /// In es, this message translates to:
  /// **'Sesgo o trato ofensivo'**
  String get reportCategoryBias;

  /// No description provided for @reportCategoryImpersonation.
  ///
  /// In es, this message translates to:
  /// **'Suplantación'**
  String get reportCategoryImpersonation;

  /// No description provided for @reportCategoryOther.
  ///
  /// In es, this message translates to:
  /// **'Otro'**
  String get reportCategoryOther;

  /// No description provided for @reportNoteHint.
  ///
  /// In es, this message translates to:
  /// **'Nota opcional sin datos personales'**
  String get reportNoteHint;

  /// No description provided for @reportSubmittedSuccess.
  ///
  /// In es, this message translates to:
  /// **'Reporte enviado de forma segura.'**
  String get reportSubmittedSuccess;

  /// No description provided for @memoryVerifiedBadge.
  ///
  /// In es, this message translates to:
  /// **'Verificado'**
  String get memoryVerifiedBadge;

  /// No description provided for @memoryQuarantinedBadge.
  ///
  /// In es, this message translates to:
  /// **'Pendiente de revisar (cuarentena)'**
  String get memoryQuarantinedBadge;

  /// No description provided for @memoryEditDialogTitle.
  ///
  /// In es, this message translates to:
  /// **'Editar y confirmar recuerdo'**
  String get memoryEditDialogTitle;

  /// No description provided for @rulesSectionTitle.
  ///
  /// In es, this message translates to:
  /// **'Reglas de contexto'**
  String get rulesSectionTitle;

  /// No description provided for @rulesEmptySubtitle.
  ///
  /// In es, this message translates to:
  /// **'Sin reglas configuradas.'**
  String get rulesEmptySubtitle;

  /// No description provided for @ruleDeleteAction.
  ///
  /// In es, this message translates to:
  /// **'Eliminar regla'**
  String get ruleDeleteAction;

  /// No description provided for @connectionLocalLabel.
  ///
  /// In es, this message translates to:
  /// **'Modo local'**
  String get connectionLocalLabel;

  /// No description provided for @connectionOnlineLabel.
  ///
  /// In es, this message translates to:
  /// **'Conectado'**
  String get connectionOnlineLabel;

  /// No description provided for @devicesTitle.
  ///
  /// In es, this message translates to:
  /// **'Dispositivos vinculados'**
  String get devicesTitle;

  /// No description provided for @devicesSubtitle.
  ///
  /// In es, this message translates to:
  /// **'Vincula un nuevo dispositivo con QR y código de verificación, o gestiona tus claves activas.'**
  String get devicesSubtitle;

  /// No description provided for @devicesEmptySubtitle.
  ///
  /// In es, this message translates to:
  /// **'No hay dispositivos vinculados todavía.'**
  String get devicesEmptySubtitle;

  /// No description provided for @devicesQrInputLabel.
  ///
  /// In es, this message translates to:
  /// **'Datos del código QR (JSON)'**
  String get devicesQrInputLabel;

  /// No description provided for @devicesQrInputHint.
  ///
  /// In es, this message translates to:
  /// **'Pega aquí el contenido JSON del QR de vinculación'**
  String get devicesQrInputHint;

  /// No description provided for @devicesPairAction.
  ///
  /// In es, this message translates to:
  /// **'Vincular dispositivo'**
  String get devicesPairAction;

  /// No description provided for @devicesSasLabel.
  ///
  /// In es, this message translates to:
  /// **'Código de verificación (SAS)'**
  String get devicesSasLabel;

  /// No description provided for @devicesSasInstruction.
  ///
  /// In es, this message translates to:
  /// **'Comprueba que este código de 6 dígitos coincide en el servidor antes de continuar.'**
  String get devicesSasInstruction;

  /// No description provided for @devicesOtpInputLabel.
  ///
  /// In es, this message translates to:
  /// **'Código de un solo uso del servidor (8 dígitos)'**
  String get devicesOtpInputLabel;

  /// No description provided for @devicesOtpInputHint.
  ///
  /// In es, this message translates to:
  /// **'00000000'**
  String get devicesOtpInputHint;

  /// No description provided for @devicesConfirmSasAction.
  ///
  /// In es, this message translates to:
  /// **'Confirmar y activar'**
  String get devicesConfirmSasAction;

  /// No description provided for @devicesRotateKeyAction.
  ///
  /// In es, this message translates to:
  /// **'Rotar clave'**
  String get devicesRotateKeyAction;

  /// No description provided for @devicesRevokeAction.
  ///
  /// In es, this message translates to:
  /// **'Revocar'**
  String get devicesRevokeAction;

  /// No description provided for @devicesRevokeDialogTitle.
  ///
  /// In es, this message translates to:
  /// **'Revocar dispositivo'**
  String get devicesRevokeDialogTitle;

  /// No description provided for @devicesRevokeDialogBody.
  ///
  /// In es, this message translates to:
  /// **'Este dispositivo perderá el acceso inmediatamente. Tendrás que volver a vincularlo si lo necesitas de nuevo.'**
  String get devicesRevokeDialogBody;

  /// No description provided for @devicesStateActive.
  ///
  /// In es, this message translates to:
  /// **'Activo'**
  String get devicesStateActive;

  /// No description provided for @devicesStatePending.
  ///
  /// In es, this message translates to:
  /// **'Pendiente de confirmación'**
  String get devicesStatePending;

  /// No description provided for @devicesStateRevoked.
  ///
  /// In es, this message translates to:
  /// **'Revocado'**
  String get devicesStateRevoked;

  /// No description provided for @devicesSpkiConfirmed.
  ///
  /// In es, this message translates to:
  /// **'Clave del servidor confirmada'**
  String get devicesSpkiConfirmed;

  /// No description provided for @devicesSpkiPending.
  ///
  /// In es, this message translates to:
  /// **'Clave del servidor pendiente'**
  String get devicesSpkiPending;

  /// No description provided for @devicesKeyRotatedSuccess.
  ///
  /// In es, this message translates to:
  /// **'Clave rotada correctamente.'**
  String get devicesKeyRotatedSuccess;

  /// No description provided for @devicesPairInvalidQrError.
  ///
  /// In es, this message translates to:
  /// **'El QR no es válido o contiene campos no permitidos.'**
  String get devicesPairInvalidQrError;

  /// No description provided for @devicesOtpInvalidError.
  ///
  /// In es, this message translates to:
  /// **'El código debe tener exactamente 8 dígitos.'**
  String get devicesOtpInvalidError;

  /// No description provided for @devicesPairingRequiredError.
  ///
  /// In es, this message translates to:
  /// **'Primero inicia la vinculación desde un código QR.'**
  String get devicesPairingRequiredError;

  /// No description provided for @devicesErrorNetworkOrServer.
  ///
  /// In es, this message translates to:
  /// **'No se pudo completar la solicitud con el servidor.'**
  String get devicesErrorNetworkOrServer;

  /// No description provided for @devicesErrorUnauthorized.
  ///
  /// In es, this message translates to:
  /// **'Autorización rechazada. Revisa tu sesión o código de vinculación.'**
  String get devicesErrorUnauthorized;

  /// No description provided for @devicesErrorRateLimited.
  ///
  /// In es, this message translates to:
  /// **'Demasiados intentos. Espera un momento e inténtalo de nuevo.'**
  String get devicesErrorRateLimited;

  /// No description provided for @devicesErrorConflict.
  ///
  /// In es, this message translates to:
  /// **'El estado del dispositivo no permite esta acción. Actualiza e inténtalo de nuevo.'**
  String get devicesErrorConflict;

  /// No description provided for @devicesErrorRotationFailed.
  ///
  /// In es, this message translates to:
  /// **'No se pudo rotar la clave del dispositivo. Se conservó la clave actual.'**
  String get devicesErrorRotationFailed;

  /// No description provided for @devicesErrorRevokeFailed.
  ///
  /// In es, this message translates to:
  /// **'No se pudo revocar el dispositivo.'**
  String get devicesErrorRevokeFailed;

  /// No description provided for @devicesErrorSignerUnavailable.
  ///
  /// In es, this message translates to:
  /// **'El almacenamiento seguro de claves no está disponible en esta plataforma.'**
  String get devicesErrorSignerUnavailable;

  /// No description provided for @approvalsTitle.
  ///
  /// In es, this message translates to:
  /// **'Aprobaciones pendientes'**
  String get approvalsTitle;

  /// No description provided for @approvalsSubtitle.
  ///
  /// In es, this message translates to:
  /// **'Revisa con cuidado cada acción sensible antes de firmarla con tu dispositivo.'**
  String get approvalsSubtitle;

  /// No description provided for @approvalsRefreshTooltip.
  ///
  /// In es, this message translates to:
  /// **'Actualizar bandeja'**
  String get approvalsRefreshTooltip;

  /// No description provided for @approvalsStatusPending.
  ///
  /// In es, this message translates to:
  /// **'Pendiente de revisión'**
  String get approvalsStatusPending;

  /// No description provided for @approvalsStatusWaitingData.
  ///
  /// In es, this message translates to:
  /// **'Faltan datos'**
  String get approvalsStatusWaitingData;

  /// No description provided for @approvalsStatusUnknownOutcome.
  ///
  /// In es, this message translates to:
  /// **'Resultado desconocido'**
  String get approvalsStatusUnknownOutcome;

  /// No description provided for @approvalsStatusExecuting.
  ///
  /// In es, this message translates to:
  /// **'En ejecución'**
  String get approvalsStatusExecuting;

  /// No description provided for @approvalsStatusExecuted.
  ///
  /// In es, this message translates to:
  /// **'Ejecutada'**
  String get approvalsStatusExecuted;

  /// No description provided for @approvalsStatusRejected.
  ///
  /// In es, this message translates to:
  /// **'Rechazada'**
  String get approvalsStatusRejected;

  /// No description provided for @approvalsStatusReconciledNotExecuted.
  ///
  /// In es, this message translates to:
  /// **'Confirmada como no ejecutada'**
  String get approvalsStatusReconciledNotExecuted;

  /// No description provided for @approvalsApproveAction.
  ///
  /// In es, this message translates to:
  /// **'Aprobar'**
  String get approvalsApproveAction;

  /// No description provided for @approvalsApproveEditedAction.
  ///
  /// In es, this message translates to:
  /// **'Aprobar con cambios'**
  String get approvalsApproveEditedAction;

  /// No description provided for @approvalsRejectAction.
  ///
  /// In es, this message translates to:
  /// **'Rechazar'**
  String get approvalsRejectAction;

  /// No description provided for @approvalsTaintedNotice.
  ///
  /// In es, this message translates to:
  /// **'Incluye contenido externo protegido.'**
  String get approvalsTaintedNotice;

  /// No description provided for @approvalsClassificationLabel.
  ///
  /// In es, this message translates to:
  /// **'Clasificación'**
  String get approvalsClassificationLabel;

  /// No description provided for @approvalsTargetLabel.
  ///
  /// In es, this message translates to:
  /// **'Destino'**
  String get approvalsTargetLabel;

  /// No description provided for @approvalsPunycodeWarning.
  ///
  /// In es, this message translates to:
  /// **'Aviso de seguridad: el destino usa caracteres especiales (Punycode) o no coincide con el texto visible.'**
  String get approvalsPunycodeWarning;

  /// No description provided for @approvalsIntegrityMismatchError.
  ///
  /// In es, this message translates to:
  /// **'Aviso de seguridad: la firma de integridad de los datos no coincide. Aprobar está desactivado.'**
  String get approvalsIntegrityMismatchError;

  /// No description provided for @approvalsEditableFieldsTitle.
  ///
  /// In es, this message translates to:
  /// **'Campos editables'**
  String get approvalsEditableFieldsTitle;

  /// No description provided for @approvalsInquiryPromptLabel.
  ///
  /// In es, this message translates to:
  /// **'Pregunta pendiente'**
  String get approvalsInquiryPromptLabel;

  /// No description provided for @approvalsInquiryInputLabel.
  ///
  /// In es, this message translates to:
  /// **'Tu respuesta'**
  String get approvalsInquiryInputLabel;

  /// No description provided for @approvalsInquiryInputHint.
  ///
  /// In es, this message translates to:
  /// **'Escribe la aclaración para continuar'**
  String get approvalsInquiryInputHint;

  /// No description provided for @approvalsInquirySubmitAction.
  ///
  /// In es, this message translates to:
  /// **'Enviar respuesta'**
  String get approvalsInquirySubmitAction;

  /// No description provided for @approvalsUnknownOutcomeWarning.
  ///
  /// In es, this message translates to:
  /// **'No pudimos confirmar si esta acción se completó fuera de Nuka. Nuka no la reintentará automáticamente.'**
  String get approvalsUnknownOutcomeWarning;

  /// No description provided for @approvalsEvidenceNoteLabel.
  ///
  /// In es, this message translates to:
  /// **'Nota de comprobación sin datos personales (opcional)'**
  String get approvalsEvidenceNoteLabel;

  /// No description provided for @approvalsEvidenceNoteHint.
  ///
  /// In es, this message translates to:
  /// **'Ej.: revisada bandeja de enviados'**
  String get approvalsEvidenceNoteHint;

  /// No description provided for @approvalsReconcileExecutedAction.
  ///
  /// In es, this message translates to:
  /// **'Confirmar que se ejecutó'**
  String get approvalsReconcileExecutedAction;

  /// No description provided for @approvalsReconcileNotExecutedAction.
  ///
  /// In es, this message translates to:
  /// **'Confirmar que no se ejecutó'**
  String get approvalsReconcileNotExecutedAction;

  /// No description provided for @approvalsErrorIntegrityMismatch.
  ///
  /// In es, this message translates to:
  /// **'La verificación de integridad falló. No se envió ninguna firma.'**
  String get approvalsErrorIntegrityMismatch;

  /// No description provided for @approvalsErrorUnprocessableEdit.
  ///
  /// In es, this message translates to:
  /// **'El cambio solicitado no es válido. Revisa los campos editados.'**
  String get approvalsErrorUnprocessableEdit;

  /// No description provided for @approvalsErrorUnauthorized.
  ///
  /// In es, this message translates to:
  /// **'Autorización rechazada. Comprueba tu sesión o dispositivo.'**
  String get approvalsErrorUnauthorized;

  /// No description provided for @approvalsErrorConflict.
  ///
  /// In es, this message translates to:
  /// **'El estado de la acción cambió. Actualiza la bandeja.'**
  String get approvalsErrorConflict;

  /// No description provided for @approvalsErrorRateLimited.
  ///
  /// In es, this message translates to:
  /// **'Demasiados intentos. Espera un momento e inténtalo de nuevo.'**
  String get approvalsErrorRateLimited;

  /// No description provided for @approvalsErrorSignerUnavailable.
  ///
  /// In es, this message translates to:
  /// **'El almacenamiento seguro de claves no está disponible en esta plataforma.'**
  String get approvalsErrorSignerUnavailable;

  /// No description provided for @approvalsErrorSessionRequired.
  ///
  /// In es, this message translates to:
  /// **'Debes vincular y autenticar este dispositivo antes de firmar.'**
  String get approvalsErrorSessionRequired;

  /// No description provided for @approvalsErrorInvalidState.
  ///
  /// In es, this message translates to:
  /// **'Esta acción ya no permite esta operación.'**
  String get approvalsErrorInvalidState;

  /// No description provided for @approvalsErrorInvalidInput.
  ///
  /// In es, this message translates to:
  /// **'Introduce una respuesta válida antes de continuar.'**
  String get approvalsErrorInvalidInput;

  /// No description provided for @approvalsErrorNetworkOrServer.
  ///
  /// In es, this message translates to:
  /// **'No se pudo completar la operación con el servidor.'**
  String get approvalsErrorNetworkOrServer;

  /// No description provided for @approvalsTechActionId.
  ///
  /// In es, this message translates to:
  /// **'ID de acción'**
  String get approvalsTechActionId;

  /// No description provided for @approvalsTechToolName.
  ///
  /// In es, this message translates to:
  /// **'Herramienta'**
  String get approvalsTechToolName;

  /// No description provided for @approvalsTechOriginalHash.
  ///
  /// In es, this message translates to:
  /// **'Hash original SHA-256'**
  String get approvalsTechOriginalHash;

  /// No description provided for @approvalsTechExpiresAt.
  ///
  /// In es, this message translates to:
  /// **'Caduca'**
  String get approvalsTechExpiresAt;

  /// No description provided for @packsRefreshTooltip.
  ///
  /// In es, this message translates to:
  /// **'Actualizar módulos y reglas'**
  String get packsRefreshTooltip;

  /// No description provided for @packsSkuLabel.
  ///
  /// In es, this message translates to:
  /// **'Edición (SKU)'**
  String get packsSkuLabel;

  /// No description provided for @packsActiveTitle.
  ///
  /// In es, this message translates to:
  /// **'Packs activos'**
  String get packsActiveTitle;

  /// No description provided for @packsNoActivePacks.
  ///
  /// In es, this message translates to:
  /// **'No hay packs activos registrados.'**
  String get packsNoActivePacks;

  /// No description provided for @packsB2bBoundaryNotice.
  ///
  /// In es, this message translates to:
  /// **'Límite B2B (sku-b2b-f40): el módulo pack-domotics está excluido y no está disponible en esta edición.'**
  String get packsB2bBoundaryNotice;

  /// No description provided for @packsLanguagesTitle.
  ///
  /// In es, this message translates to:
  /// **'Idiomas disponibles'**
  String get packsLanguagesTitle;

  /// No description provided for @packsNoLanguages.
  ///
  /// In es, this message translates to:
  /// **'No hay idiomas configurados.'**
  String get packsNoLanguages;

  /// No description provided for @packsStatusNative.
  ///
  /// In es, this message translates to:
  /// **'Nativo'**
  String get packsStatusNative;

  /// No description provided for @packsStatusUnavailable.
  ///
  /// In es, this message translates to:
  /// **'No disponible'**
  String get packsStatusUnavailable;

  /// No description provided for @packsStatusVerified.
  ///
  /// In es, this message translates to:
  /// **'Verificado'**
  String get packsStatusVerified;

  /// No description provided for @packsStatusPending.
  ///
  /// In es, this message translates to:
  /// **'Pendiente'**
  String get packsStatusPending;

  /// No description provided for @packsRulesLimitWarning.
  ///
  /// In es, this message translates to:
  /// **'Límite alcanzado: tienes 64 reglas de contexto activas (máximo permitido). Elimina una regla antes de añadir otra.'**
  String get packsRulesLimitWarning;

  /// No description provided for @packsAddRuleAction.
  ///
  /// In es, this message translates to:
  /// **'Añadir regla'**
  String get packsAddRuleAction;

  /// No description provided for @packsRuleDialogTitle.
  ///
  /// In es, this message translates to:
  /// **'Nueva regla de contexto'**
  String get packsRuleDialogTitle;

  /// No description provided for @packsRuleIdLabel.
  ///
  /// In es, this message translates to:
  /// **'Identificador de regla (opcional)'**
  String get packsRuleIdLabel;

  /// No description provided for @packsRuleIdHint.
  ///
  /// In es, this message translates to:
  /// **'Ej.: rule_night'**
  String get packsRuleIdHint;

  /// No description provided for @packsAutonomyLevelLabel.
  ///
  /// In es, this message translates to:
  /// **'Nivel máximo de autonomía'**
  String get packsAutonomyLevelLabel;

  /// No description provided for @packsQuietHoursLabel.
  ///
  /// In es, this message translates to:
  /// **'Horario de silencio (opcional)'**
  String get packsQuietHoursLabel;

  /// No description provided for @packsQuietHoursHint.
  ///
  /// In es, this message translates to:
  /// **'Ej.: 22:00-07:00 o JSON'**
  String get packsQuietHoursHint;

  /// No description provided for @packsQuietHoursPrefix.
  ///
  /// In es, this message translates to:
  /// **'Silencio'**
  String get packsQuietHoursPrefix;

  /// No description provided for @packsErrorInvalidAutonomyLevel.
  ///
  /// In es, this message translates to:
  /// **'El nivel de autonomía debe ser L0, L1, L2 o L3.'**
  String get packsErrorInvalidAutonomyLevel;

  /// No description provided for @packsErrorUnexpected.
  ///
  /// In es, this message translates to:
  /// **'No se pudieron actualizar los módulos y reglas. Inténtalo de nuevo.'**
  String get packsErrorUnexpected;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'es'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'es':
      return AppLocalizationsEs();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
