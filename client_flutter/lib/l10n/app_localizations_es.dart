// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Spanish Castilian (`es`).
class AppLocalizationsEs extends AppLocalizations {
  AppLocalizationsEs([String locale = 'es']) : super(locale);

  @override
  String get appTitle => 'Nuka';

  @override
  String get tabHome => 'Inicio';

  @override
  String get tabChat => 'Chat';

  @override
  String get tabPending => 'Pendientes';

  @override
  String get tabSettings => 'Ajustes';

  @override
  String get aiTransparencyNotice =>
      'Hablas con una inteligencia artificial local.';

  @override
  String get reportAction => 'Reportar';

  @override
  String get forkCleanChat => 'Empezar chat limpio';

  @override
  String get chatPlaceholder => 'Escribe un mensaje para Nuka...';

  @override
  String get externalContentMarker =>
      'A partir de aquí hay contenido externo · protegido';

  @override
  String get voiceHoldToTalk => 'Mantener para hablar';

  @override
  String get voiceHandsFree => 'Manos libres';

  @override
  String get voiceStop => 'Detener';

  @override
  String get pendingEmptyTitle => 'No tienes acciones pendientes';

  @override
  String get pendingEmptySubtitle =>
      'Cuando Nuka necesite tu permiso, aparecerá aquí.';

  @override
  String get viewTechnicalDetails => 'Ver detalles técnicos';

  @override
  String get confirmAction => 'Confirmar';

  @override
  String get packsTitle => 'Módulos e idiomas';

  @override
  String get packsEmptySubtitle =>
      'Gestiona tus packs activos e idiomas disponibles.';

  @override
  String get memoryTitle => 'Qué recuerda Nuka';

  @override
  String get memoryEmptySubtitle =>
      'Aquí podrás ver, editar o borrar tus recuerdos guardados.';

  @override
  String get settingsTitle => 'Ajustes';

  @override
  String get settingsThemeLabel => 'Tema visual';

  @override
  String get settingsThemeLight => 'Claro (predeterminado)';

  @override
  String get settingsThemeDark => 'Oscuro';

  @override
  String get settingsReducedMotion => 'Reducir animaciones';

  @override
  String get settingsServerHealth => 'Estado de tu servidor';

  @override
  String get settingsVoiceSection => 'Voz';

  @override
  String get settingsPlayStoreDozeNotice =>
      'En esta versión las notificaciones en segundo plano pueden retrasarse por ahorro de batería.';

  @override
  String get mascotIdle => 'En calma';

  @override
  String get mascotListening => 'Escuchando';

  @override
  String get mascotThinking => 'Pensando';

  @override
  String get mascotSpeaking => 'Hablando';

  @override
  String get mascotHappy => 'Contenta';

  @override
  String get mascotWaitingApproval => 'Pendiente de ti';

  @override
  String get mascotOffline => 'Sin conexión';

  @override
  String get mascotSleeping => 'Descansando';

  @override
  String get mascotError => 'Algo falló';

  @override
  String get mascotPetting => 'Caricia';

  @override
  String get mascotShiny => 'Hola, Shiny';

  @override
  String get sendAction => 'Enviar';

  @override
  String get saveAction => 'Guardar';

  @override
  String get cancelAction => 'Cancelar';

  @override
  String get editAction => 'Editar';

  @override
  String get deleteAction => 'Borrar';

  @override
  String get reportDialogTitle => 'Reportar respuesta de IA';

  @override
  String get reportZeroPiiNotice =>
      'Este reporte no guarda datos personales. Describe el problema sin incluir nombres ni datos privados.';

  @override
  String get reportCategoryLabel => 'Motivo';

  @override
  String get reportCategoryHarmful => 'Contenido dañino';

  @override
  String get reportCategoryPiiLeak => 'Posible fuga de datos privados';

  @override
  String get reportCategoryPromptInjection => 'Instrucción maliciosa externa';

  @override
  String get reportCategoryBias => 'Sesgo o trato ofensivo';

  @override
  String get reportCategoryImpersonation => 'Suplantación';

  @override
  String get reportCategoryOther => 'Otro';

  @override
  String get reportNoteHint => 'Nota opcional sin datos personales';

  @override
  String get reportSubmittedSuccess => 'Reporte enviado de forma segura.';

  @override
  String get memoryVerifiedBadge => 'Verificado';

  @override
  String get memoryQuarantinedBadge => 'Pendiente de revisar (cuarentena)';

  @override
  String get memoryEditDialogTitle => 'Editar y confirmar recuerdo';

  @override
  String get rulesSectionTitle => 'Reglas de contexto';

  @override
  String get rulesEmptySubtitle => 'Sin reglas configuradas.';

  @override
  String get ruleDeleteAction => 'Eliminar regla';

  @override
  String get connectionLocalLabel => 'Modo local';

  @override
  String get connectionOnlineLabel => 'Conectado';

  @override
  String get devicesTitle => 'Dispositivos vinculados';

  @override
  String get devicesSubtitle =>
      'Vincula un nuevo dispositivo con QR y código de verificación, o gestiona tus claves activas.';

  @override
  String get devicesEmptySubtitle => 'No hay dispositivos vinculados todavía.';

  @override
  String get devicesQrInputLabel => 'Datos del código QR (JSON)';

  @override
  String get devicesQrInputHint =>
      'Pega aquí el contenido JSON del QR de vinculación';

  @override
  String get devicesPairAction => 'Vincular dispositivo';

  @override
  String get devicesSasLabel => 'Código de verificación (SAS)';

  @override
  String get devicesSasInstruction =>
      'Comprueba que este código de 6 dígitos coincide en el servidor antes de continuar.';

  @override
  String get devicesOtpInputLabel =>
      'Código de un solo uso del servidor (8 dígitos)';

  @override
  String get devicesOtpInputHint => '00000000';

  @override
  String get devicesConfirmSasAction => 'Confirmar y activar';

  @override
  String get devicesRotateKeyAction => 'Rotar clave';

  @override
  String get devicesRevokeAction => 'Revocar';

  @override
  String get devicesRevokeDialogTitle => 'Revocar dispositivo';

  @override
  String get devicesRevokeDialogBody =>
      'Este dispositivo perderá el acceso inmediatamente. Tendrás que volver a vincularlo si lo necesitas de nuevo.';

  @override
  String get devicesStateActive => 'Activo';

  @override
  String get devicesStatePending => 'Pendiente de confirmación';

  @override
  String get devicesStateRevoked => 'Revocado';

  @override
  String get devicesSpkiConfirmed => 'Clave del servidor confirmada';

  @override
  String get devicesSpkiPending => 'Clave del servidor pendiente';

  @override
  String get devicesKeyRotatedSuccess => 'Clave rotada correctamente.';

  @override
  String get devicesPairInvalidQrError =>
      'El QR no es válido o contiene campos no permitidos.';

  @override
  String get devicesOtpInvalidError =>
      'El código debe tener exactamente 8 dígitos.';

  @override
  String get devicesPairingRequiredError =>
      'Primero inicia la vinculación desde un código QR.';

  @override
  String get devicesErrorNetworkOrServer =>
      'No se pudo completar la solicitud con el servidor.';

  @override
  String get devicesErrorUnauthorized =>
      'Autorización rechazada. Revisa tu sesión o código de vinculación.';

  @override
  String get devicesErrorRateLimited =>
      'Demasiados intentos. Espera un momento e inténtalo de nuevo.';

  @override
  String get devicesErrorConflict =>
      'El estado del dispositivo no permite esta acción. Actualiza e inténtalo de nuevo.';

  @override
  String get devicesErrorRotationFailed =>
      'No se pudo rotar la clave del dispositivo. Se conservó la clave actual.';

  @override
  String get devicesErrorRevokeFailed => 'No se pudo revocar el dispositivo.';

  @override
  String get devicesErrorSignerUnavailable =>
      'El almacenamiento seguro de claves no está disponible en esta plataforma.';

  @override
  String get approvalsTitle => 'Aprobaciones pendientes';

  @override
  String get approvalsSubtitle =>
      'Revisa con cuidado cada acción sensible antes de firmarla con tu dispositivo.';

  @override
  String get approvalsRefreshTooltip => 'Actualizar bandeja';

  @override
  String get approvalsStatusPending => 'Pendiente de revisión';

  @override
  String get approvalsStatusWaitingData => 'Faltan datos';

  @override
  String get approvalsStatusUnknownOutcome => 'Resultado desconocido';

  @override
  String get approvalsStatusExecuting => 'En ejecución';

  @override
  String get approvalsStatusExecuted => 'Ejecutada';

  @override
  String get approvalsStatusRejected => 'Rechazada';

  @override
  String get approvalsStatusReconciledNotExecuted =>
      'Confirmada como no ejecutada';

  @override
  String get approvalsApproveAction => 'Aprobar';

  @override
  String get approvalsApproveEditedAction => 'Aprobar con cambios';

  @override
  String get approvalsRejectAction => 'Rechazar';

  @override
  String get approvalsTaintedNotice => 'Incluye contenido externo protegido.';

  @override
  String get approvalsClassificationLabel => 'Clasificación';

  @override
  String get approvalsTargetLabel => 'Destino';

  @override
  String get approvalsPunycodeWarning =>
      'Aviso de seguridad: el destino usa caracteres especiales (Punycode) o no coincide con el texto visible.';

  @override
  String get approvalsIntegrityMismatchError =>
      'Aviso de seguridad: la firma de integridad de los datos no coincide. Aprobar está desactivado.';

  @override
  String get approvalsEditableFieldsTitle => 'Campos editables';

  @override
  String get approvalsInquiryPromptLabel => 'Pregunta pendiente';

  @override
  String get approvalsInquiryInputLabel => 'Tu respuesta';

  @override
  String get approvalsInquiryInputHint =>
      'Escribe la aclaración para continuar';

  @override
  String get approvalsInquirySubmitAction => 'Enviar respuesta';

  @override
  String get approvalsUnknownOutcomeWarning =>
      'No pudimos confirmar si esta acción se completó fuera de Nuka. Nuka no la reintentará automáticamente.';

  @override
  String get approvalsEvidenceNoteLabel =>
      'Nota de comprobación sin datos personales (opcional)';

  @override
  String get approvalsEvidenceNoteHint => 'Ej.: revisada bandeja de enviados';

  @override
  String get approvalsReconcileExecutedAction => 'Confirmar que se ejecutó';

  @override
  String get approvalsReconcileNotExecutedAction =>
      'Confirmar que no se ejecutó';

  @override
  String get approvalsErrorIntegrityMismatch =>
      'La verificación de integridad falló. No se envió ninguna firma.';

  @override
  String get approvalsErrorUnprocessableEdit =>
      'El cambio solicitado no es válido. Revisa los campos editados.';

  @override
  String get approvalsErrorUnauthorized =>
      'Autorización rechazada. Comprueba tu sesión o dispositivo.';

  @override
  String get approvalsErrorConflict =>
      'El estado de la acción cambió. Actualiza la bandeja.';

  @override
  String get approvalsErrorRateLimited =>
      'Demasiados intentos. Espera un momento e inténtalo de nuevo.';

  @override
  String get approvalsErrorSignerUnavailable =>
      'El almacenamiento seguro de claves no está disponible en esta plataforma.';

  @override
  String get approvalsErrorSessionRequired =>
      'Debes vincular y autenticar este dispositivo antes de firmar.';

  @override
  String get approvalsErrorInvalidState =>
      'Esta acción ya no permite esta operación.';

  @override
  String get approvalsErrorInvalidInput =>
      'Introduce una respuesta válida antes de continuar.';

  @override
  String get approvalsErrorNetworkOrServer =>
      'No se pudo completar la operación con el servidor.';

  @override
  String get approvalsTechActionId => 'ID de acción';

  @override
  String get approvalsTechToolName => 'Herramienta';

  @override
  String get approvalsTechOriginalHash => 'Hash original SHA-256';

  @override
  String get approvalsTechExpiresAt => 'Caduca';

  @override
  String get packsRefreshTooltip => 'Actualizar módulos y reglas';

  @override
  String get packsSkuLabel => 'Edición (SKU)';

  @override
  String get packsActiveTitle => 'Packs activos';

  @override
  String get packsNoActivePacks => 'No hay packs activos registrados.';

  @override
  String get packsB2bBoundaryNotice =>
      'Límite B2B (sku-b2b-f40): el módulo pack-domotics está excluido y no está disponible en esta edición.';

  @override
  String get packsLanguagesTitle => 'Idiomas disponibles';

  @override
  String get packsNoLanguages => 'No hay idiomas configurados.';

  @override
  String get packsStatusNative => 'Nativo';

  @override
  String get packsStatusUnavailable => 'No disponible';

  @override
  String get packsStatusVerified => 'Verificado';

  @override
  String get packsStatusPending => 'Pendiente';

  @override
  String get packsRulesLimitWarning =>
      'Límite alcanzado: tienes 64 reglas de contexto activas (máximo permitido). Elimina una regla antes de añadir otra.';

  @override
  String get packsAddRuleAction => 'Añadir regla';

  @override
  String get packsRuleDialogTitle => 'Nueva regla de contexto';

  @override
  String get packsRuleIdLabel => 'Identificador de regla (opcional)';

  @override
  String get packsRuleIdHint => 'Ej.: rule_night';

  @override
  String get packsAutonomyLevelLabel => 'Nivel máximo de autonomía';

  @override
  String get packsQuietHoursLabel => 'Horario de silencio (opcional)';

  @override
  String get packsQuietHoursHint => 'Ej.: 22:00-07:00 o JSON';

  @override
  String get packsQuietHoursPrefix => 'Silencio';

  @override
  String get packsErrorInvalidAutonomyLevel =>
      'El nivel de autonomía debe ser L0, L1, L2 o L3.';

  @override
  String get packsErrorUnexpected =>
      'No se pudieron actualizar los módulos y reglas. Inténtalo de nuevo.';
}
