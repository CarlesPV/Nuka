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
}
