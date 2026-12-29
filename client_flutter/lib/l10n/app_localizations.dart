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
