import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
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
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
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
