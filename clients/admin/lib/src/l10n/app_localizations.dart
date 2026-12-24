import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_it.dart';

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
  AppLocalizations(String locale) : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate = _AppLocalizationsDelegate();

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
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates = <LocalizationsDelegate<dynamic>>[
    delegate,
    GlobalMaterialLocalizations.delegate,
    GlobalCupertinoLocalizations.delegate,
    GlobalWidgetsLocalizations.delegate,
  ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[Locale('en'), Locale('it')];

  /// No description provided for @appTitle.
  ///
  /// In en, this message translates to:
  /// **'OpenSASE Admin'**
  String get appTitle;

  /// No description provided for @navOverview.
  ///
  /// In en, this message translates to:
  /// **'Overview'**
  String get navOverview;

  /// No description provided for @navTenants.
  ///
  /// In en, this message translates to:
  /// **'Tenants'**
  String get navTenants;

  /// No description provided for @navUsers.
  ///
  /// In en, this message translates to:
  /// **'Users'**
  String get navUsers;

  /// No description provided for @navPolicy.
  ///
  /// In en, this message translates to:
  /// **'Policy'**
  String get navPolicy;

  /// No description provided for @navPolicyTest.
  ///
  /// In en, this message translates to:
  /// **'Policy test'**
  String get navPolicyTest;

  /// No description provided for @navPrivateApps.
  ///
  /// In en, this message translates to:
  /// **'Private apps'**
  String get navPrivateApps;

  /// No description provided for @navConnectors.
  ///
  /// In en, this message translates to:
  /// **'Connectors'**
  String get navConnectors;

  /// No description provided for @navDevices.
  ///
  /// In en, this message translates to:
  /// **'Devices'**
  String get navDevices;

  /// No description provided for @navEdges.
  ///
  /// In en, this message translates to:
  /// **'Edges'**
  String get navEdges;

  /// No description provided for @navStatus.
  ///
  /// In en, this message translates to:
  /// **'Status'**
  String get navStatus;

  /// No description provided for @navActivity.
  ///
  /// In en, this message translates to:
  /// **'Activity'**
  String get navActivity;

  /// No description provided for @navSettings.
  ///
  /// In en, this message translates to:
  /// **'Settings'**
  String get navSettings;

  /// No description provided for @actionSave.
  ///
  /// In en, this message translates to:
  /// **'Save'**
  String get actionSave;

  /// No description provided for @actionCancel.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get actionCancel;

  /// No description provided for @actionDelete.
  ///
  /// In en, this message translates to:
  /// **'Delete'**
  String get actionDelete;

  /// No description provided for @actionAdd.
  ///
  /// In en, this message translates to:
  /// **'Add'**
  String get actionAdd;

  /// No description provided for @actionEdit.
  ///
  /// In en, this message translates to:
  /// **'Edit'**
  String get actionEdit;

  /// No description provided for @actionCreate.
  ///
  /// In en, this message translates to:
  /// **'Create'**
  String get actionCreate;

  /// No description provided for @actionRevoke.
  ///
  /// In en, this message translates to:
  /// **'Revoke'**
  String get actionRevoke;

  /// No description provided for @actionRefresh.
  ///
  /// In en, this message translates to:
  /// **'Refresh'**
  String get actionRefresh;

  /// No description provided for @actionReload.
  ///
  /// In en, this message translates to:
  /// **'Discard changes'**
  String get actionReload;

  /// No description provided for @actionClose.
  ///
  /// In en, this message translates to:
  /// **'Close'**
  String get actionClose;

  /// No description provided for @actionCopy.
  ///
  /// In en, this message translates to:
  /// **'Copy'**
  String get actionCopy;

  /// No description provided for @actionLogout.
  ///
  /// In en, this message translates to:
  /// **'Sign out'**
  String get actionLogout;

  /// No description provided for @actionMoveUp.
  ///
  /// In en, this message translates to:
  /// **'Move up'**
  String get actionMoveUp;

  /// No description provided for @actionMoveDown.
  ///
  /// In en, this message translates to:
  /// **'Move down'**
  String get actionMoveDown;

  /// No description provided for @msgCopied.
  ///
  /// In en, this message translates to:
  /// **'Copied to the clipboard'**
  String get msgCopied;

  /// No description provided for @msgSaved.
  ///
  /// In en, this message translates to:
  /// **'Saved. Device snapshots are being recompiled.'**
  String get msgSaved;

  /// No description provided for @msgError.
  ///
  /// In en, this message translates to:
  /// **'Error: {error}'**
  String msgError(String error);

  /// No description provided for @msgSessionExpired.
  ///
  /// In en, this message translates to:
  /// **'The admin token was rejected. Sign in again.'**
  String get msgSessionExpired;

  /// No description provided for @emptyNothingHere.
  ///
  /// In en, this message translates to:
  /// **'Nothing here yet'**
  String get emptyNothingHere;

  /// No description provided for @emptyNoTenant.
  ///
  /// In en, this message translates to:
  /// **'Create or select a tenant first.'**
  String get emptyNoTenant;

  /// No description provided for @tenantPicker.
  ///
  /// In en, this message translates to:
  /// **'Tenant'**
  String get tenantPicker;

  /// No description provided for @loginTitle.
  ///
  /// In en, this message translates to:
  /// **'OpenSASE administration'**
  String get loginTitle;

  /// No description provided for @loginSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Paste the admin token of this Control Plane.'**
  String get loginSubtitle;

  /// No description provided for @loginToken.
  ///
  /// In en, this message translates to:
  /// **'Admin token'**
  String get loginToken;

  /// No description provided for @loginRemember.
  ///
  /// In en, this message translates to:
  /// **'Remember for this tab'**
  String get loginRemember;

  /// No description provided for @loginRememberHint.
  ///
  /// In en, this message translates to:
  /// **'Kept in this tab\'s session storage until the tab is closed. Otherwise the token stays in memory only.'**
  String get loginRememberHint;

  /// No description provided for @loginSubmit.
  ///
  /// In en, this message translates to:
  /// **'Sign in'**
  String get loginSubmit;

  /// No description provided for @loginFailed.
  ///
  /// In en, this message translates to:
  /// **'Sign-in failed: {error}'**
  String loginFailed(String error);

  /// No description provided for @loginTokenRequired.
  ///
  /// In en, this message translates to:
  /// **'Enter the admin token'**
  String get loginTokenRequired;

  /// No description provided for @fieldId.
  ///
  /// In en, this message translates to:
  /// **'ID'**
  String get fieldId;

  /// No description provided for @fieldIdOptional.
  ///
  /// In en, this message translates to:
  /// **'ID (optional, generated if empty)'**
  String get fieldIdOptional;

  /// No description provided for @fieldName.
  ///
  /// In en, this message translates to:
  /// **'Name'**
  String get fieldName;

  /// No description provided for @fieldEmail.
  ///
  /// In en, this message translates to:
  /// **'Email'**
  String get fieldEmail;

  /// No description provided for @fieldGroup.
  ///
  /// In en, this message translates to:
  /// **'Group'**
  String get fieldGroup;

  /// No description provided for @fieldUser.
  ///
  /// In en, this message translates to:
  /// **'User'**
  String get fieldUser;

  /// No description provided for @fieldPlatform.
  ///
  /// In en, this message translates to:
  /// **'Platform'**
  String get fieldPlatform;

  /// No description provided for @fieldCreated.
  ///
  /// In en, this message translates to:
  /// **'Created'**
  String get fieldCreated;

  /// No description provided for @fieldLastSeen.
  ///
  /// In en, this message translates to:
  /// **'Last seen'**
  String get fieldLastSeen;

  /// No description provided for @fieldStatus.
  ///
  /// In en, this message translates to:
  /// **'Status'**
  String get fieldStatus;

  /// No description provided for @fieldInvalidId.
  ///
  /// In en, this message translates to:
  /// **'Letters, digits, \'.\', \'_\' and \'-\'; must start with a letter or digit'**
  String get fieldInvalidId;

  /// No description provided for @fieldRequired.
  ///
  /// In en, this message translates to:
  /// **'Required'**
  String get fieldRequired;

  /// No description provided for @statusRevoked.
  ///
  /// In en, this message translates to:
  /// **'Revoked'**
  String get statusRevoked;

  /// No description provided for @statusActive.
  ///
  /// In en, this message translates to:
  /// **'Active'**
  String get statusActive;

  /// No description provided for @statusOnline.
  ///
  /// In en, this message translates to:
  /// **'Online'**
  String get statusOnline;

  /// No description provided for @statusOffline.
  ///
  /// In en, this message translates to:
  /// **'Offline'**
  String get statusOffline;

  /// No description provided for @never.
  ///
  /// In en, this message translates to:
  /// **'never'**
  String get never;

  /// No description provided for @tenantsCreate.
  ///
  /// In en, this message translates to:
  /// **'New tenant'**
  String get tenantsCreate;

  /// No description provided for @usersCreate.
  ///
  /// In en, this message translates to:
  /// **'New user'**
  String get usersCreate;

  /// No description provided for @usersProvisioningKey.
  ///
  /// In en, this message translates to:
  /// **'Provisioning key'**
  String get usersProvisioningKey;

  /// No description provided for @provTitle.
  ///
  /// In en, this message translates to:
  /// **'Provisioning key for {user}'**
  String provTitle(String user);

  /// No description provided for @provMaxUses.
  ///
  /// In en, this message translates to:
  /// **'Max uses'**
  String get provMaxUses;

  /// No description provided for @provValidHours.
  ///
  /// In en, this message translates to:
  /// **'Valid for (hours)'**
  String get provValidHours;

  /// No description provided for @provGenerate.
  ///
  /// In en, this message translates to:
  /// **'Generate'**
  String get provGenerate;

  /// No description provided for @provShownOnce.
  ///
  /// In en, this message translates to:
  /// **'This key is shown only once. Copy it or let the user scan the QR code now.'**
  String get provShownOnce;

  /// No description provided for @provExpires.
  ///
  /// In en, this message translates to:
  /// **'Expires {time}'**
  String provExpires(String time);

  /// No description provided for @provNoControlUrl.
  ///
  /// In en, this message translates to:
  /// **'Set the control URL with its #sha256= pin in Settings to show an enrollment QR code.'**
  String get provNoControlUrl;

  /// No description provided for @provScan.
  ///
  /// In en, this message translates to:
  /// **'Scan with the OpenSASE app to enroll'**
  String get provScan;

  /// No description provided for @provLink.
  ///
  /// In en, this message translates to:
  /// **'Enrollment link'**
  String get provLink;

  /// No description provided for @settingsControlUrl.
  ///
  /// In en, this message translates to:
  /// **'Control URL for enrollment'**
  String get settingsControlUrl;

  /// No description provided for @settingsControlUrlHint.
  ///
  /// In en, this message translates to:
  /// **'https://cp.example.com:9443#sha256=<root CA SHA-256>'**
  String get settingsControlUrlHint;

  /// No description provided for @settingsControlUrlHelp.
  ///
  /// In en, this message translates to:
  /// **'Put into enrollment QR codes. The #sha256= fragment pins the provider root CA (opensasectl prints it).'**
  String get settingsControlUrlHelp;

  /// No description provided for @settingsUseOrigin.
  ///
  /// In en, this message translates to:
  /// **'Use this origin'**
  String get settingsUseOrigin;

  /// No description provided for @settingsTokenInfo.
  ///
  /// In en, this message translates to:
  /// **'The admin token is held in memory, and in this tab\'s session storage only if you chose so at sign-in. It is never written to local storage.'**
  String get settingsTokenInfo;

  /// No description provided for @policyTabForm.
  ///
  /// In en, this message translates to:
  /// **'Form'**
  String get policyTabForm;

  /// No description provided for @policyTabJson.
  ///
  /// In en, this message translates to:
  /// **'JSON'**
  String get policyTabJson;

  /// No description provided for @policyGeneral.
  ///
  /// In en, this message translates to:
  /// **'General'**
  String get policyGeneral;

  /// No description provided for @policyDefaultAction.
  ///
  /// In en, this message translates to:
  /// **'Default action'**
  String get policyDefaultAction;

  /// No description provided for @policyNotSet.
  ///
  /// In en, this message translates to:
  /// **'Not set (server default)'**
  String get policyNotSet;

  /// No description provided for @policyAllowUserRules.
  ///
  /// In en, this message translates to:
  /// **'Allow user rules'**
  String get policyAllowUserRules;

  /// No description provided for @policyAllowUserRulesHelp.
  ///
  /// In en, this message translates to:
  /// **'Users may add personal rules and per-app policies below the tenant layer.'**
  String get policyAllowUserRulesHelp;

  /// No description provided for @policyLockdown.
  ///
  /// In en, this message translates to:
  /// **'Lockdown'**
  String get policyLockdown;

  /// No description provided for @policyLockdownHelp.
  ///
  /// In en, this message translates to:
  /// **'Apps without a tenant app policy are blocked; user rules can only block.'**
  String get policyLockdownHelp;

  /// No description provided for @policyRules.
  ///
  /// In en, this message translates to:
  /// **'Tenant rules'**
  String get policyRules;

  /// No description provided for @policyRulesHelp.
  ///
  /// In en, this message translates to:
  /// **'Evaluated by priority, lowest first; the first match wins. All filled match fields must match.'**
  String get policyRulesHelp;

  /// No description provided for @policyApps.
  ///
  /// In en, this message translates to:
  /// **'Per-app policies'**
  String get policyApps;

  /// No description provided for @policyAppsHelp.
  ///
  /// In en, this message translates to:
  /// **'Mandatory verdicts per Android package and network.'**
  String get policyAppsHelp;

  /// No description provided for @policyDns.
  ///
  /// In en, this message translates to:
  /// **'DNS'**
  String get policyDns;

  /// No description provided for @policyBlockResponse.
  ///
  /// In en, this message translates to:
  /// **'Block response'**
  String get policyBlockResponse;

  /// No description provided for @policyBlocklists.
  ///
  /// In en, this message translates to:
  /// **'Blocklists'**
  String get policyBlocklists;

  /// No description provided for @policyAllowDomains.
  ///
  /// In en, this message translates to:
  /// **'Allowed domains (override blocklists)'**
  String get policyAllowDomains;

  /// No description provided for @policyBlockDomains.
  ///
  /// In en, this message translates to:
  /// **'Blocked domains'**
  String get policyBlockDomains;

  /// No description provided for @policyDecide.
  ///
  /// In en, this message translates to:
  /// **'Cloud decisions (ask)'**
  String get policyDecide;

  /// No description provided for @policyDecideDefault.
  ///
  /// In en, this message translates to:
  /// **'Decide default'**
  String get policyDecideDefault;

  /// No description provided for @policyDecideBlockDomains.
  ///
  /// In en, this message translates to:
  /// **'Domains blocked by the cloud'**
  String get policyDecideBlockDomains;

  /// No description provided for @policyDecideBlockCidrs.
  ///
  /// In en, this message translates to:
  /// **'CIDRs blocked by the cloud'**
  String get policyDecideBlockCidrs;

  /// No description provided for @policyOnePerLine.
  ///
  /// In en, this message translates to:
  /// **'One per line; \"*.example.com\" also matches example.com'**
  String get policyOnePerLine;

  /// No description provided for @policyJsonInvalid.
  ///
  /// In en, this message translates to:
  /// **'Invalid JSON: {error}'**
  String policyJsonInvalid(String error);

  /// No description provided for @policyJsonLocked.
  ///
  /// In en, this message translates to:
  /// **'The JSON tab has an error. Fix it to edit the form.'**
  String get policyJsonLocked;

  /// No description provided for @policyIssues.
  ///
  /// In en, this message translates to:
  /// **'Fix these problems before saving:'**
  String get policyIssues;

  /// No description provided for @policyServerError.
  ///
  /// In en, this message translates to:
  /// **'The Control Plane rejected the policy: {error}'**
  String policyServerError(String error);

  /// No description provided for @policyUnsaved.
  ///
  /// In en, this message translates to:
  /// **'Unsaved changes'**
  String get policyUnsaved;

  /// No description provided for @ruleNew.
  ///
  /// In en, this message translates to:
  /// **'New rule'**
  String get ruleNew;

  /// No description provided for @ruleEdit.
  ///
  /// In en, this message translates to:
  /// **'Edit rule'**
  String get ruleEdit;

  /// No description provided for @rulePriority.
  ///
  /// In en, this message translates to:
  /// **'Priority'**
  String get rulePriority;

  /// No description provided for @ruleAction.
  ///
  /// In en, this message translates to:
  /// **'Action'**
  String get ruleAction;

  /// No description provided for @ruleLog.
  ///
  /// In en, this message translates to:
  /// **'Log matching flows'**
  String get ruleLog;

  /// No description provided for @ruleDescription.
  ///
  /// In en, this message translates to:
  /// **'Description'**
  String get ruleDescription;

  /// No description provided for @ruleMatch.
  ///
  /// In en, this message translates to:
  /// **'Match'**
  String get ruleMatch;

  /// No description provided for @ruleMatchAny.
  ///
  /// In en, this message translates to:
  /// **'any'**
  String get ruleMatchAny;

  /// No description provided for @matchApps.
  ///
  /// In en, this message translates to:
  /// **'Apps (package names)'**
  String get matchApps;

  /// No description provided for @matchNetworks.
  ///
  /// In en, this message translates to:
  /// **'Networks'**
  String get matchNetworks;

  /// No description provided for @matchProtocols.
  ///
  /// In en, this message translates to:
  /// **'Protocols'**
  String get matchProtocols;

  /// No description provided for @matchCidrs.
  ///
  /// In en, this message translates to:
  /// **'Destination CIDRs'**
  String get matchCidrs;

  /// No description provided for @matchPorts.
  ///
  /// In en, this message translates to:
  /// **'Destination ports'**
  String get matchPorts;

  /// No description provided for @matchPortsHint.
  ///
  /// In en, this message translates to:
  /// **'443, 8000-8080'**
  String get matchPortsHint;

  /// No description provided for @matchDomains.
  ///
  /// In en, this message translates to:
  /// **'Domains'**
  String get matchDomains;

  /// No description provided for @appPackage.
  ///
  /// In en, this message translates to:
  /// **'Package name'**
  String get appPackage;

  /// No description provided for @appNew.
  ///
  /// In en, this message translates to:
  /// **'New app policy'**
  String get appNew;

  /// No description provided for @networkWifi.
  ///
  /// In en, this message translates to:
  /// **'Wi-Fi'**
  String get networkWifi;

  /// No description provided for @networkCellular.
  ///
  /// In en, this message translates to:
  /// **'Mobile data'**
  String get networkCellular;

  /// No description provided for @networkRoaming.
  ///
  /// In en, this message translates to:
  /// **'Roaming'**
  String get networkRoaming;

  /// No description provided for @networkEthernet.
  ///
  /// In en, this message translates to:
  /// **'Ethernet'**
  String get networkEthernet;

  /// No description provided for @networkUnknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown'**
  String get networkUnknown;

  /// No description provided for @actionAllow.
  ///
  /// In en, this message translates to:
  /// **'Allow'**
  String get actionAllow;

  /// No description provided for @actionBlock.
  ///
  /// In en, this message translates to:
  /// **'Block'**
  String get actionBlock;

  /// No description provided for @actionAsk.
  ///
  /// In en, this message translates to:
  /// **'Ask cloud'**
  String get actionAsk;

  /// No description provided for @actionUnset.
  ///
  /// In en, this message translates to:
  /// **'Not set'**
  String get actionUnset;

  /// No description provided for @blocklistNew.
  ///
  /// In en, this message translates to:
  /// **'New blocklist'**
  String get blocklistNew;

  /// No description provided for @blocklistCategory.
  ///
  /// In en, this message translates to:
  /// **'Category'**
  String get blocklistCategory;

  /// No description provided for @blocklistDomainsCount.
  ///
  /// In en, this message translates to:
  /// **'{count} domains'**
  String blocklistDomainsCount(int count);

  /// No description provided for @privateAppsHelp.
  ///
  /// In en, this message translates to:
  /// **'Private apps are reachable by name only, through a Connector group (ZTNA). Saving updates the tenant policy.'**
  String get privateAppsHelp;

  /// No description provided for @privateAppNew.
  ///
  /// In en, this message translates to:
  /// **'New private app'**
  String get privateAppNew;

  /// No description provided for @privateAppEdit.
  ///
  /// In en, this message translates to:
  /// **'Edit private app'**
  String get privateAppEdit;

  /// No description provided for @privateAppPorts.
  ///
  /// In en, this message translates to:
  /// **'TCP ports'**
  String get privateAppPorts;

  /// No description provided for @privateAppUdpPorts.
  ///
  /// In en, this message translates to:
  /// **'UDP ports'**
  String get privateAppUdpPorts;

  /// No description provided for @privateAppConnectorGroup.
  ///
  /// In en, this message translates to:
  /// **'Connector group'**
  String get privateAppConnectorGroup;

  /// No description provided for @privateAppUsers.
  ///
  /// In en, this message translates to:
  /// **'Users (IDs or emails; empty = every user)'**
  String get privateAppUsers;

  /// No description provided for @privateAppEveryone.
  ///
  /// In en, this message translates to:
  /// **'everyone'**
  String get privateAppEveryone;

  /// No description provided for @connectorsCreate.
  ///
  /// In en, this message translates to:
  /// **'New Connector'**
  String get connectorsCreate;

  /// No description provided for @connectorsCreated.
  ///
  /// In en, this message translates to:
  /// **'Connector {name} created'**
  String connectorsCreated(String name);

  /// No description provided for @connectorsKeyHelp.
  ///
  /// In en, this message translates to:
  /// **'Single-use key, valid 24 hours. Save it in a file and pass the file with opensase-connector -key-file at the first start.'**
  String get connectorsKeyHelp;

  /// No description provided for @connectorsGroupHint.
  ///
  /// In en, this message translates to:
  /// **'default'**
  String get connectorsGroupHint;

  /// No description provided for @revokeConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Revoke {name}?'**
  String revokeConfirmTitle(String name);

  /// No description provided for @revokeConfirmConnector.
  ///
  /// In en, this message translates to:
  /// **'The connector\'s certificate stops working on the next Edge sync (about 10 seconds). This cannot be undone.'**
  String get revokeConfirmConnector;

  /// No description provided for @revokeConfirmDevice.
  ///
  /// In en, this message translates to:
  /// **'The device loses access and must enroll again. This cannot be undone.'**
  String get revokeConfirmDevice;

  /// No description provided for @revokeConfirmEdge.
  ///
  /// In en, this message translates to:
  /// **'The Edge is refused by the Control Plane; its ID cannot be reused. This cannot be undone.'**
  String get revokeConfirmEdge;

  /// No description provided for @edgesCreate.
  ///
  /// In en, this message translates to:
  /// **'Register Edge'**
  String get edgesCreate;

  /// No description provided for @edgesCreateHelp.
  ///
  /// In en, this message translates to:
  /// **'Register the Edge ID before starting the Edge with its certificate.'**
  String get edgesCreateHelp;

  /// No description provided for @edgesFieldTenant.
  ///
  /// In en, this message translates to:
  /// **'Tenant (Private Edge)'**
  String get edgesFieldTenant;

  /// No description provided for @edgesFieldTenantHelp.
  ///
  /// In en, this message translates to:
  /// **'Optional. Binds the Edge to one tenant; leave empty for a public multi-tenant Edge.'**
  String get edgesFieldTenantHelp;

  /// No description provided for @edgesPublic.
  ///
  /// In en, this message translates to:
  /// **'public'**
  String get edgesPublic;

  /// No description provided for @flowsVerdict.
  ///
  /// In en, this message translates to:
  /// **'Verdict'**
  String get flowsVerdict;

  /// No description provided for @flowsLayer.
  ///
  /// In en, this message translates to:
  /// **'Layer'**
  String get flowsLayer;

  /// No description provided for @flowsWhere.
  ///
  /// In en, this message translates to:
  /// **'Where'**
  String get flowsWhere;

  /// No description provided for @flowsDevice.
  ///
  /// In en, this message translates to:
  /// **'Device'**
  String get flowsDevice;

  /// No description provided for @flowsSearch.
  ///
  /// In en, this message translates to:
  /// **'Search domain, IP, port, app, rule'**
  String get flowsSearch;

  /// No description provided for @flowsAny.
  ///
  /// In en, this message translates to:
  /// **'Any'**
  String get flowsAny;

  /// No description provided for @flowsAutoRefresh.
  ///
  /// In en, this message translates to:
  /// **'Auto refresh (10 s)'**
  String get flowsAutoRefresh;

  /// No description provided for @flowsTime.
  ///
  /// In en, this message translates to:
  /// **'Time'**
  String get flowsTime;

  /// No description provided for @flowsDestination.
  ///
  /// In en, this message translates to:
  /// **'Destination'**
  String get flowsDestination;

  /// No description provided for @flowsApp.
  ///
  /// In en, this message translates to:
  /// **'App'**
  String get flowsApp;

  /// No description provided for @flowsRule.
  ///
  /// In en, this message translates to:
  /// **'Rule'**
  String get flowsRule;

  /// No description provided for @flowsBytes.
  ///
  /// In en, this message translates to:
  /// **'Bytes out/in'**
  String get flowsBytes;

  /// No description provided for @flowsShown.
  ///
  /// In en, this message translates to:
  /// **'{shown} of {total} flows'**
  String flowsShown(int shown, int total);

  /// No description provided for @overviewDevices.
  ///
  /// In en, this message translates to:
  /// **'Active devices'**
  String get overviewDevices;

  /// No description provided for @overviewConnectorsOnline.
  ///
  /// In en, this message translates to:
  /// **'Connectors online'**
  String get overviewConnectorsOnline;

  /// No description provided for @overviewEdges.
  ///
  /// In en, this message translates to:
  /// **'Edges'**
  String get overviewEdges;

  /// No description provided for @overviewBlocksHour.
  ///
  /// In en, this message translates to:
  /// **'Blocks in the last hour'**
  String get overviewBlocksHour;

  /// No description provided for @overviewChartTitle.
  ///
  /// In en, this message translates to:
  /// **'Verdicts by layer (last {count} flows)'**
  String overviewChartTitle(int count);

  /// No description provided for @overviewOf.
  ///
  /// In en, this message translates to:
  /// **'of {total}'**
  String overviewOf(int total);

  /// No description provided for @verdictAllow.
  ///
  /// In en, this message translates to:
  /// **'Allowed'**
  String get verdictAllow;

  /// No description provided for @verdictBlock.
  ///
  /// In en, this message translates to:
  /// **'Blocked'**
  String get verdictBlock;

  /// No description provided for @verdictOther.
  ///
  /// In en, this message translates to:
  /// **'Other'**
  String get verdictOther;

  /// No description provided for @msgSettingsSaved.
  ///
  /// In en, this message translates to:
  /// **'Settings saved'**
  String get msgSettingsSaved;

  /// No description provided for @navAdminTokens.
  ///
  /// In en, this message translates to:
  /// **'Admin tokens'**
  String get navAdminTokens;

  /// No description provided for @adminTokensCreate.
  ///
  /// In en, this message translates to:
  /// **'New admin token'**
  String get adminTokensCreate;

  /// No description provided for @adminTokensCreateHelp.
  ///
  /// In en, this message translates to:
  /// **'An admin token administers this tenant only: users, policy, private apps, connectors, devices and activity. It cannot see other tenants, create tenants or manage Edges.'**
  String get adminTokensCreateHelp;

  /// No description provided for @adminTokensNameHint.
  ///
  /// In en, this message translates to:
  /// **'who or what uses it, e.g. ops team'**
  String get adminTokensNameHint;

  /// No description provided for @adminTokensFieldDays.
  ///
  /// In en, this message translates to:
  /// **'Valid for (days)'**
  String get adminTokensFieldDays;

  /// No description provided for @adminTokensFieldDaysHelp.
  ///
  /// In en, this message translates to:
  /// **'From 1 to 365 days'**
  String get adminTokensFieldDaysHelp;

  /// No description provided for @adminTokensCreated.
  ///
  /// In en, this message translates to:
  /// **'Admin token {name} created'**
  String adminTokensCreated(String name);

  /// No description provided for @adminTokensShownOnce.
  ///
  /// In en, this message translates to:
  /// **'This token is shown only once. Copy it now and store it in a password manager.'**
  String get adminTokensShownOnce;

  /// No description provided for @adminTokensUseHelp.
  ///
  /// In en, this message translates to:
  /// **'Sign in to the portal with it, or use it with opensasectl (-token-file or \$OPENSASE_ADMIN_TOKEN).'**
  String get adminTokensUseHelp;

  /// No description provided for @adminTokensEmpty.
  ///
  /// In en, this message translates to:
  /// **'No admin tokens for this tenant yet'**
  String get adminTokensEmpty;

  /// No description provided for @adminTokensThisSession.
  ///
  /// In en, this message translates to:
  /// **'(this session)'**
  String get adminTokensThisSession;

  /// No description provided for @adminTokensRevokeOwn.
  ///
  /// In en, this message translates to:
  /// **'This is the token of the current session: you will be signed out.'**
  String get adminTokensRevokeOwn;

  /// No description provided for @revokeConfirmAdminToken.
  ///
  /// In en, this message translates to:
  /// **'The token stops working at once. This cannot be undone.'**
  String get revokeConfirmAdminToken;

  /// No description provided for @fieldExpires.
  ///
  /// In en, this message translates to:
  /// **'Expires'**
  String get fieldExpires;

  /// No description provided for @fieldLastUsed.
  ///
  /// In en, this message translates to:
  /// **'Last used'**
  String get fieldLastUsed;

  /// No description provided for @statusExpired.
  ///
  /// In en, this message translates to:
  /// **'Expired'**
  String get statusExpired;

  /// No description provided for @navAudit.
  ///
  /// In en, this message translates to:
  /// **'Audit'**
  String get navAudit;

  /// No description provided for @auditEmpty.
  ///
  /// In en, this message translates to:
  /// **'No admin changes recorded for this tenant yet'**
  String get auditEmpty;

  /// No description provided for @auditHelp.
  ///
  /// In en, this message translates to:
  /// **'Every admin change on this tenant, by whom and with what result. Kept for 365 days.'**
  String get auditHelp;

  /// No description provided for @fieldActor.
  ///
  /// In en, this message translates to:
  /// **'Actor'**
  String get fieldActor;

  /// No description provided for @fieldMethod.
  ///
  /// In en, this message translates to:
  /// **'Action'**
  String get fieldMethod;

  /// No description provided for @fieldPath.
  ///
  /// In en, this message translates to:
  /// **'Path'**
  String get fieldPath;

  /// No description provided for @fieldResult.
  ///
  /// In en, this message translates to:
  /// **'Result'**
  String get fieldResult;

  /// No description provided for @auditActorSuper.
  ///
  /// In en, this message translates to:
  /// **'super-admin'**
  String get auditActorSuper;

  /// No description provided for @fieldTime.
  ///
  /// In en, this message translates to:
  /// **'Time'**
  String get fieldTime;

  /// No description provided for @navSaas.
  ///
  /// In en, this message translates to:
  /// **'SaaS apps'**
  String get navSaas;

  /// No description provided for @saasHelp.
  ///
  /// In en, this message translates to:
  /// **'Block well-known SaaS apps or whole categories. Enforced on DNS by devices and Edges, and on the TLS server name of every Edge flow, so apps cannot be reached by address either.'**
  String get saasHelp;

  /// No description provided for @saasBlockCategory.
  ///
  /// In en, this message translates to:
  /// **'Block every app of this category'**
  String get saasBlockCategory;

  /// No description provided for @saasDiscovered.
  ///
  /// In en, this message translates to:
  /// **'Seen in recent flows:'**
  String get saasDiscovered;

  /// No description provided for @saasSeen.
  ///
  /// In en, this message translates to:
  /// **'{count} flows'**
  String saasSeen(int count);

  /// No description provided for @statusBlocked.
  ///
  /// In en, this message translates to:
  /// **'Blocked'**
  String get statusBlocked;

  /// No description provided for @statusAllowed.
  ///
  /// In en, this message translates to:
  /// **'Allowed'**
  String get statusAllowed;

  /// No description provided for @saasCatFileSharing.
  ///
  /// In en, this message translates to:
  /// **'File sharing'**
  String get saasCatFileSharing;

  /// No description provided for @saasCatWebmail.
  ///
  /// In en, this message translates to:
  /// **'Webmail'**
  String get saasCatWebmail;

  /// No description provided for @saasCatAiAssistant.
  ///
  /// In en, this message translates to:
  /// **'AI assistants'**
  String get saasCatAiAssistant;

  /// No description provided for @saasCatSocialMedia.
  ///
  /// In en, this message translates to:
  /// **'Social media'**
  String get saasCatSocialMedia;

  /// No description provided for @saasCatMessaging.
  ///
  /// In en, this message translates to:
  /// **'Messaging'**
  String get saasCatMessaging;

  /// No description provided for @saasCatCollaboration.
  ///
  /// In en, this message translates to:
  /// **'Collaboration'**
  String get saasCatCollaboration;

  /// No description provided for @saasCatStreaming.
  ///
  /// In en, this message translates to:
  /// **'Streaming'**
  String get saasCatStreaming;

  /// No description provided for @saasCatCodeHosting.
  ///
  /// In en, this message translates to:
  /// **'Code hosting and paste sites'**
  String get saasCatCodeHosting;

  /// No description provided for @navWeb.
  ///
  /// In en, this message translates to:
  /// **'Web inspection'**
  String get navWeb;

  /// No description provided for @webHelp.
  ///
  /// In en, this message translates to:
  /// **'Decrypt the tenant\'s HTTPS at the Edge to enforce URL rules and set request headers. Devices must trust the tenant\'s inspection root.'**
  String get webHelp;

  /// No description provided for @webInspect.
  ///
  /// In en, this message translates to:
  /// **'Inspect TLS'**
  String get webInspect;

  /// No description provided for @webInspectHelp.
  ///
  /// In en, this message translates to:
  /// **'The Edge terminates TLS with a certificate from the tenant\'s inspection root and checks every request. QUIC of these devices is refused, so browsers use inspected TCP.'**
  String get webInspectHelp;

  /// No description provided for @webBlockEch.
  ///
  /// In en, this message translates to:
  /// **'Block Encrypted Client Hello'**
  String get webBlockEch;

  /// No description provided for @webBlockEchHelp.
  ///
  /// In en, this message translates to:
  /// **'Remove ECH from DNS answers so the Edge sees real server names'**
  String get webBlockEchHelp;

  /// No description provided for @webBypass.
  ///
  /// In en, this message translates to:
  /// **'Never decrypt'**
  String get webBypass;

  /// No description provided for @webBypassHelp.
  ///
  /// In en, this message translates to:
  /// **'One domain per line (*.bank.example). For certificate-pinned apps, banking and health sites.'**
  String get webBypassHelp;

  /// No description provided for @webRules.
  ///
  /// In en, this message translates to:
  /// **'URL rules'**
  String get webRules;

  /// No description provided for @webRulesHelp.
  ///
  /// In en, this message translates to:
  /// **'Matched in order on each request; the first match decides, no match allows. Paths are normalized and case-insensitive.'**
  String get webRulesHelp;

  /// No description provided for @webAddRule.
  ///
  /// In en, this message translates to:
  /// **'Add rule'**
  String get webAddRule;

  /// No description provided for @webDomains.
  ///
  /// In en, this message translates to:
  /// **'Domains (comma-separated)'**
  String get webDomains;

  /// No description provided for @webPaths.
  ///
  /// In en, this message translates to:
  /// **'Path prefixes (empty = every path)'**
  String get webPaths;

  /// No description provided for @webPathsInvalid.
  ///
  /// In en, this message translates to:
  /// **'Each path must start with /'**
  String get webPathsInvalid;

  /// No description provided for @webMethods.
  ///
  /// In en, this message translates to:
  /// **'Methods (empty = every method)'**
  String get webMethods;

  /// No description provided for @webAction.
  ///
  /// In en, this message translates to:
  /// **'Action (allow or block)'**
  String get webAction;

  /// No description provided for @webHeaders.
  ///
  /// In en, this message translates to:
  /// **'Request headers'**
  String get webHeaders;

  /// No description provided for @webHeadersHelp.
  ///
  /// In en, this message translates to:
  /// **'Set on every request to a matching host, replacing what the client sent, for example to restrict a SaaS login to the company\'s own account.'**
  String get webHeadersHelp;

  /// No description provided for @webAddHeader.
  ///
  /// In en, this message translates to:
  /// **'Add header'**
  String get webAddHeader;

  /// No description provided for @webHeaderName.
  ///
  /// In en, this message translates to:
  /// **'Header name'**
  String get webHeaderName;

  /// No description provided for @webHeaderValue.
  ///
  /// In en, this message translates to:
  /// **'Value'**
  String get webHeaderValue;

  /// No description provided for @webRootButton.
  ///
  /// In en, this message translates to:
  /// **'Inspection root'**
  String get webRootButton;

  /// No description provided for @webRootTitle.
  ///
  /// In en, this message translates to:
  /// **'Tenant inspection root'**
  String get webRootTitle;

  /// No description provided for @webRootHelp.
  ///
  /// In en, this message translates to:
  /// **'Install this certificate as a trusted root on the tenant\'s devices (MDM, system store). Devices that do not trust it cannot open inspected sites.'**
  String get webRootHelp;

  /// No description provided for @webDlp.
  ///
  /// In en, this message translates to:
  /// **'Data loss prevention'**
  String get webDlp;

  /// No description provided for @webDlpHelp.
  ///
  /// In en, this message translates to:
  /// **'Scans uploads, and file downloads where enabled, on the inspected path (up to 8 MiB), including the text inside Office documents, PDF files and ZIP archives. Matches are recorded, never the data. Switch: also block bodies that cannot be scanned (too large or compressed).'**
  String get webDlpHelp;

  /// No description provided for @webAddDlp.
  ///
  /// In en, this message translates to:
  /// **'Add DLP rule'**
  String get webAddDlp;

  /// No description provided for @webDlpDetectors.
  ///
  /// In en, this message translates to:
  /// **'Detectors (comma-separated)'**
  String get webDlpDetectors;

  /// No description provided for @webDlpDetectorsHelp.
  ///
  /// In en, this message translates to:
  /// **'Built-in detectors: {list}. Card numbers, IBANs and tax codes are checksum-validated.'**
  String webDlpDetectorsHelp(String list);

  /// No description provided for @webDlpUnknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown detector'**
  String get webDlpUnknown;

  /// No description provided for @webDlpPatterns.
  ///
  /// In en, this message translates to:
  /// **'Custom patterns (regular expressions, one per line)'**
  String get webDlpPatterns;

  /// No description provided for @webDlpDomains.
  ///
  /// In en, this message translates to:
  /// **'Domains (empty = every inspected host)'**
  String get webDlpDomains;

  /// No description provided for @webDlpMin.
  ///
  /// In en, this message translates to:
  /// **'Matches needed'**
  String get webDlpMin;

  /// No description provided for @webDlpMinInvalid.
  ///
  /// In en, this message translates to:
  /// **'At least 1'**
  String get webDlpMinInvalid;

  /// No description provided for @webDlpLog.
  ///
  /// In en, this message translates to:
  /// **'Log'**
  String get webDlpLog;

  /// No description provided for @webDlpAllHosts.
  ///
  /// In en, this message translates to:
  /// **'every host'**
  String get webDlpAllHosts;

  /// No description provided for @webDlpPatternCount.
  ///
  /// In en, this message translates to:
  /// **'{n} patterns'**
  String webDlpPatternCount(int n);

  /// No description provided for @webDlpBlockUnscanned.
  ///
  /// In en, this message translates to:
  /// **'Block bodies that cannot be scanned'**
  String get webDlpBlockUnscanned;

  /// No description provided for @webAvUploads.
  ///
  /// In en, this message translates to:
  /// **'Scan uploads for malware'**
  String get webAvUploads;

  /// No description provided for @webAvDownloads.
  ///
  /// In en, this message translates to:
  /// **'Scan file downloads for malware'**
  String get webAvDownloads;

  /// No description provided for @webAvDownloadsHelp.
  ///
  /// In en, this message translates to:
  /// **'Attachments and file types (archives, executables, documents); web pages and streamed media are not held back. ClamAV on the Edge, up to 20 MiB.'**
  String get webAvDownloadsHelp;

  /// No description provided for @webAvBlockUnscanned.
  ///
  /// In en, this message translates to:
  /// **'Block what cannot be scanned'**
  String get webAvBlockUnscanned;

  /// No description provided for @webAvBlockUnscannedHelp.
  ///
  /// In en, this message translates to:
  /// **'Files over 20 MiB, partial (range) downloads, or no scanner reachable.'**
  String get webAvBlockUnscannedHelp;

  /// No description provided for @webDlpDownloads.
  ///
  /// In en, this message translates to:
  /// **'Also scan file downloads'**
  String get webDlpDownloads;

  /// No description provided for @webDlpBoth.
  ///
  /// In en, this message translates to:
  /// **'uploads and downloads'**
  String get webDlpBoth;

  /// No description provided for @webDlpUploadsOnly.
  ///
  /// In en, this message translates to:
  /// **'uploads'**
  String get webDlpUploadsOnly;

  /// No description provided for @navCategories.
  ///
  /// In en, this message translates to:
  /// **'Web categories'**
  String get navCategories;

  /// No description provided for @categoriesHelp.
  ///
  /// In en, this message translates to:
  /// **'Block whole categories of sites from a public category list. Enforced by the Edge on DNS and on the server name of every connection; the tenant\'s DNS allow list wins.'**
  String get categoriesHelp;

  /// No description provided for @categoriesNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'No category list is loaded on the Control Plane (flags -categories-file / -categories-url). Selected categories are saved but not enforced yet.'**
  String get categoriesNotLoaded;

  /// No description provided for @categoriesSource.
  ///
  /// In en, this message translates to:
  /// **'Source: {source} ({licence}), updated {when}.'**
  String categoriesSource(String source, String licence, String when);

  /// No description provided for @categoriesFilter.
  ///
  /// In en, this message translates to:
  /// **'Filter categories'**
  String get categoriesFilter;

  /// No description provided for @categoriesDomains.
  ///
  /// In en, this message translates to:
  /// **'{n} domains'**
  String categoriesDomains(String n);

  /// No description provided for @categoriesUrls.
  ///
  /// In en, this message translates to:
  /// **'{n} pages (blocked on inspected traffic)'**
  String categoriesUrls(String n);

  /// No description provided for @categoriesRiskTitle.
  ///
  /// In en, this message translates to:
  /// **'Risk'**
  String get categoriesRiskTitle;

  /// No description provided for @categoriesRiskHelp.
  ///
  /// In en, this message translates to:
  /// **'Sites that no list knows yet. Newly registered domains and unknown sites are where new phishing and malware appear first. Blocked at DNS and on the destination of every connection.'**
  String get categoriesRiskHelp;

  /// No description provided for @categoriesNewlyRegistered.
  ///
  /// In en, this message translates to:
  /// **'Newly registered domains'**
  String get categoriesNewlyRegistered;

  /// No description provided for @categoriesNewlyRegisteredHelp.
  ///
  /// In en, this message translates to:
  /// **'Domains registered in the last 30 days, from daily public lists.'**
  String get categoriesNewlyRegisteredHelp;

  /// No description provided for @categoriesUnknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown sites'**
  String get categoriesUnknown;

  /// No description provided for @categoriesUnknownHelp.
  ///
  /// In en, this message translates to:
  /// **'Domains in no category and not among the popular sites, and web connections that carry no site name. Your DNS allow list, private apps and internal zones are never unknown.'**
  String get categoriesUnknownHelp;

  /// No description provided for @categoriesKnownDomains.
  ///
  /// In en, this message translates to:
  /// **'built from {n} known domains'**
  String categoriesKnownDomains(String n);

  /// No description provided for @categoriesRiskNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'Lists not downloaded yet: this category matches nothing for now.'**
  String get categoriesRiskNotLoaded;

  /// No description provided for @safeSearch.
  ///
  /// In en, this message translates to:
  /// **'Force SafeSearch'**
  String get safeSearch;

  /// No description provided for @safeSearchHelp.
  ///
  /// In en, this message translates to:
  /// **'Search engines (Google, Bing, DuckDuckGo) answer with their safe results and YouTube runs in restricted mode, through DNS at the Edge; connections that try to reach them another way are reset.'**
  String get safeSearchHelp;

  /// No description provided for @adminTokensFieldRole.
  ///
  /// In en, this message translates to:
  /// **'Role'**
  String get adminTokensFieldRole;

  /// No description provided for @adminTokensFieldRoleHelp.
  ///
  /// In en, this message translates to:
  /// **'admin (everything in the tenant), policy-editor (read, and edit the policy) or viewer (read only)'**
  String get adminTokensFieldRoleHelp;

  /// No description provided for @auditChainOk.
  ///
  /// In en, this message translates to:
  /// **'Audit chain intact: {n} entries verified'**
  String auditChainOk(int n);

  /// No description provided for @auditChainBroken.
  ///
  /// In en, this message translates to:
  /// **'Audit chain broken at entry {id}: {reason}'**
  String auditChainBroken(int id, String reason);

  /// No description provided for @auditChainHead.
  ///
  /// In en, this message translates to:
  /// **'Head: entry {id}, {hash} (keep a copy to check the history later)'**
  String auditChainHead(int id, String hash);

  /// No description provided for @navSecurityEvents.
  ///
  /// In en, this message translates to:
  /// **'Security events'**
  String get navSecurityEvents;

  /// No description provided for @secEventsHelp.
  ///
  /// In en, this message translates to:
  /// **'Blocks and detections from DLP, malware scanning, URL rules, web categories, SafeSearch, SaaS control and TLS inspection, from the tenant\'s recent flows. The matched data itself is never recorded.'**
  String get secEventsHelp;

  /// No description provided for @secAll.
  ///
  /// In en, this message translates to:
  /// **'All · {n}'**
  String secAll(int n);

  /// No description provided for @secEmpty.
  ///
  /// In en, this message translates to:
  /// **'No security events in the recent flows.'**
  String get secEmpty;

  /// No description provided for @secFieldKind.
  ///
  /// In en, this message translates to:
  /// **'Kind'**
  String get secFieldKind;

  /// No description provided for @secFieldRule.
  ///
  /// In en, this message translates to:
  /// **'Rule'**
  String get secFieldRule;

  /// No description provided for @secFieldHost.
  ///
  /// In en, this message translates to:
  /// **'Host'**
  String get secFieldHost;

  /// No description provided for @secFieldDevice.
  ///
  /// In en, this message translates to:
  /// **'Device'**
  String get secFieldDevice;

  /// No description provided for @secLogged.
  ///
  /// In en, this message translates to:
  /// **'Logged'**
  String get secLogged;

  /// No description provided for @secKindDlp.
  ///
  /// In en, this message translates to:
  /// **'DLP'**
  String get secKindDlp;

  /// No description provided for @secKindMalware.
  ///
  /// In en, this message translates to:
  /// **'Malware'**
  String get secKindMalware;

  /// No description provided for @secKindUrl.
  ///
  /// In en, this message translates to:
  /// **'URL rule'**
  String get secKindUrl;

  /// No description provided for @secKindCategory.
  ///
  /// In en, this message translates to:
  /// **'Category'**
  String get secKindCategory;

  /// No description provided for @secKindSafeSearch.
  ///
  /// In en, this message translates to:
  /// **'SafeSearch'**
  String get secKindSafeSearch;

  /// No description provided for @secKindSaas.
  ///
  /// In en, this message translates to:
  /// **'SaaS'**
  String get secKindSaas;

  /// No description provided for @secKindInspection.
  ///
  /// In en, this message translates to:
  /// **'Inspection'**
  String get secKindInspection;

  /// No description provided for @webDlpDatasets.
  ///
  /// In en, this message translates to:
  /// **'Datasets (comma-separated)'**
  String get webDlpDatasets;

  /// No description provided for @webDlpDatasetsHelp.
  ///
  /// In en, this message translates to:
  /// **'Exact values or protected documents uploaded with opensasectl dlp-dataset put; only their hashes are stored.'**
  String get webDlpDatasetsHelp;

  /// No description provided for @loginOidcTitle.
  ///
  /// In en, this message translates to:
  /// **'Sign in with your organisation'**
  String get loginOidcTitle;

  /// No description provided for @loginOidcTenant.
  ///
  /// In en, this message translates to:
  /// **'Tenant ID'**
  String get loginOidcTenant;

  /// No description provided for @loginOidcTenantRequired.
  ///
  /// In en, this message translates to:
  /// **'Enter the tenant ID'**
  String get loginOidcTenantRequired;

  /// No description provided for @loginOidcSubmit.
  ///
  /// In en, this message translates to:
  /// **'Sign in with your organisation'**
  String get loginOidcSubmit;

  /// No description provided for @loginOr.
  ///
  /// In en, this message translates to:
  /// **'or'**
  String get loginOr;

  /// No description provided for @navSso.
  ///
  /// In en, this message translates to:
  /// **'Single sign-on'**
  String get navSso;

  /// No description provided for @ssoTitle.
  ///
  /// In en, this message translates to:
  /// **'Single sign-on'**
  String get ssoTitle;

  /// No description provided for @ssoSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Authenticate portal administrators via an external identity provider.'**
  String get ssoSubtitle;

  /// No description provided for @ssoNotConfigured.
  ///
  /// In en, this message translates to:
  /// **'Single sign-on is not configured for this tenant.'**
  String get ssoNotConfigured;

  /// No description provided for @ssoConfigure.
  ///
  /// In en, this message translates to:
  /// **'Configure SSO'**
  String get ssoConfigure;

  /// No description provided for @ssoIssuer.
  ///
  /// In en, this message translates to:
  /// **'Issuer URL'**
  String get ssoIssuer;

  /// No description provided for @ssoClientId.
  ///
  /// In en, this message translates to:
  /// **'Client ID'**
  String get ssoClientId;

  /// No description provided for @ssoSecretSet.
  ///
  /// In en, this message translates to:
  /// **'Client secret configured'**
  String get ssoSecretSet;

  /// No description provided for @ssoRedirectUrl.
  ///
  /// In en, this message translates to:
  /// **'Redirect URL'**
  String get ssoRedirectUrl;

  /// No description provided for @ssoRedirectUrlHelp.
  ///
  /// In en, this message translates to:
  /// **'Register this callback URL with your identity provider.'**
  String get ssoRedirectUrlHelp;

  /// No description provided for @ssoGroupRoles.
  ///
  /// In en, this message translates to:
  /// **'Group to role mapping'**
  String get ssoGroupRoles;

  /// No description provided for @ssoGroup.
  ///
  /// In en, this message translates to:
  /// **'Identity provider group'**
  String get ssoGroup;

  /// No description provided for @ssoRole.
  ///
  /// In en, this message translates to:
  /// **'Tenant role'**
  String get ssoRole;

  /// No description provided for @ssoAddGroupMapping.
  ///
  /// In en, this message translates to:
  /// **'Add group mapping'**
  String get ssoAddGroupMapping;

  /// No description provided for @ssoEditTitle.
  ///
  /// In en, this message translates to:
  /// **'Configure Single sign-on'**
  String get ssoEditTitle;

  /// No description provided for @ssoClientSecret.
  ///
  /// In en, this message translates to:
  /// **'Client secret'**
  String get ssoClientSecret;

  /// No description provided for @ssoClientSecretHelp.
  ///
  /// In en, this message translates to:
  /// **'Leave empty to keep the currently configured secret.'**
  String get ssoClientSecretHelp;

  /// No description provided for @ssoDeleteConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Remove Single sign-on configuration?'**
  String get ssoDeleteConfirmTitle;

  /// No description provided for @ssoDeleteConfirmBody.
  ///
  /// In en, this message translates to:
  /// **'Administrators will no longer be able to sign in via the identity provider.'**
  String get ssoDeleteConfirmBody;

  /// No description provided for @ssoSaved.
  ///
  /// In en, this message translates to:
  /// **'Single sign-on configuration saved'**
  String get ssoSaved;

  /// No description provided for @ssoDeleted.
  ///
  /// In en, this message translates to:
  /// **'Single sign-on configuration removed'**
  String get ssoDeleted;

  /// No description provided for @ssoErrorIssuer.
  ///
  /// In en, this message translates to:
  /// **'Issuer must be HTTPS (or HTTP on localhost)'**
  String get ssoErrorIssuer;

  /// No description provided for @ssoErrorClientId.
  ///
  /// In en, this message translates to:
  /// **'Client ID is required'**
  String get ssoErrorClientId;

  /// No description provided for @ssoErrorGroups.
  ///
  /// In en, this message translates to:
  /// **'At least one group mapping is required'**
  String get ssoErrorGroups;

  /// No description provided for @yes.
  ///
  /// In en, this message translates to:
  /// **'Yes'**
  String get yes;

  /// No description provided for @no.
  ///
  /// In en, this message translates to:
  /// **'No'**
  String get no;

  /// No description provided for @navDns.
  ///
  /// In en, this message translates to:
  /// **'DNS'**
  String get navDns;

  /// No description provided for @dnsTitle.
  ///
  /// In en, this message translates to:
  /// **'DNS'**
  String get dnsTitle;

  /// No description provided for @dnsSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Manage resolver settings, internal DNS zone, and domain blocklists.'**
  String get dnsSubtitle;

  /// No description provided for @dnsResolver.
  ///
  /// In en, this message translates to:
  /// **'Resolver'**
  String get dnsResolver;

  /// No description provided for @dnsBlockResponse.
  ///
  /// In en, this message translates to:
  /// **'Block response'**
  String get dnsBlockResponse;

  /// No description provided for @dnsBlockResponseNxdomain.
  ///
  /// In en, this message translates to:
  /// **'NXDOMAIN'**
  String get dnsBlockResponseNxdomain;

  /// No description provided for @dnsBlockResponseZero.
  ///
  /// In en, this message translates to:
  /// **'0.0.0.0 / ::'**
  String get dnsBlockResponseZero;

  /// No description provided for @dnsRedirectQueries.
  ///
  /// In en, this message translates to:
  /// **'Redirect DNS queries to the Edge resolver'**
  String get dnsRedirectQueries;

  /// No description provided for @dnsRedirectQueriesHelp.
  ///
  /// In en, this message translates to:
  /// **'Answers plain DNS queries sent to other resolvers with this policy instead of blocking them.'**
  String get dnsRedirectQueriesHelp;

  /// No description provided for @dnsLogQueries.
  ///
  /// In en, this message translates to:
  /// **'Log allowed queries'**
  String get dnsLogQueries;

  /// No description provided for @dnsLogQueriesHelp.
  ///
  /// In en, this message translates to:
  /// **'Record allowed DNS queries as flow records.'**
  String get dnsLogQueriesHelp;

  /// No description provided for @dnsInternalZone.
  ///
  /// In en, this message translates to:
  /// **'Internal zone'**
  String get dnsInternalZone;

  /// No description provided for @dnsZoneName.
  ///
  /// In en, this message translates to:
  /// **'Internal zone name'**
  String get dnsZoneName;

  /// No description provided for @dnsZoneHelp.
  ///
  /// In en, this message translates to:
  /// **'Devices receive names under <device>.<user>.<zone>.'**
  String get dnsZoneHelp;

  /// No description provided for @dnsRecords.
  ///
  /// In en, this message translates to:
  /// **'Records'**
  String get dnsRecords;

  /// No description provided for @dnsRecordName.
  ///
  /// In en, this message translates to:
  /// **'Name'**
  String get dnsRecordName;

  /// No description provided for @dnsRecordType.
  ///
  /// In en, this message translates to:
  /// **'Type'**
  String get dnsRecordType;

  /// No description provided for @dnsRecordValue.
  ///
  /// In en, this message translates to:
  /// **'Value'**
  String get dnsRecordValue;

  /// No description provided for @dnsRecordTtl.
  ///
  /// In en, this message translates to:
  /// **'TTL (seconds)'**
  String get dnsRecordTtl;

  /// No description provided for @dnsAddRecord.
  ///
  /// In en, this message translates to:
  /// **'Add record'**
  String get dnsAddRecord;

  /// No description provided for @dnsEditRecord.
  ///
  /// In en, this message translates to:
  /// **'Edit record'**
  String get dnsEditRecord;

  /// No description provided for @dnsForwarders.
  ///
  /// In en, this message translates to:
  /// **'Forwarders'**
  String get dnsForwarders;

  /// No description provided for @dnsForwarderZone.
  ///
  /// In en, this message translates to:
  /// **'Zone'**
  String get dnsForwarderZone;

  /// No description provided for @dnsForwarderServers.
  ///
  /// In en, this message translates to:
  /// **'Servers (comma-separated)'**
  String get dnsForwarderServers;

  /// No description provided for @dnsForwarderThrough.
  ///
  /// In en, this message translates to:
  /// **'Through'**
  String get dnsForwarderThrough;

  /// No description provided for @dnsForwarderEdge.
  ///
  /// In en, this message translates to:
  /// **'Edge (public servers only)'**
  String get dnsForwarderEdge;

  /// No description provided for @dnsForwarderGroupHelp.
  ///
  /// In en, this message translates to:
  /// **'A connector of this group asks the servers from the company network.'**
  String get dnsForwarderGroupHelp;

  /// No description provided for @dnsAddForwarder.
  ///
  /// In en, this message translates to:
  /// **'Add forwarder'**
  String get dnsAddForwarder;

  /// No description provided for @dnsEditForwarder.
  ///
  /// In en, this message translates to:
  /// **'Edit forwarder'**
  String get dnsEditForwarder;

  /// No description provided for @dnsSecurityBlocklists.
  ///
  /// In en, this message translates to:
  /// **'Security blocklists'**
  String get dnsSecurityBlocklists;

  /// No description provided for @dnsBuiltinLists.
  ///
  /// In en, this message translates to:
  /// **'Built-in blocklists'**
  String get dnsBuiltinLists;

  /// No description provided for @dnsBuiltinEmpty.
  ///
  /// In en, this message translates to:
  /// **'No built-in blocklists available'**
  String get dnsBuiltinEmpty;

  /// No description provided for @dnsCustomLists.
  ///
  /// In en, this message translates to:
  /// **'Custom blocklists'**
  String get dnsCustomLists;

  /// No description provided for @dnsCustomListId.
  ///
  /// In en, this message translates to:
  /// **'ID'**
  String get dnsCustomListId;

  /// No description provided for @dnsCustomListTitle.
  ///
  /// In en, this message translates to:
  /// **'Title'**
  String get dnsCustomListTitle;

  /// No description provided for @dnsCustomListUrl.
  ///
  /// In en, this message translates to:
  /// **'URL (https://)'**
  String get dnsCustomListUrl;

  /// No description provided for @dnsAddCustomList.
  ///
  /// In en, this message translates to:
  /// **'Add custom list'**
  String get dnsAddCustomList;

  /// No description provided for @dnsEditCustomList.
  ///
  /// In en, this message translates to:
  /// **'Edit custom list'**
  String get dnsEditCustomList;

  /// No description provided for @dnsDomainOverrides.
  ///
  /// In en, this message translates to:
  /// **'Domain overrides'**
  String get dnsDomainOverrides;

  /// No description provided for @dnsAllowDomains.
  ///
  /// In en, this message translates to:
  /// **'Allowed domains'**
  String get dnsAllowDomains;

  /// No description provided for @dnsBlockDomains.
  ///
  /// In en, this message translates to:
  /// **'Blocked domains'**
  String get dnsBlockDomains;

  /// No description provided for @dnsAddDomain.
  ///
  /// In en, this message translates to:
  /// **'Add domain'**
  String get dnsAddDomain;

  /// No description provided for @dnsDomainHint.
  ///
  /// In en, this message translates to:
  /// **'example.com or *.example.com'**
  String get dnsDomainHint;

  /// No description provided for @dnsErrorNameRequired.
  ///
  /// In en, this message translates to:
  /// **'Name is required'**
  String get dnsErrorNameRequired;

  /// No description provided for @dnsErrorValueRequired.
  ///
  /// In en, this message translates to:
  /// **'Value is required'**
  String get dnsErrorValueRequired;

  /// No description provided for @dnsErrorInvalidIpv4.
  ///
  /// In en, this message translates to:
  /// **'Must be a valid IPv4 address'**
  String get dnsErrorInvalidIpv4;

  /// No description provided for @dnsErrorInvalidIpv6.
  ///
  /// In en, this message translates to:
  /// **'Must be a valid IPv6 address'**
  String get dnsErrorInvalidIpv6;

  /// No description provided for @dnsErrorInvalidTtl.
  ///
  /// In en, this message translates to:
  /// **'TTL must be 0 or between 1 and 86400'**
  String get dnsErrorInvalidTtl;

  /// No description provided for @dnsErrorZoneRequired.
  ///
  /// In en, this message translates to:
  /// **'Zone is required'**
  String get dnsErrorZoneRequired;

  /// No description provided for @dnsErrorInvalidServers.
  ///
  /// In en, this message translates to:
  /// **'Each server must be an IP or IP:port'**
  String get dnsErrorInvalidServers;

  /// No description provided for @dnsErrorPrivateNeedsConnector.
  ///
  /// In en, this message translates to:
  /// **'These servers are not public: choose the connector group that reaches them'**
  String get dnsErrorPrivateNeedsConnector;

  /// No description provided for @dnsErrorInvalidListId.
  ///
  /// In en, this message translates to:
  /// **'ID must contain only lowercase letters, numbers, and hyphens'**
  String get dnsErrorInvalidListId;

  /// No description provided for @dnsErrorInvalidHttpsUrl.
  ///
  /// In en, this message translates to:
  /// **'Must be a valid https:// URL'**
  String get dnsErrorInvalidHttpsUrl;

  /// No description provided for @navOnboarding.
  ///
  /// In en, this message translates to:
  /// **'Get started'**
  String get navOnboarding;

  /// No description provided for @onboardingTitle.
  ///
  /// In en, this message translates to:
  /// **'Get started'**
  String get onboardingTitle;

  /// No description provided for @onboardingSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Initial setup wizard for OpenSASE'**
  String get onboardingSubtitle;

  /// No description provided for @onboardingStepWelcome.
  ///
  /// In en, this message translates to:
  /// **'Welcome'**
  String get onboardingStepWelcome;

  /// No description provided for @onboardingStepOrg.
  ///
  /// In en, this message translates to:
  /// **'Organisation'**
  String get onboardingStepOrg;

  /// No description provided for @onboardingStepSso.
  ///
  /// In en, this message translates to:
  /// **'Sign-in'**
  String get onboardingStepSso;

  /// No description provided for @onboardingStepPolicy.
  ///
  /// In en, this message translates to:
  /// **'First policy'**
  String get onboardingStepPolicy;

  /// No description provided for @onboardingStepDns.
  ///
  /// In en, this message translates to:
  /// **'DNS'**
  String get onboardingStepDns;

  /// No description provided for @onboardingStepConnectors.
  ///
  /// In en, this message translates to:
  /// **'Private apps'**
  String get onboardingStepConnectors;

  /// No description provided for @onboardingStepDevices.
  ///
  /// In en, this message translates to:
  /// **'Devices'**
  String get onboardingStepDevices;

  /// No description provided for @onboardingStepDone.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get onboardingStepDone;

  /// No description provided for @onboardingWelcomeSuper.
  ///
  /// In en, this message translates to:
  /// **'Deployment health and readiness status.'**
  String get onboardingWelcomeSuper;

  /// No description provided for @onboardingWelcomeTenant.
  ///
  /// In en, this message translates to:
  /// **'Welcome to the OpenSASE admin portal. Complete the steps below to configure your organization.'**
  String get onboardingWelcomeTenant;

  /// No description provided for @onboardingEdgesReporting.
  ///
  /// In en, this message translates to:
  /// **'Edges reporting: {reporting} of {total}'**
  String onboardingEdgesReporting(int reporting, int total);

  /// No description provided for @onboardingCertWarning.
  ///
  /// In en, this message translates to:
  /// **'Warning: Certificate \'{name}\' expires in {days} days'**
  String onboardingCertWarning(String name, int days);

  /// No description provided for @onboardingCertsHealthy.
  ///
  /// In en, this message translates to:
  /// **'All certificates are healthy'**
  String get onboardingCertsHealthy;

  /// No description provided for @onboardingStepStatusDone.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get onboardingStepStatusDone;

  /// No description provided for @onboardingStepStatusTodo.
  ///
  /// In en, this message translates to:
  /// **'Not done'**
  String get onboardingStepStatusTodo;

  /// No description provided for @onboardingOrgHelp.
  ///
  /// In en, this message translates to:
  /// **'Configure the tenant display name.'**
  String get onboardingOrgHelp;

  /// No description provided for @onboardingOrgCurrent.
  ///
  /// In en, this message translates to:
  /// **'Current organisation: {name} ({id})'**
  String onboardingOrgCurrent(String name, String id);

  /// No description provided for @onboardingOrgCreate.
  ///
  /// In en, this message translates to:
  /// **'Create organisation'**
  String get onboardingOrgCreate;

  /// No description provided for @onboardingSsoHelp.
  ///
  /// In en, this message translates to:
  /// **'Configure Single Sign-On using your OpenID Connect identity provider.'**
  String get onboardingSsoHelp;

  /// No description provided for @onboardingTestSignin.
  ///
  /// In en, this message translates to:
  /// **'Test sign-in'**
  String get onboardingTestSignin;

  /// No description provided for @onboardingSkipSso.
  ///
  /// In en, this message translates to:
  /// **'Skip, use provisioning keys'**
  String get onboardingSkipSso;

  /// No description provided for @onboardingAddGroup.
  ///
  /// In en, this message translates to:
  /// **'Add group mapping'**
  String get onboardingAddGroup;

  /// No description provided for @onboardingPolicyHelp.
  ///
  /// In en, this message translates to:
  /// **'Choose a baseline security policy template for your tenant.'**
  String get onboardingPolicyHelp;

  /// No description provided for @onboardingTemplateRecommended.
  ///
  /// In en, this message translates to:
  /// **'Recommended'**
  String get onboardingTemplateRecommended;

  /// No description provided for @onboardingTemplateRecommendedDesc.
  ///
  /// In en, this message translates to:
  /// **'Allow default action, block malware and phishing categories, and enforce SafeSearch.'**
  String get onboardingTemplateRecommendedDesc;

  /// No description provided for @onboardingTemplatePermissive.
  ///
  /// In en, this message translates to:
  /// **'Permissive'**
  String get onboardingTemplatePermissive;

  /// No description provided for @onboardingTemplatePermissiveDesc.
  ///
  /// In en, this message translates to:
  /// **'Allow default action with no category blocking.'**
  String get onboardingTemplatePermissiveDesc;

  /// No description provided for @onboardingPolicyPreview.
  ///
  /// In en, this message translates to:
  /// **'Policy JSON preview'**
  String get onboardingPolicyPreview;

  /// No description provided for @onboardingDnsHelp.
  ///
  /// In en, this message translates to:
  /// **'Set internal DNS resolution and security blocklists.'**
  String get onboardingDnsHelp;

  /// No description provided for @onboardingDnsZone.
  ///
  /// In en, this message translates to:
  /// **'Internal zone name'**
  String get onboardingDnsZone;

  /// No description provided for @onboardingDnsBlocklist.
  ///
  /// In en, this message translates to:
  /// **'Security blocklist'**
  String get onboardingDnsBlocklist;

  /// No description provided for @onboardingConnectorHelp.
  ///
  /// In en, this message translates to:
  /// **'Deploy a Connector to securely broker access to private network applications.'**
  String get onboardingConnectorHelp;

  /// No description provided for @onboardingConnectorCreate.
  ///
  /// In en, this message translates to:
  /// **'Create Connector'**
  String get onboardingConnectorCreate;

  /// No description provided for @onboardingConnectorDocker.
  ///
  /// In en, this message translates to:
  /// **'Run with Docker'**
  String get onboardingConnectorDocker;

  /// No description provided for @onboardingConnectorDockerHelp.
  ///
  /// In en, this message translates to:
  /// **'Run this command on your connector host. The key is shown only once.'**
  String get onboardingConnectorDockerHelp;

  /// No description provided for @onboardingConnectorStatus.
  ///
  /// In en, this message translates to:
  /// **'Live Connector status'**
  String get onboardingConnectorStatus;

  /// No description provided for @onboardingPrivateAppsLink.
  ///
  /// In en, this message translates to:
  /// **'Add private apps'**
  String get onboardingPrivateAppsLink;

  /// No description provided for @onboardingSkip.
  ///
  /// In en, this message translates to:
  /// **'Skip'**
  String get onboardingSkip;

  /// No description provided for @onboardingDevicesHelp.
  ///
  /// In en, this message translates to:
  /// **'Enroll user devices using a provisioning key or QR code.'**
  String get onboardingDevicesHelp;

  /// No description provided for @onboardingKeyCreate.
  ///
  /// In en, this message translates to:
  /// **'Generate provisioning key'**
  String get onboardingKeyCreate;

  /// No description provided for @onboardingPlatformAndroid.
  ///
  /// In en, this message translates to:
  /// **'Android'**
  String get onboardingPlatformAndroid;

  /// No description provided for @onboardingPlatformAndroidDesc.
  ///
  /// In en, this message translates to:
  /// **'Install the OpenSASE app and scan the QR code to enroll.'**
  String get onboardingPlatformAndroidDesc;

  /// No description provided for @onboardingPlatformWindows.
  ///
  /// In en, this message translates to:
  /// **'Windows'**
  String get onboardingPlatformWindows;

  /// No description provided for @onboardingPlatformWindowsDesc.
  ///
  /// In en, this message translates to:
  /// **'Download and run the Windows MSI installer, then supply the control URL and provisioning key.'**
  String get onboardingPlatformWindowsDesc;

  /// No description provided for @onboardingPlatformLinux.
  ///
  /// In en, this message translates to:
  /// **'Linux'**
  String get onboardingPlatformLinux;

  /// No description provided for @onboardingPlatformLinuxDesc.
  ///
  /// In en, this message translates to:
  /// **'Install the Linux package (deb or rpm) and run the enrollment command with the provisioning key.'**
  String get onboardingPlatformLinuxDesc;

  /// No description provided for @onboardingDevicesLive.
  ///
  /// In en, this message translates to:
  /// **'Live enrolled devices'**
  String get onboardingDevicesLive;

  /// No description provided for @onboardingDoneTitle.
  ///
  /// In en, this message translates to:
  /// **'Setup complete!'**
  String get onboardingDoneTitle;

  /// No description provided for @onboardingDoneSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Your OpenSASE deployment is ready to secure your traffic and private applications.'**
  String get onboardingDoneSubtitle;

  /// No description provided for @onboardingLinkStatus.
  ///
  /// In en, this message translates to:
  /// **'Status page'**
  String get onboardingLinkStatus;

  /// No description provided for @onboardingLinkPolicy.
  ///
  /// In en, this message translates to:
  /// **'Policy editor'**
  String get onboardingLinkPolicy;

  /// No description provided for @onboardingLinkDns.
  ///
  /// In en, this message translates to:
  /// **'DNS settings'**
  String get onboardingLinkDns;

  /// No description provided for @onboardingLinkDocs.
  ///
  /// In en, this message translates to:
  /// **'Documentation'**
  String get onboardingLinkDocs;

  /// No description provided for @onboardingNext.
  ///
  /// In en, this message translates to:
  /// **'Next'**
  String get onboardingNext;

  /// No description provided for @onboardingBack.
  ///
  /// In en, this message translates to:
  /// **'Back'**
  String get onboardingBack;

  /// No description provided for @onboardingApply.
  ///
  /// In en, this message translates to:
  /// **'Apply'**
  String get onboardingApply;

  /// No description provided for @policyTestSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Evaluate a sample flow against a device\'s signed policy snapshot.'**
  String get policyTestSubtitle;

  /// No description provided for @policyTestDevice.
  ///
  /// In en, this message translates to:
  /// **'Device'**
  String get policyTestDevice;

  /// No description provided for @policyTestSelectDevice.
  ///
  /// In en, this message translates to:
  /// **'Select a device'**
  String get policyTestSelectDevice;

  /// No description provided for @policyTestNoDevices.
  ///
  /// In en, this message translates to:
  /// **'No enrolled devices found in this tenant.'**
  String get policyTestNoDevices;

  /// No description provided for @policyTestProtocol.
  ///
  /// In en, this message translates to:
  /// **'Protocol'**
  String get policyTestProtocol;

  /// No description provided for @policyTestDstIp.
  ///
  /// In en, this message translates to:
  /// **'Destination IP'**
  String get policyTestDstIp;

  /// No description provided for @policyTestDstPort.
  ///
  /// In en, this message translates to:
  /// **'Destination port'**
  String get policyTestDstPort;

  /// No description provided for @policyTestDomain.
  ///
  /// In en, this message translates to:
  /// **'Domain'**
  String get policyTestDomain;

  /// No description provided for @policyTestApp.
  ///
  /// In en, this message translates to:
  /// **'Application package'**
  String get policyTestApp;

  /// No description provided for @policyTestAppHelp.
  ///
  /// In en, this message translates to:
  /// **'Android package name (disabled in Edge mode)'**
  String get policyTestAppHelp;

  /// No description provided for @policyTestNetwork.
  ///
  /// In en, this message translates to:
  /// **'Network type'**
  String get policyTestNetwork;

  /// No description provided for @policyTestEdge.
  ///
  /// In en, this message translates to:
  /// **'Evaluate as the Edge'**
  String get policyTestEdge;

  /// No description provided for @policyTestEdgeHelp.
  ///
  /// In en, this message translates to:
  /// **'Simulate evaluation on an Edge node (device attributes like app and network are ignored)'**
  String get policyTestEdgeHelp;

  /// No description provided for @policyTestActionTest.
  ///
  /// In en, this message translates to:
  /// **'Test'**
  String get policyTestActionTest;

  /// No description provided for @policyTestTesting.
  ///
  /// In en, this message translates to:
  /// **'Testing...'**
  String get policyTestTesting;

  /// No description provided for @policyTestInvalidIp.
  ///
  /// In en, this message translates to:
  /// **'Enter a valid IPv4 or IPv6 address'**
  String get policyTestInvalidIp;

  /// No description provided for @policyTestInvalidPort.
  ///
  /// In en, this message translates to:
  /// **'Port must be between 0 and 65535'**
  String get policyTestInvalidPort;

  /// No description provided for @policyTestResultTitle.
  ///
  /// In en, this message translates to:
  /// **'Evaluation result'**
  String get policyTestResultTitle;

  /// No description provided for @policyTestResultAction.
  ///
  /// In en, this message translates to:
  /// **'Action'**
  String get policyTestResultAction;

  /// No description provided for @policyTestResultLayer.
  ///
  /// In en, this message translates to:
  /// **'Layer'**
  String get policyTestResultLayer;

  /// No description provided for @policyTestResultRuleId.
  ///
  /// In en, this message translates to:
  /// **'Rule ID'**
  String get policyTestResultRuleId;

  /// No description provided for @policyTestResultReason.
  ///
  /// In en, this message translates to:
  /// **'Reason'**
  String get policyTestResultReason;

  /// No description provided for @policyTestResultSnapshot.
  ///
  /// In en, this message translates to:
  /// **'Snapshot version'**
  String get policyTestResultSnapshot;

  /// No description provided for @navExperience.
  ///
  /// In en, this message translates to:
  /// **'Experience'**
  String get navExperience;

  /// No description provided for @experienceSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Digital experience telemetry across devices and Edges.'**
  String get experienceSubtitle;

  /// No description provided for @experiencePeriod.
  ///
  /// In en, this message translates to:
  /// **'Period'**
  String get experiencePeriod;

  /// No description provided for @experiencePeriodHour1.
  ///
  /// In en, this message translates to:
  /// **'1 hour'**
  String get experiencePeriodHour1;

  /// No description provided for @experiencePeriodHours24.
  ///
  /// In en, this message translates to:
  /// **'24 hours'**
  String get experiencePeriodHours24;

  /// No description provided for @experiencePeriodDays7.
  ///
  /// In en, this message translates to:
  /// **'7 days'**
  String get experiencePeriodDays7;

  /// No description provided for @experiencePeriodDays30.
  ///
  /// In en, this message translates to:
  /// **'30 days'**
  String get experiencePeriodDays30;

  /// No description provided for @experienceFilterDevice.
  ///
  /// In en, this message translates to:
  /// **'Filter by device name'**
  String get experienceFilterDevice;

  /// No description provided for @experienceStatDevicesMeasured.
  ///
  /// In en, this message translates to:
  /// **'Devices measured'**
  String get experienceStatDevicesMeasured;

  /// No description provided for @experienceStatMedianRtt.
  ///
  /// In en, this message translates to:
  /// **'Median RTT p50'**
  String get experienceStatMedianRtt;

  /// No description provided for @experienceStatHighLossRows.
  ///
  /// In en, this message translates to:
  /// **'Rows with loss > 2%'**
  String get experienceStatHighLossRows;

  /// No description provided for @experienceColDevice.
  ///
  /// In en, this message translates to:
  /// **'Device'**
  String get experienceColDevice;

  /// No description provided for @experienceColEdge.
  ///
  /// In en, this message translates to:
  /// **'Edge'**
  String get experienceColEdge;

  /// No description provided for @experienceColSamples.
  ///
  /// In en, this message translates to:
  /// **'Samples'**
  String get experienceColSamples;

  /// No description provided for @experienceColRttP50.
  ///
  /// In en, this message translates to:
  /// **'RTT p50'**
  String get experienceColRttP50;

  /// No description provided for @experienceColRttP95.
  ///
  /// In en, this message translates to:
  /// **'RTT p95'**
  String get experienceColRttP95;

  /// No description provided for @experienceColLoss.
  ///
  /// In en, this message translates to:
  /// **'Loss'**
  String get experienceColLoss;

  /// No description provided for @experienceColDnsP50.
  ///
  /// In en, this message translates to:
  /// **'DNS p50'**
  String get experienceColDnsP50;

  /// No description provided for @experienceColLast.
  ///
  /// In en, this message translates to:
  /// **'Last sample'**
  String get experienceColLast;

  /// No description provided for @experienceEmpty.
  ///
  /// In en, this message translates to:
  /// **'No digital experience data for this period'**
  String get experienceEmpty;

  /// No description provided for @fieldPosture.
  ///
  /// In en, this message translates to:
  /// **'Posture'**
  String get fieldPosture;

  /// No description provided for @postureCompliant.
  ///
  /// In en, this message translates to:
  /// **'Compliant'**
  String get postureCompliant;

  /// No description provided for @postureNoReport.
  ///
  /// In en, this message translates to:
  /// **'No report'**
  String get postureNoReport;

  /// No description provided for @postureChecksFailing.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 check failing} other{{count} checks failing}}'**
  String postureChecksFailing(int count);

  /// No description provided for @postureDialogTitle.
  ///
  /// In en, this message translates to:
  /// **'Device posture'**
  String get postureDialogTitle;

  /// No description provided for @postureOs.
  ///
  /// In en, this message translates to:
  /// **'Operating system'**
  String get postureOs;

  /// No description provided for @postureOsVersion.
  ///
  /// In en, this message translates to:
  /// **'OS version'**
  String get postureOsVersion;

  /// No description provided for @postureClientVersion.
  ///
  /// In en, this message translates to:
  /// **'Client version'**
  String get postureClientVersion;

  /// No description provided for @postureDiskEncrypted.
  ///
  /// In en, this message translates to:
  /// **'Disk encrypted'**
  String get postureDiskEncrypted;

  /// No description provided for @postureScreenLock.
  ///
  /// In en, this message translates to:
  /// **'Screen lock'**
  String get postureScreenLock;

  /// No description provided for @postureFirewall.
  ///
  /// In en, this message translates to:
  /// **'Firewall'**
  String get postureFirewall;

  /// No description provided for @postureManaged.
  ///
  /// In en, this message translates to:
  /// **'Managed'**
  String get postureManaged;

  /// No description provided for @postureBootTime.
  ///
  /// In en, this message translates to:
  /// **'Boot time'**
  String get postureBootTime;

  /// No description provided for @postureCollectedAt.
  ///
  /// In en, this message translates to:
  /// **'Collected at'**
  String get postureCollectedAt;

  /// No description provided for @postureReportedAt.
  ///
  /// In en, this message translates to:
  /// **'Reported at'**
  String get postureReportedAt;

  /// No description provided for @postureFailingChecks.
  ///
  /// In en, this message translates to:
  /// **'Failing checks'**
  String get postureFailingChecks;

  /// No description provided for @postureNone.
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get postureNone;

  /// No description provided for @postureUnknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown'**
  String get postureUnknown;

  /// No description provided for @policyPosture.
  ///
  /// In en, this message translates to:
  /// **'Device posture'**
  String get policyPosture;

  /// No description provided for @policyPostureHelp.
  ///
  /// In en, this message translates to:
  /// **'Enforce minimum OS and client versions, required checks, and remediation access.'**
  String get policyPostureHelp;

  /// No description provided for @postureMinOsVersion.
  ///
  /// In en, this message translates to:
  /// **'Minimum OS versions'**
  String get postureMinOsVersion;

  /// No description provided for @postureMinClientVersion.
  ///
  /// In en, this message translates to:
  /// **'Minimum client version'**
  String get postureMinClientVersion;

  /// No description provided for @postureRequire.
  ///
  /// In en, this message translates to:
  /// **'Required checks'**
  String get postureRequire;

  /// No description provided for @postureRestrict.
  ///
  /// In en, this message translates to:
  /// **'Restrict non-compliant devices'**
  String get postureRestrict;

  /// No description provided for @postureRestrictHelp.
  ///
  /// In en, this message translates to:
  /// **'Devices failing posture receive a restricted snapshot allowing only remediation domains.'**
  String get postureRestrictHelp;

  /// No description provided for @postureRemediationDomains.
  ///
  /// In en, this message translates to:
  /// **'Remediation domains'**
  String get postureRemediationDomains;

  /// No description provided for @postureRemediationDomainsHelp.
  ///
  /// In en, this message translates to:
  /// **'Domains reachable from restricted devices (e.g. update servers or help pages).'**
  String get postureRemediationDomainsHelp;

  /// No description provided for @postureAddDomain.
  ///
  /// In en, this message translates to:
  /// **'Add domain'**
  String get postureAddDomain;

  /// No description provided for @postureCheckDiskEncryption.
  ///
  /// In en, this message translates to:
  /// **'Disk encryption'**
  String get postureCheckDiskEncryption;

  /// No description provided for @postureCheckScreenLock.
  ///
  /// In en, this message translates to:
  /// **'Screen lock'**
  String get postureCheckScreenLock;

  /// No description provided for @postureCheckFirewall.
  ///
  /// In en, this message translates to:
  /// **'Firewall (Windows)'**
  String get postureCheckFirewall;

  /// No description provided for @postureCheckManaged.
  ///
  /// In en, this message translates to:
  /// **'Managed profile or MDM'**
  String get postureCheckManaged;

  /// No description provided for @postureConditionAny.
  ///
  /// In en, this message translates to:
  /// **'Any posture'**
  String get postureConditionAny;

  /// No description provided for @postureConditionCompliant.
  ///
  /// In en, this message translates to:
  /// **'Compliant only'**
  String get postureConditionCompliant;

  /// No description provided for @postureConditionNoncompliant.
  ///
  /// In en, this message translates to:
  /// **'Non-compliant only'**
  String get postureConditionNoncompliant;

  /// No description provided for @usersExportData.
  ///
  /// In en, this message translates to:
  /// **'Export data'**
  String get usersExportData;

  /// No description provided for @usersExportSuccess.
  ///
  /// In en, this message translates to:
  /// **'Exported user data to {file}'**
  String usersExportSuccess(String file);

  /// No description provided for @usersEraseData.
  ///
  /// In en, this message translates to:
  /// **'Delete user and data'**
  String get usersEraseData;

  /// No description provided for @usersEraseTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete {user} and all data?'**
  String usersEraseTitle(String user);

  /// No description provided for @usersEraseBody.
  ///
  /// In en, this message translates to:
  /// **'This permanently deletes the user, all of their devices (which will disconnect immediately), flow records, experience samples and personal rules. This cannot be undone.'**
  String get usersEraseBody;

  /// No description provided for @usersEraseAuditNote.
  ///
  /// In en, this message translates to:
  /// **'Admin audit entries are kept for accountability and removed only by audit retention.'**
  String get usersEraseAuditNote;

  /// No description provided for @usersEraseIdpNote.
  ///
  /// In en, this message translates to:
  /// **'If SSO or SCIM is used, remove the user in the identity provider first, otherwise they can enrol again.'**
  String get usersEraseIdpNote;

  /// No description provided for @usersEraseConfirmLabel.
  ///
  /// In en, this message translates to:
  /// **'Type {email} to confirm'**
  String usersEraseConfirmLabel(String email);

  /// No description provided for @usersEraseSuccess.
  ///
  /// In en, this message translates to:
  /// **'User {user} deleted: {devices} devices, {flows} flow records, {experience} experience samples'**
  String usersEraseSuccess(String user, int devices, int flows, int experience);

  /// No description provided for @retentionTitle.
  ///
  /// In en, this message translates to:
  /// **'Data retention'**
  String get retentionTitle;

  /// No description provided for @retentionHelp.
  ///
  /// In en, this message translates to:
  /// **'Changes apply within about 10 minutes; shortening retention permanently deletes older records.'**
  String get retentionHelp;

  /// No description provided for @retentionFlowDays.
  ///
  /// In en, this message translates to:
  /// **'Flow records (days)'**
  String get retentionFlowDays;

  /// No description provided for @retentionExperienceDays.
  ///
  /// In en, this message translates to:
  /// **'Experience samples (days)'**
  String get retentionExperienceDays;

  /// No description provided for @retentionDefaultHelper.
  ///
  /// In en, this message translates to:
  /// **'0 = Control Plane default ({days} days)'**
  String retentionDefaultHelper(int days);

  /// No description provided for @retentionDaysRangeError.
  ///
  /// In en, this message translates to:
  /// **'Enter a whole number from 0 to 365'**
  String get retentionDaysRangeError;

  /// No description provided for @retentionAuditInfo.
  ///
  /// In en, this message translates to:
  /// **'Admin audit: {days} days (set by the Control Plane operator)'**
  String retentionAuditInfo(int days);

  /// No description provided for @retentionAdminOnly.
  ///
  /// In en, this message translates to:
  /// **'Only tenant admins can change data retention.'**
  String get retentionAdminOnly;

  /// No description provided for @retentionSaved.
  ///
  /// In en, this message translates to:
  /// **'Data retention saved'**
  String get retentionSaved;

  /// Title of the log export settings card
  ///
  /// In en, this message translates to:
  /// **'Log export'**
  String get logExportTitle;

  /// Subtitle explaining the log export settings card
  ///
  /// In en, this message translates to:
  /// **'Stream flow records and admin audit events continuously to external SIEMs and webhooks.'**
  String get logExportHelp;

  /// Hint shown when a tenant has no log export destinations
  ///
  /// In en, this message translates to:
  /// **'No export destinations configured yet.'**
  String get logExportEmpty;

  /// Button label to add a new log export destination
  ///
  /// In en, this message translates to:
  /// **'Add destination'**
  String get logExportAdd;

  /// Dialog title when creating a log export destination
  ///
  /// In en, this message translates to:
  /// **'Add export destination'**
  String get logExportAddTitle;

  /// Dialog title when editing an existing log export destination
  ///
  /// In en, this message translates to:
  /// **'Edit export destination'**
  String get logExportEditTitle;

  /// Field label for export destination kind
  ///
  /// In en, this message translates to:
  /// **'Kind'**
  String get logExportKind;

  /// Display label for the syslog export destination kind
  ///
  /// In en, this message translates to:
  /// **'Syslog (TLS)'**
  String get logExportKindSyslog;

  /// Display label for the webhook export destination kind
  ///
  /// In en, this message translates to:
  /// **'Webhook (HTTPS)'**
  String get logExportKindWebhook;

  /// Section label for selecting exported event streams
  ///
  /// In en, this message translates to:
  /// **'Streams'**
  String get logExportStreams;

  /// Display label for the flows export stream
  ///
  /// In en, this message translates to:
  /// **'Flow records'**
  String get logExportStreamFlows;

  /// Display label for the audit export stream
  ///
  /// In en, this message translates to:
  /// **'Admin audit'**
  String get logExportStreamAudit;

  /// Label indicating a log export destination is enabled
  ///
  /// In en, this message translates to:
  /// **'Enabled'**
  String get logExportEnabled;

  /// Label indicating a log export destination is disabled
  ///
  /// In en, this message translates to:
  /// **'Disabled'**
  String get logExportDisabled;

  /// Field label for syslog destination host and port
  ///
  /// In en, this message translates to:
  /// **'Address (host:port)'**
  String get logExportAddress;

  /// Hint text for syslog destination address
  ///
  /// In en, this message translates to:
  /// **'siem.example.com:6514'**
  String get logExportAddressHint;

  /// Field label for optional custom PEM CA certificate bundle
  ///
  /// In en, this message translates to:
  /// **'CA certificate (optional, PEM)'**
  String get logExportCaPem;

  /// Helper text for the optional syslog CA certificate field
  ///
  /// In en, this message translates to:
  /// **'Replaces the system root certificates when verifying the syslog server.'**
  String get logExportCaPemHelp;

  /// Field label for webhook destination HTTPS URL
  ///
  /// In en, this message translates to:
  /// **'Webhook URL'**
  String get logExportUrl;

  /// Hint text for webhook destination HTTPS URL
  ///
  /// In en, this message translates to:
  /// **'https://siem.example.com/events'**
  String get logExportUrlHint;

  /// Field label for write-only webhook Authorization header value
  ///
  /// In en, this message translates to:
  /// **'Authorization header (optional)'**
  String get logExportAuthorization;

  /// Helper text shown when editing a webhook that already has an Authorization header
  ///
  /// In en, this message translates to:
  /// **'Leave empty to keep the stored Authorization header.'**
  String get logExportAuthorizationKeepHelp;

  /// Checkbox label to clear an existing stored Authorization header
  ///
  /// In en, this message translates to:
  /// **'Remove stored Authorization header'**
  String get logExportAuthorizationRemove;

  /// Field label for write-only webhook HMAC signing secret
  ///
  /// In en, this message translates to:
  /// **'Signing secret (optional)'**
  String get logExportSigningSecret;

  /// Helper text explaining the webhook signing secret
  ///
  /// In en, this message translates to:
  /// **'16 to 256 characters. Signs requests with X-OpenSASE-Signature (HMAC-SHA256).'**
  String get logExportSigningSecretHelp;

  /// Helper text shown when editing a webhook that already has a signing secret
  ///
  /// In en, this message translates to:
  /// **'Leave empty to keep the stored signing secret. 16 to 256 characters.'**
  String get logExportSigningSecretKeepHelp;

  /// Checkbox label to clear an existing stored signing secret
  ///
  /// In en, this message translates to:
  /// **'Remove stored signing secret'**
  String get logExportSigningSecretRemove;

  /// Menu item label to send a synthetic test event to an export destination
  ///
  /// In en, this message translates to:
  /// **'Send test event'**
  String get logExportSendTest;

  /// Snackbar message shown when a test event delivery succeeds
  ///
  /// In en, this message translates to:
  /// **'Test event delivered'**
  String get logExportTestOk;

  /// Snackbar message shown when a test event delivery fails
  ///
  /// In en, this message translates to:
  /// **'Test failed: {error}'**
  String logExportTestFailed(String error);

  /// Status text showing when the last successful delivery happened
  ///
  /// In en, this message translates to:
  /// **'Last delivery {when}'**
  String logExportLastDelivery(String when);

  /// Status text shown when a destination has no successful delivery yet
  ///
  /// In en, this message translates to:
  /// **'Never delivered'**
  String get logExportNeverDelivered;

  /// Relative time text for events less than a minute ago
  ///
  /// In en, this message translates to:
  /// **'just now'**
  String get logExportTimeJustNow;

  /// Relative time text in minutes
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 minute ago} other{{count} minutes ago}}'**
  String logExportTimeMinutesAgo(int count);

  /// Relative time text in hours
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 hour ago} other{{count} hours ago}}'**
  String logExportTimeHoursAgo(int count);

  /// Relative time text in days
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 day ago} other{{count} days ago}}'**
  String logExportTimeDaysAgo(int count);

  /// Status count of unsent rows for an export destination
  ///
  /// In en, this message translates to:
  /// **'Lag: {count}'**
  String logExportLag(int count);

  /// Status count of rows dropped by retention before export
  ///
  /// In en, this message translates to:
  /// **'Dropped: {count}'**
  String logExportDropped(int count);

  /// Snackbar message shown after creating or updating an export destination
  ///
  /// In en, this message translates to:
  /// **'Export destination saved'**
  String get logExportSaved;

  /// Snackbar message shown after deleting an export destination
  ///
  /// In en, this message translates to:
  /// **'Export destination deleted'**
  String get logExportDeleted;

  /// Confirmation dialog title when deleting an export destination
  ///
  /// In en, this message translates to:
  /// **'Delete {name}?'**
  String logExportDeleteConfirmTitle(String name);

  /// Confirmation dialog body when deleting an export destination
  ///
  /// In en, this message translates to:
  /// **'Events will no longer be exported to this destination. This cannot be undone.'**
  String get logExportDeleteConfirmBody;

  /// Validation error when destination name length is invalid
  ///
  /// In en, this message translates to:
  /// **'Name must be 1 to 64 characters'**
  String get logExportErrorName;

  /// Validation error when no export stream is selected
  ///
  /// In en, this message translates to:
  /// **'Select at least one stream'**
  String get logExportErrorStreams;

  /// Validation error when syslog address is not host:port
  ///
  /// In en, this message translates to:
  /// **'Address must be host:port'**
  String get logExportErrorAddress;

  /// Validation error when port is outside 1..65535
  ///
  /// In en, this message translates to:
  /// **'Port must be between 1 and 65535'**
  String get logExportErrorPort;

  /// Validation error when CA PEM exceeds 65536 bytes
  ///
  /// In en, this message translates to:
  /// **'CA certificate must be at most 65536 bytes'**
  String get logExportErrorCaPemTooLarge;

  /// Validation error when CA PEM does not contain a PEM certificate
  ///
  /// In en, this message translates to:
  /// **'Must contain at least one PEM certificate'**
  String get logExportErrorCaPemInvalid;

  /// Validation error when webhook URL is invalid
  ///
  /// In en, this message translates to:
  /// **'URL must start with https:// with a host and no credentials (max 2048 characters)'**
  String get logExportErrorUrl;

  /// Validation error when Authorization header exceeds 4096 bytes
  ///
  /// In en, this message translates to:
  /// **'Authorization header must be at most 4096 bytes'**
  String get logExportErrorAuthTooLong;

  /// Validation error when Authorization header contains CR or LF
  ///
  /// In en, this message translates to:
  /// **'Authorization header must not contain line breaks'**
  String get logExportErrorAuthNewline;

  /// Validation error when signing secret length is outside 16..256 bytes
  ///
  /// In en, this message translates to:
  /// **'Signing secret must be 16 to 256 characters'**
  String get logExportErrorSigningSecret;

  /// Title of the client updates settings card
  ///
  /// In en, this message translates to:
  /// **'Client updates'**
  String get clientUpdatesTitle;

  /// Subtitle explaining the client updates settings card
  ///
  /// In en, this message translates to:
  /// **'Choose the OpenSASE client release recommended to devices and the automatic update window for Windows and Linux.'**
  String get clientUpdatesHelp;

  /// Status line showing the effective client version advertised to devices
  ///
  /// In en, this message translates to:
  /// **'Devices are told to run OpenSASE {version}'**
  String clientUpdatesEffective(String version);

  /// Status line shown when no effective client version is configured or available
  ///
  /// In en, this message translates to:
  /// **'Devices are not currently told to update (development build).'**
  String get clientUpdatesEffectiveNone;

  /// Field label for the recommended client version
  ///
  /// In en, this message translates to:
  /// **'Recommended version'**
  String get clientUpdatesRecommendedVersion;

  /// Hint text for the recommended client version field
  ///
  /// In en, this message translates to:
  /// **'e.g. 1.2.0'**
  String get clientUpdatesRecommendedVersionHint;

  /// Helper text explaining that an empty recommended version defaults to the Control Plane version
  ///
  /// In en, this message translates to:
  /// **'Leave empty to use this Control Plane\'s version.'**
  String get clientUpdatesRecommendedVersionHelp;

  /// Section label for the Windows and Linux automatic update schedule
  ///
  /// In en, this message translates to:
  /// **'Automatic updates (Windows and Linux)'**
  String get clientUpdatesAutoUpdate;

  /// Choice label disabling automatic updates
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get clientUpdatesAutoOff;

  /// Choice label enabling automatic updates during a local-time window
  ///
  /// In en, this message translates to:
  /// **'Maintenance window'**
  String get clientUpdatesAutoWindow;

  /// Field label for the maintenance window start time in device local time
  ///
  /// In en, this message translates to:
  /// **'Start (HH:MM)'**
  String get clientUpdatesWindowStart;

  /// Field label for the maintenance window end time in device local time
  ///
  /// In en, this message translates to:
  /// **'End (HH:MM)'**
  String get clientUpdatesWindowEnd;

  /// Helper text explaining the Windows and Linux automatic update maintenance window
  ///
  /// In en, this message translates to:
  /// **'Device local time (24-hour clock). Windows and Linux devices install updates automatically within this window.'**
  String get clientUpdatesWindowHelp;

  /// Validation error when the recommended version is not a valid semver
  ///
  /// In en, this message translates to:
  /// **'Enter a valid version (e.g. 1.2.0) or leave empty'**
  String get clientUpdatesErrorVersion;

  /// Validation error when a maintenance window time is not valid HH:MM
  ///
  /// In en, this message translates to:
  /// **'Use 24-hour HH:MM format (00:00–23:59)'**
  String get clientUpdatesErrorTime;

  /// Validation error when the maintenance window start and end times are identical
  ///
  /// In en, this message translates to:
  /// **'Start and end time must differ'**
  String get clientUpdatesErrorWindowSame;

  /// Note shown to non-admin roles explaining why client update fields are read-only
  ///
  /// In en, this message translates to:
  /// **'Only tenant admins can change client update settings.'**
  String get clientUpdatesAdminOnly;

  /// Snackbar message shown after saving client update settings
  ///
  /// In en, this message translates to:
  /// **'Client update settings saved'**
  String get clientUpdatesSaved;

  /// Field label for destination countries in a firewall rule
  ///
  /// In en, this message translates to:
  /// **'Countries'**
  String get matchCountries;

  /// Hint text for destination countries in a firewall rule
  ///
  /// In en, this message translates to:
  /// **'IT, US, DE'**
  String get matchCountriesHint;

  /// Validation error when a country code is not two uppercase ASCII letters
  ///
  /// In en, this message translates to:
  /// **'Invalid country code \"{code}\" (use two-letter ISO codes, e.g. IT, US)'**
  String matchCountriesInvalid(String code);

  /// Validation error when more than 300 countries are entered in a rule
  ///
  /// In en, this message translates to:
  /// **'At most 300 countries per rule'**
  String get matchCountriesTooMany;

  /// Field label for destination ASNs in a firewall rule
  ///
  /// In en, this message translates to:
  /// **'ASNs'**
  String get matchAsns;

  /// Hint text for destination ASNs in a firewall rule
  ///
  /// In en, this message translates to:
  /// **'13335, 15169'**
  String get matchAsnsHint;

  /// Validation error when ASN input cannot be parsed as numbers in 1..4294967295
  ///
  /// In en, this message translates to:
  /// **'Enter comma-separated ASN numbers (1 to 4294967295)'**
  String get matchAsnsInvalid;

  /// Validation error when more than 1000 ASNs are entered in a rule
  ///
  /// In en, this message translates to:
  /// **'At most 1000 ASNs per rule'**
  String get matchAsnsTooMany;

  /// DB-IP licence attribution and enforcement note under country and ASN rule fields
  ///
  /// In en, this message translates to:
  /// **'IP geolocation by DB-IP. Country and ASN conditions are enforced by the Edge.'**
  String get matchGeoAttribution;

  /// Title of the read-only dedicated egress addresses card on the Settings screen
  ///
  /// In en, this message translates to:
  /// **'Egress addresses'**
  String get egressTitle;

  /// Subtitle explaining dedicated egress addresses and reminding admins to allowlist every Edge
  ///
  /// In en, this message translates to:
  /// **'Dedicated source IP addresses for this tenant\'s Internet traffic. Add the addresses of every Edge to SaaS allowlists so access continues across failover.'**
  String get egressHelp;

  /// Label shown for an Edge where the tenant does not have a dedicated egress address
  ///
  /// In en, this message translates to:
  /// **'Shared address'**
  String get egressShared;

  /// Empty state shown in the egress addresses card when no Edges are available
  ///
  /// In en, this message translates to:
  /// **'No Edges are available for this tenant.'**
  String get egressEmpty;

  /// Tab label for OpenID Connect on the identity provider screen
  ///
  /// In en, this message translates to:
  /// **'OIDC'**
  String get ssoTabOidc;

  /// Tab label for SAML 2.0 on the identity provider screen
  ///
  /// In en, this message translates to:
  /// **'SAML'**
  String get ssoTabSaml;

  /// Error shown when saving SAML while OIDC is configured (HTTP 409)
  ///
  /// In en, this message translates to:
  /// **'Remove the OIDC configuration first'**
  String get ssoConflictRemoveOidc;

  /// Error shown when saving OIDC while SAML is configured (HTTP 409)
  ///
  /// In en, this message translates to:
  /// **'Remove the SAML configuration first'**
  String get ssoConflictRemoveSaml;

  /// Section heading for read-only SAML SP values
  ///
  /// In en, this message translates to:
  /// **'Service Provider (give to your IdP)'**
  String get samlSpSection;

  /// Help text explaining how to register the SP with a SAML IdP
  ///
  /// In en, this message translates to:
  /// **'Configure these values in your SAML 2.0 identity provider, or import the metadata URL directly.'**
  String get samlSpHelp;

  /// Label for the SAML Service Provider Entity ID
  ///
  /// In en, this message translates to:
  /// **'Entity ID'**
  String get samlEntityId;

  /// Label for the SAML Assertion Consumer Service URL
  ///
  /// In en, this message translates to:
  /// **'ACS URL'**
  String get samlAcsUrl;

  /// Label for the SAML SP metadata URL
  ///
  /// In en, this message translates to:
  /// **'Metadata URL'**
  String get samlMetadataUrl;

  /// Button label to open/download the SP metadata XML URL
  ///
  /// In en, this message translates to:
  /// **'Download metadata'**
  String get samlDownloadMetadata;

  /// Label for the parsed Identity Provider Entity ID
  ///
  /// In en, this message translates to:
  /// **'IdP Entity ID'**
  String get samlIdpEntityId;

  /// Section heading for the SAML IdP configuration form
  ///
  /// In en, this message translates to:
  /// **'Identity Provider'**
  String get samlIdpSection;

  /// Radio option to supply IdP metadata by HTTPS URL
  ///
  /// In en, this message translates to:
  /// **'Metadata URL'**
  String get samlMetadataSourceUrl;

  /// Radio option to supply IdP metadata by pasting XML
  ///
  /// In en, this message translates to:
  /// **'Paste metadata XML'**
  String get samlMetadataSourceXml;

  /// Field label for the IdP metadata HTTPS URL
  ///
  /// In en, this message translates to:
  /// **'IdP metadata URL'**
  String get samlIdpMetadataUrl;

  /// Hint text for the IdP metadata HTTPS URL
  ///
  /// In en, this message translates to:
  /// **'https://idp.example.com/metadata.xml'**
  String get samlIdpMetadataUrlHint;

  /// Field label for pasted IdP metadata XML
  ///
  /// In en, this message translates to:
  /// **'IdP metadata XML'**
  String get samlIdpMetadataXml;

  /// Hint text for pasted IdP metadata XML
  ///
  /// In en, this message translates to:
  /// **'<EntityDescriptor ...>'**
  String get samlIdpMetadataXmlHint;

  /// Field label for the SAML assertion attribute containing group names
  ///
  /// In en, this message translates to:
  /// **'Group attribute'**
  String get samlGroupAttribute;

  /// Hint text for the SAML group attribute name
  ///
  /// In en, this message translates to:
  /// **'groups'**
  String get samlGroupAttributeHint;

  /// Validation error for invalid SAML IdP metadata URL
  ///
  /// In en, this message translates to:
  /// **'Metadata URL must start with https://'**
  String get samlErrorMetadataUrl;

  /// Validation error when pasted SAML IdP metadata XML is empty
  ///
  /// In en, this message translates to:
  /// **'Paste the IdP metadata XML'**
  String get samlErrorMetadataXml;

  /// Validation error when SAML group attribute is empty
  ///
  /// In en, this message translates to:
  /// **'Group attribute is required'**
  String get samlErrorGroupAttribute;

  /// No description provided for @samlTest.
  ///
  /// In en, this message translates to:
  /// **'Test'**
  String get samlTest;

  /// No description provided for @samlTestOk.
  ///
  /// In en, this message translates to:
  /// **'The metadata is valid'**
  String get samlTestOk;

  /// No description provided for @samlTestSsoUrl.
  ///
  /// In en, this message translates to:
  /// **'Sign-in address'**
  String get samlTestSsoUrl;

  /// No description provided for @samlTestCert.
  ///
  /// In en, this message translates to:
  /// **'Certificate {subject}, valid until {date}'**
  String samlTestCert(String subject, String date);

  /// No description provided for @samlTestCertExpired.
  ///
  /// In en, this message translates to:
  /// **'Certificate {subject} expired on {date}'**
  String samlTestCertExpired(String subject, String date);

  /// No description provided for @samlTestNote.
  ///
  /// In en, this message translates to:
  /// **'Nothing was saved. To check the whole sign-in, save and sign in from a private window.'**
  String get samlTestNote;

  /// Snackbar message shown after saving SAML configuration
  ///
  /// In en, this message translates to:
  /// **'SAML configuration saved'**
  String get samlSaved;

  /// Snackbar message shown after deleting SAML configuration
  ///
  /// In en, this message translates to:
  /// **'SAML configuration removed'**
  String get samlDeleted;

  /// Confirmation dialog title when deleting SAML configuration
  ///
  /// In en, this message translates to:
  /// **'Remove SAML configuration?'**
  String get samlDeleteConfirmTitle;

  /// Confirmation dialog body when deleting SAML configuration
  ///
  /// In en, this message translates to:
  /// **'Users will no longer be able to sign in or enroll with SAML.'**
  String get samlDeleteConfirmBody;

  /// Field label on allow rules for step-up authentication freshness window
  ///
  /// In en, this message translates to:
  /// **'Require sign-in within'**
  String get ruleAuthMaxAge;

  /// Hint text for the Require sign-in within input
  ///
  /// In en, this message translates to:
  /// **'Optional (min 5 min)'**
  String get ruleAuthMaxAgeHint;

  /// Helper text explaining Require sign-in within bounds
  ///
  /// In en, this message translates to:
  /// **'Leave empty to allow without recent sign-in; minimum 5 minutes, maximum 30 days.'**
  String get ruleAuthMaxAgeHelp;

  /// Dropdown label for selecting minutes or hours on Require sign-in within
  ///
  /// In en, this message translates to:
  /// **'Unit'**
  String get ruleAuthMaxAgeUnit;

  /// Time unit label for minutes
  ///
  /// In en, this message translates to:
  /// **'Minutes'**
  String get unitMinutes;

  /// Time unit label for hours
  ///
  /// In en, this message translates to:
  /// **'Hours'**
  String get unitHours;

  /// Validation error for Require sign-in within field
  ///
  /// In en, this message translates to:
  /// **'Enter between 5 minutes and 30 days'**
  String get ruleAuthMaxAgeInvalid;

  /// Chip label in rule list showing sign-in freshness requirement in minutes
  ///
  /// In en, this message translates to:
  /// **'Sign-in ≤ {n}m'**
  String ruleAuthMaxAgeChipMinutes(int n);

  /// Chip label in rule list showing sign-in freshness requirement in hours
  ///
  /// In en, this message translates to:
  /// **'Sign-in ≤ {n}h'**
  String ruleAuthMaxAgeChipHours(int n);

  /// Navigation destination label for Branch Connector sites
  ///
  /// In en, this message translates to:
  /// **'Sites'**
  String get navSites;

  /// Subtitle for the Sites screen
  ///
  /// In en, this message translates to:
  /// **'Branch office sites and their active/standby Branch Connectors.'**
  String get sitesSubtitle;

  /// Empty state text on the Sites screen
  ///
  /// In en, this message translates to:
  /// **'No sites configured yet.'**
  String get sitesEmpty;

  /// Button label to create a new branch site
  ///
  /// In en, this message translates to:
  /// **'Add site'**
  String get sitesAdd;

  /// Dialog title for creating a branch site
  ///
  /// In en, this message translates to:
  /// **'New site'**
  String get siteNew;

  /// Dialog title for editing a branch site
  ///
  /// In en, this message translates to:
  /// **'Edit site'**
  String get siteEdit;

  /// Field label for site forwarding mode
  ///
  /// In en, this message translates to:
  /// **'Mode'**
  String get siteFieldMode;

  /// Site forwarding mode label for NAT
  ///
  /// In en, this message translates to:
  /// **'NAT'**
  String get siteModeNat;

  /// Site forwarding mode label for routed mode
  ///
  /// In en, this message translates to:
  /// **'Routed'**
  String get siteModeRouted;

  /// Field label for site LAN subnets
  ///
  /// In en, this message translates to:
  /// **'Subnets'**
  String get siteFieldSubnets;

  /// Hint text for site LAN subnets
  ///
  /// In en, this message translates to:
  /// **'10.40.0.0/24, 10.41.0.0/24'**
  String get siteSubnetsHint;

  /// Helper text for site LAN subnets
  ///
  /// In en, this message translates to:
  /// **'Comma-separated IPv4 or IPv6 CIDRs behind this site (1 to 32).'**
  String get siteSubnetsHelp;

  /// Validation error when more than 32 subnets are entered
  ///
  /// In en, this message translates to:
  /// **'At most 32 subnets per site'**
  String get siteSubnetsTooMany;

  /// Validation error for site name
  ///
  /// In en, this message translates to:
  /// **'Name must be 1 to 64 characters'**
  String get siteErrorName;

  /// Label for the site connectors picker
  ///
  /// In en, this message translates to:
  /// **'Connectors'**
  String get siteFieldConnectors;

  /// Helper text for the site connectors picker
  ///
  /// In en, this message translates to:
  /// **'Select up to 2 enrolled devices to serve as this site\'s Branch Connectors.'**
  String get siteConnectorsHelp;

  /// Text shown when a site has no connectors
  ///
  /// In en, this message translates to:
  /// **'No connectors assigned yet.'**
  String get siteNoConnectors;

  /// Text shown in site dialog when tenant has no active devices
  ///
  /// In en, this message translates to:
  /// **'No enrolled devices available in this tenant.'**
  String get siteNoDevices;

  /// Table column header for connector name in Sites screen
  ///
  /// In en, this message translates to:
  /// **'Connector'**
  String get siteColConnector;

  /// Table column header for Edge ID in Sites screen
  ///
  /// In en, this message translates to:
  /// **'Edge'**
  String get siteColEdge;

  /// Table column header for client version in Sites screen
  ///
  /// In en, this message translates to:
  /// **'Version'**
  String get siteColVersion;

  /// Chip label for the active connector of a site
  ///
  /// In en, this message translates to:
  /// **'Active'**
  String get siteRoleActive;

  /// Chip label for a standby connector of a site
  ///
  /// In en, this message translates to:
  /// **'Standby'**
  String get siteRoleStandby;

  /// Snackbar message shown after saving a site
  ///
  /// In en, this message translates to:
  /// **'Site saved'**
  String get siteSaved;

  /// Snackbar message shown after deleting a site
  ///
  /// In en, this message translates to:
  /// **'Site deleted'**
  String get siteDeleted;

  /// Confirmation dialog title when deleting a site
  ///
  /// In en, this message translates to:
  /// **'Delete {name}?'**
  String siteDeleteConfirmTitle(String name);

  /// Confirmation dialog body when deleting a site
  ///
  /// In en, this message translates to:
  /// **'Connectors stay enrolled as devices. In routed mode, the site\'s routes are removed. This cannot be undone.'**
  String get siteDeleteConfirmBody;

  /// Field label on firewall rules for source CIDR prefixes
  ///
  /// In en, this message translates to:
  /// **'Source subnets'**
  String get matchSrcCidrs;

  /// Hint text for firewall rule source subnets
  ///
  /// In en, this message translates to:
  /// **'10.40.0.0/24, 10.40.0.10/32'**
  String get matchSrcCidrsHint;

  /// Helper text explaining source subnets apply at the Edge only
  ///
  /// In en, this message translates to:
  /// **'Comma-separated CIDRs. Applied at the Edge only (routed sites and Workload Gateways).'**
  String get matchSrcCidrsHelp;

  /// Section title for Edge intrusion prevention settings (ADR-0046)
  ///
  /// In en, this message translates to:
  /// **'Intrusion prevention'**
  String get policyIps;

  /// Subtitle for the intrusion prevention policy card
  ///
  /// In en, this message translates to:
  /// **'Inspect forwarded tunnel traffic with Suricata on the Edge.'**
  String get policyIpsHelp;

  /// IPS mode option: disabled
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get ipsModeOff;

  /// IPS mode option: passive alert logging
  ///
  /// In en, this message translates to:
  /// **'Detect'**
  String get ipsModeDetect;

  /// IPS mode option: inline blocking
  ///
  /// In en, this message translates to:
  /// **'Prevent'**
  String get ipsModePrevent;

  /// One-line explanation of IPS off mode
  ///
  /// In en, this message translates to:
  /// **'Off: tunnel traffic is not sent to Suricata.'**
  String get ipsModeOffDesc;

  /// One-line explanation of IPS detect mode
  ///
  /// In en, this message translates to:
  /// **'Detect: inspects forwarded packets with Suricata and logs alerts without blocking. This is the default.'**
  String get ipsModeDetectDesc;

  /// One-line explanation of IPS prevent mode
  ///
  /// In en, this message translates to:
  /// **'Prevent: inspects forwarded packets inline and drops traffic matching drop rules.'**
  String get ipsModePreventDesc;

  /// Notice shown to non-admin roles on the intrusion prevention card
  ///
  /// In en, this message translates to:
  /// **'Only tenant admins can change the intrusion prevention mode.'**
  String get ipsAdminOnly;

  /// Filter chip label on the Activity/flows screen for IPS alert records
  ///
  /// In en, this message translates to:
  /// **'IPS alerts'**
  String get flowsIpsAlerts;

  /// Suricata severity 1 badge label
  ///
  /// In en, this message translates to:
  /// **'High'**
  String get ipsSeverityHigh;

  /// Suricata severity 2 badge label
  ///
  /// In en, this message translates to:
  /// **'Medium'**
  String get ipsSeverityMedium;

  /// Suricata severity 3 badge label
  ///
  /// In en, this message translates to:
  /// **'Low'**
  String get ipsSeverityLow;

  /// Fallback Suricata severity badge label for other numeric levels
  ///
  /// In en, this message translates to:
  /// **'Sev {level}'**
  String ipsSeverityLevel(int level);

  /// Edge IPS status chip label when Suricata is healthy
  ///
  /// In en, this message translates to:
  /// **'Up'**
  String get edgeIpsUp;

  /// Edge IPS status chip label when Suricata is down
  ///
  /// In en, this message translates to:
  /// **'Down'**
  String get edgeIpsDown;

  /// Field label for optional mapped subnet of a routed site
  ///
  /// In en, this message translates to:
  /// **'Mapped to (optional)'**
  String get siteMapLabel;

  /// Helper text explaining when to set a mapped subnet on a routed site
  ///
  /// In en, this message translates to:
  /// **'Use when another site has the same LAN subnet: the network reaches this subnet on the mapped addresses.'**
  String get siteMapHelp;

  /// Validation error when a mapped subnet is invalid or has a different prefix length
  ///
  /// In en, this message translates to:
  /// **'Enter a subnet with the same prefix length'**
  String get siteMapInvalid;

  /// Tooltip for the theme toggle button showing the current theme mode
  ///
  /// In en, this message translates to:
  /// **'Theme: {mode}'**
  String actionTheme(String mode);

  /// Theme mode label for following the system appearance
  ///
  /// In en, this message translates to:
  /// **'System'**
  String get themeSystem;

  /// Theme mode label for the light color scheme
  ///
  /// In en, this message translates to:
  /// **'Light'**
  String get themeLight;

  /// Theme mode label for the dark color scheme
  ///
  /// In en, this message translates to:
  /// **'Dark'**
  String get themeDark;

  /// Section title for local networks excluded from the tunnel (ADR-0054)
  ///
  /// In en, this message translates to:
  /// **'Local networks'**
  String get policyLocalNetworks;

  /// Subtitle explaining local networks left outside the tunnel
  ///
  /// In en, this message translates to:
  /// **'Devices reach these networks directly, outside the tunnel: printers, file shares, the home router. Company sites stay in the tunnel even inside these ranges.'**
  String get policyLocalNetworksHelp;

  /// Switch title to send all traffic including local networks into the tunnel
  ///
  /// In en, this message translates to:
  /// **'Enforce full tunnel'**
  String get policyLocalNetworksEnforceFullTunnel;

  /// Switch subtitle explaining full tunnel enforcement
  ///
  /// In en, this message translates to:
  /// **'Send everything into the tunnel, local networks included. Devices cannot reach printers, file shares or other hosts on their own network.'**
  String get policyLocalNetworksEnforceFullTunnelHelp;

  /// Caption above the default excluded networks shown when the custom list is empty
  ///
  /// In en, this message translates to:
  /// **'Default list'**
  String get policyLocalNetworksDefaultList;

  /// Input label for adding an excluded network CIDR
  ///
  /// In en, this message translates to:
  /// **'CIDR network'**
  String get policyLocalNetworksInputLabel;

  /// Button label to clear the custom excluded networks list and use the defaults
  ///
  /// In en, this message translates to:
  /// **'Restore defaults'**
  String get policyLocalNetworksRestoreDefaults;

  /// Warning shown when an excluded network lies outside private and link-local ranges
  ///
  /// In en, this message translates to:
  /// **'Traffic to public networks in this list leaves without protection.'**
  String get policyLocalNetworksPublicWarning;

  /// Subsection title for local DNS suffixes resolved through the device's own network (ADR-0058)
  ///
  /// In en, this message translates to:
  /// **'Local names'**
  String get policyLocalNames;

  /// Helper text explaining local DNS suffix resolution and its limitations
  ///
  /// In en, this message translates to:
  /// **'Names under these suffixes resolve through the device\'s own network while connected, so nas.lan or printer.home work. The network\'s router sees those queries and they are not filtered. Android does not support local names.'**
  String get policyLocalNamesHelp;

  /// Caption above the default local DNS suffixes shown when the custom list is empty
  ///
  /// In en, this message translates to:
  /// **'Default suffixes'**
  String get policyLocalNamesDefaultList;

  /// Text shown when local DNS suffix resolution is explicitly turned off
  ///
  /// In en, this message translates to:
  /// **'Off: every name resolves through the tunnel.'**
  String get policyLocalNamesNone;

  /// Input label for adding a local DNS suffix
  ///
  /// In en, this message translates to:
  /// **'DNS suffix'**
  String get policyLocalNamesInputLabel;

  /// Button label to turn off local DNS suffix resolution
  ///
  /// In en, this message translates to:
  /// **'Turn off'**
  String get policyLocalNamesTurnOff;

  /// Switch title to allow mDNS resolution for .local names on the local network
  ///
  /// In en, this message translates to:
  /// **'Resolve .local names (mDNS)'**
  String get policyLocalNamesMdns;

  /// Switch subtitle explaining mDNS .local name resolution
  ///
  /// In en, this message translates to:
  /// **'Lets devices find printers and other hosts that announce themselves on the local network.'**
  String get policyLocalNamesMdnsHelp;

  /// Section title for read-only browsing settings on the Web inspection screen
  ///
  /// In en, this message translates to:
  /// **'Read-only browsing'**
  String get webReadOnly;

  /// Chip label for a web rule with the readonly action
  ///
  /// In en, this message translates to:
  /// **'Read-only'**
  String get webActionReadOnly;

  /// Subtitle explaining how read-only browsing works and its scope
  ///
  /// In en, this message translates to:
  /// **'Read-only sites can be read but nothing can be sent to them: only GET, HEAD and OPTIONS, no forms, logins, uploads, WebSocket or file downloads. Pages still run on the device: this is not browser isolation. Set it per site with the \"readonly\" action in a URL rule, or per category below.'**
  String get webReadOnlyHelp;

  /// Warning shown when read-only browsing is configured while TLS inspection is off
  ///
  /// In en, this message translates to:
  /// **'Read-only browsing needs TLS inspection. Turn inspection on, or the policy will be refused.'**
  String get webReadOnlyNeedsInspect;

  /// Field label for web categories restricted to read-only browsing
  ///
  /// In en, this message translates to:
  /// **'Read-only categories'**
  String get webReadOnlyCategories;

  /// Helper text for the read-only categories field
  ///
  /// In en, this message translates to:
  /// **'Category names from the Categories page, one per line. A blocked category stays blocked, and a URL rule for a host decides before its category.'**
  String get webReadOnlyCategoriesHelp;

  /// Switch title controlling whether uninspectable read-only sites are allowed
  ///
  /// In en, this message translates to:
  /// **'Allow sites that cannot be inspected'**
  String get webReadOnlyFailOpen;

  /// Switch subtitle explaining fail-closed vs fail-open behavior for read-only sites
  ///
  /// In en, this message translates to:
  /// **'Off (default): a site whose outcome needs inspection (read-only or isolate) is blocked when the Edge cannot inspect it. On: it is allowed without restrictions and logged.'**
  String get webReadOnlyFailOpenHelp;

  /// No description provided for @navIsolationNodes.
  ///
  /// In en, this message translates to:
  /// **'Isolation nodes'**
  String get navIsolationNodes;

  /// No description provided for @isoNodesCreate.
  ///
  /// In en, this message translates to:
  /// **'New isolation node'**
  String get isoNodesCreate;

  /// No description provided for @isoNodesCreateHelp.
  ///
  /// In en, this message translates to:
  /// **'Choose the Edges the node connects to. The node runs disposable Chromium sessions for the isolate outcome (ADR-0059).'**
  String get isoNodesCreateHelp;

  /// No description provided for @isoNodesFieldEdges.
  ///
  /// In en, this message translates to:
  /// **'Edges'**
  String get isoNodesFieldEdges;

  /// No description provided for @isoNodesFieldEdgesHelp.
  ///
  /// In en, this message translates to:
  /// **'Edge IDs, separated by commas.'**
  String get isoNodesFieldEdgesHelp;

  /// No description provided for @isoNodesCreated.
  ///
  /// In en, this message translates to:
  /// **'Isolation node {name} created'**
  String isoNodesCreated(String name);

  /// No description provided for @isoNodesKeyHelp.
  ///
  /// In en, this message translates to:
  /// **'Single-use key. Pass it to opensase-isolation-node with -provisioning-key-file (or OPENSASE_ISOLATION_KEY) at its first start.'**
  String get isoNodesKeyHelp;

  /// No description provided for @isoNodesEdgesConnected.
  ///
  /// In en, this message translates to:
  /// **'Edges connected'**
  String get isoNodesEdgesConnected;

  /// No description provided for @isoNodesSessions.
  ///
  /// In en, this message translates to:
  /// **'Sessions'**
  String get isoNodesSessions;

  /// No description provided for @isoNodesVersions.
  ///
  /// In en, this message translates to:
  /// **'Versions'**
  String get isoNodesVersions;

  /// No description provided for @isoNodesNotEnrolled.
  ///
  /// In en, this message translates to:
  /// **'Not enrolled'**
  String get isoNodesNotEnrolled;

  /// No description provided for @isoNodesChromiumOld.
  ///
  /// In en, this message translates to:
  /// **'Chromium image older than 21 days: rebuild it'**
  String get isoNodesChromiumOld;

  /// No description provided for @isoNodesEdgeUncovered.
  ///
  /// In en, this message translates to:
  /// **'Edge {edge} has no connected isolation node: its tenants get a block for isolated sites.'**
  String isoNodesEdgeUncovered(String edge);

  /// No description provided for @isoNodesEmpty.
  ///
  /// In en, this message translates to:
  /// **'No isolation node. Without one, the isolate outcome cannot be used.'**
  String get isoNodesEmpty;

  /// No description provided for @revokeConfirmIsolationNode.
  ///
  /// In en, this message translates to:
  /// **'The node\'s certificate stops working and its open sessions end. A new node needs a new provisioning key.'**
  String get revokeConfirmIsolationNode;

  /// No description provided for @webActionIsolate.
  ///
  /// In en, this message translates to:
  /// **'Isolate'**
  String get webActionIsolate;

  /// No description provided for @webIsolation.
  ///
  /// In en, this message translates to:
  /// **'Browser isolation'**
  String get webIsolation;

  /// No description provided for @webIsolationHelp.
  ///
  /// In en, this message translates to:
  /// **'Isolated sites open in a disposable remote browser: the user sees a video of the page and the site\'s code never runs on the device. Downloads, uploads and the clipboard are off. Set it per site with the \"isolate\" action in a URL rule, or per category below.'**
  String get webIsolationHelp;

  /// No description provided for @webIsolateUnavailable.
  ///
  /// In en, this message translates to:
  /// **'No isolation node is available'**
  String get webIsolateUnavailable;

  /// No description provided for @webIsolateNeedsInspect.
  ///
  /// In en, this message translates to:
  /// **'Turn on TLS inspection first'**
  String get webIsolateNeedsInspect;

  /// No description provided for @webIsolateCategories.
  ///
  /// In en, this message translates to:
  /// **'Isolated categories'**
  String get webIsolateCategories;

  /// No description provided for @webIsolateCategoriesHelp.
  ///
  /// In en, this message translates to:
  /// **'Category names from the Categories page, one per line. A blocked category stays blocked, and a URL rule for a host decides before its category.'**
  String get webIsolateCategoriesHelp;

  /// No description provided for @webIsolateOldClients.
  ///
  /// In en, this message translates to:
  /// **'{count} devices run a client too old for isolation: they get a block'**
  String webIsolateOldClients(int count);

  /// No description provided for @webIsolateSessions.
  ///
  /// In en, this message translates to:
  /// **'Open sessions: {count}'**
  String webIsolateSessions(int count);

  /// No description provided for @policyTabForwarding.
  ///
  /// In en, this message translates to:
  /// **'Forwarding'**
  String get policyTabForwarding;

  /// No description provided for @forwardingTitle.
  ///
  /// In en, this message translates to:
  /// **'Forwarding rules'**
  String get forwardingTitle;

  /// No description provided for @forwardingHelp.
  ///
  /// In en, this message translates to:
  /// **'Choose where allowed flows to public destinations leave the network. Evaluated by priority, lowest first; the first match wins.'**
  String get forwardingHelp;

  /// No description provided for @forwardingEmpty.
  ///
  /// In en, this message translates to:
  /// **'No forwarding rules yet. Without rules, every flow leaves from the Edge.'**
  String get forwardingEmpty;

  /// No description provided for @forwardingNew.
  ///
  /// In en, this message translates to:
  /// **'New forwarding rule'**
  String get forwardingNew;

  /// No description provided for @forwardingEdit.
  ///
  /// In en, this message translates to:
  /// **'Edit forwarding rule'**
  String get forwardingEdit;

  /// No description provided for @forwardingConditions.
  ///
  /// In en, this message translates to:
  /// **'Conditions'**
  String get forwardingConditions;

  /// No description provided for @forwardingExit.
  ///
  /// In en, this message translates to:
  /// **'Exit'**
  String get forwardingExit;

  /// No description provided for @forwardingExitEdge.
  ///
  /// In en, this message translates to:
  /// **'Edge'**
  String get forwardingExitEdge;

  /// No description provided for @forwardingExitConnector.
  ///
  /// In en, this message translates to:
  /// **'Connector'**
  String get forwardingExitConnector;

  /// No description provided for @forwardingExitSite.
  ///
  /// In en, this message translates to:
  /// **'Site'**
  String get forwardingExitSite;

  /// No description provided for @forwardingFallback.
  ///
  /// In en, this message translates to:
  /// **'Fallback'**
  String get forwardingFallback;

  /// No description provided for @forwardingFallbackBlock.
  ///
  /// In en, this message translates to:
  /// **'Block the traffic'**
  String get forwardingFallbackBlock;

  /// No description provided for @forwardingFallbackEdge.
  ///
  /// In en, this message translates to:
  /// **'Leave from the Edge'**
  String get forwardingFallbackEdge;

  /// No description provided for @forwardingFallbackHelp.
  ///
  /// In en, this message translates to:
  /// **'Used when no connector of the group is connected.'**
  String get forwardingFallbackHelp;

  /// No description provided for @forwardingConnectorGroup.
  ///
  /// In en, this message translates to:
  /// **'Connector group'**
  String get forwardingConnectorGroup;

  /// No description provided for @forwardingNoConnectors.
  ///
  /// In en, this message translates to:
  /// **'No active connector groups found for this tenant.'**
  String get forwardingNoConnectors;

  /// No description provided for @forwardingConnectorNeedsDomain.
  ///
  /// In en, this message translates to:
  /// **'At least one domain is required when exiting through a Connector.'**
  String get forwardingConnectorNeedsDomain;

  /// No description provided for @forwardingUsers.
  ///
  /// In en, this message translates to:
  /// **'Users'**
  String get forwardingUsers;

  /// No description provided for @forwardingUsersHelp.
  ///
  /// In en, this message translates to:
  /// **'User IDs or emails, one per line; empty = every user'**
  String get forwardingUsersHelp;

  /// No description provided for @forwardingGroups.
  ///
  /// In en, this message translates to:
  /// **'Groups'**
  String get forwardingGroups;

  /// No description provided for @forwardingGroupsHelp.
  ///
  /// In en, this message translates to:
  /// **'Identity provider groups, one per line; empty = every group'**
  String get forwardingGroupsHelp;

  /// No description provided for @forwardingDuplicateId.
  ///
  /// In en, this message translates to:
  /// **'Duplicate rule ID'**
  String get forwardingDuplicateId;

  /// No description provided for @siteFieldEgress.
  ///
  /// In en, this message translates to:
  /// **'Internet exit for forwarding rules'**
  String get siteFieldEgress;

  /// No description provided for @siteEgressHelp.
  ///
  /// In en, this message translates to:
  /// **'Forwarding rules may send traffic to public addresses out of this site\'s own internet line. The connector needs version 1.1.0 or later.'**
  String get siteEgressHelp;

  /// No description provided for @siteEgressChip.
  ///
  /// In en, this message translates to:
  /// **'Internet exit'**
  String get siteEgressChip;

  /// No description provided for @forwardingNoEgressSites.
  ///
  /// In en, this message translates to:
  /// **'No site allows internet exit. Turn on \"Internet exit for forwarding rules\" in a site first.'**
  String get forwardingNoEgressSites;

  /// No description provided for @flowsExit.
  ///
  /// In en, this message translates to:
  /// **'Exit'**
  String get flowsExit;

  /// No description provided for @policyTestDstIpHelp.
  ///
  /// In en, this message translates to:
  /// **'Optional with a domain. Without it, rules by address, country or ASN are not considered.'**
  String get policyTestDstIpHelp;

  /// No description provided for @policyTestIpOrDomainRequired.
  ///
  /// In en, this message translates to:
  /// **'Enter an IP address or a domain'**
  String get policyTestIpOrDomainRequired;

  /// No description provided for @policyTestResultExit.
  ///
  /// In en, this message translates to:
  /// **'Exit'**
  String get policyTestResultExit;

  /// No description provided for @policyTestResultForwardRule.
  ///
  /// In en, this message translates to:
  /// **'Forwarding rule'**
  String get policyTestResultForwardRule;

  /// No description provided for @policyTestExitUnavailableEdge.
  ///
  /// In en, this message translates to:
  /// **'This exit is not available now: the flow would leave from the Edge.'**
  String get policyTestExitUnavailableEdge;

  /// No description provided for @policyTestExitUnavailableBlock.
  ///
  /// In en, this message translates to:
  /// **'This exit is not available now: the flow would be blocked.'**
  String get policyTestExitUnavailableBlock;

  /// No description provided for @forwardingTestDestination.
  ///
  /// In en, this message translates to:
  /// **'Test a destination'**
  String get forwardingTestDestination;

  /// No description provided for @forwardingTestSaveFirst.
  ///
  /// In en, this message translates to:
  /// **'Save the policy first: the test uses the saved policy.'**
  String get forwardingTestSaveFirst;

  /// No description provided for @loginLocalTitle.
  ///
  /// In en, this message translates to:
  /// **'Local account'**
  String get loginLocalTitle;

  /// No description provided for @loginLocalFailed.
  ///
  /// In en, this message translates to:
  /// **'Sign-in failed. Check your email, password and code.'**
  String get loginLocalFailed;

  /// No description provided for @localFieldPassword.
  ///
  /// In en, this message translates to:
  /// **'Password'**
  String get localFieldPassword;

  /// No description provided for @localFieldRepeatPassword.
  ///
  /// In en, this message translates to:
  /// **'Repeat password'**
  String get localFieldRepeatPassword;

  /// No description provided for @localFieldCode.
  ///
  /// In en, this message translates to:
  /// **'6-digit code'**
  String get localFieldCode;

  /// No description provided for @localSetupTitle.
  ///
  /// In en, this message translates to:
  /// **'Set up your account'**
  String get localSetupTitle;

  /// No description provided for @localSetupScanHelp.
  ///
  /// In en, this message translates to:
  /// **'Scan this QR code with your authenticator app, or enter the secret key manually.'**
  String get localSetupScanHelp;

  /// No description provided for @localSetupManualSecret.
  ///
  /// In en, this message translates to:
  /// **'Manual entry key'**
  String get localSetupManualSecret;

  /// No description provided for @localSetupSubmit.
  ///
  /// In en, this message translates to:
  /// **'Complete setup'**
  String get localSetupSubmit;

  /// No description provided for @localSetupPasswordLength.
  ///
  /// In en, this message translates to:
  /// **'Password must be 12 to 128 characters'**
  String get localSetupPasswordLength;

  /// No description provided for @localSetupPasswordMismatch.
  ///
  /// In en, this message translates to:
  /// **'Passwords do not match'**
  String get localSetupPasswordMismatch;

  /// No description provided for @localSetupCodeInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter the 6-digit code from your authenticator app'**
  String get localSetupCodeInvalid;

  /// No description provided for @localSetupDone.
  ///
  /// In en, this message translates to:
  /// **'Your account is ready. Sign in on the portal, or enrol your device from the OpenSASE app.'**
  String get localSetupDone;

  /// No description provided for @localSetupInvalid.
  ///
  /// In en, this message translates to:
  /// **'This setup link is not valid any more. Ask your administrator for a new one.'**
  String get localSetupInvalid;

  /// No description provided for @localAccountsTitle.
  ///
  /// In en, this message translates to:
  /// **'Local accounts'**
  String get localAccountsTitle;

  /// No description provided for @localAccountsEmpty.
  ///
  /// In en, this message translates to:
  /// **'No local accounts yet.'**
  String get localAccountsEmpty;

  /// No description provided for @localUserAdd.
  ///
  /// In en, this message translates to:
  /// **'Add local account'**
  String get localUserAdd;

  /// No description provided for @localUserEdit.
  ///
  /// In en, this message translates to:
  /// **'Edit local account'**
  String get localUserEdit;

  /// No description provided for @localUserColRole.
  ///
  /// In en, this message translates to:
  /// **'Portal role'**
  String get localUserColRole;

  /// No description provided for @localUserColDevices.
  ///
  /// In en, this message translates to:
  /// **'Devices'**
  String get localUserColDevices;

  /// No description provided for @localUserColNetworks.
  ///
  /// In en, this message translates to:
  /// **'Networks'**
  String get localUserColNetworks;

  /// No description provided for @localUserColCountries.
  ///
  /// In en, this message translates to:
  /// **'Countries'**
  String get localUserColCountries;

  /// No description provided for @localUserRoleNone.
  ///
  /// In en, this message translates to:
  /// **'No portal access'**
  String get localUserRoleNone;

  /// No description provided for @localUserRoleViewer.
  ///
  /// In en, this message translates to:
  /// **'Viewer'**
  String get localUserRoleViewer;

  /// No description provided for @localUserRolePolicyEditor.
  ///
  /// In en, this message translates to:
  /// **'Policy editor'**
  String get localUserRolePolicyEditor;

  /// No description provided for @localUserRoleAdmin.
  ///
  /// In en, this message translates to:
  /// **'Admin'**
  String get localUserRoleAdmin;

  /// No description provided for @localUserDevicesChip.
  ///
  /// In en, this message translates to:
  /// **'Devices'**
  String get localUserDevicesChip;

  /// No description provided for @localUserCanEnrolDevices.
  ///
  /// In en, this message translates to:
  /// **'Can enrol devices'**
  String get localUserCanEnrolDevices;

  /// No description provided for @localUserStateSetupPending.
  ///
  /// In en, this message translates to:
  /// **'Setup pending'**
  String get localUserStateSetupPending;

  /// No description provided for @localUserStateActive.
  ///
  /// In en, this message translates to:
  /// **'Active'**
  String get localUserStateActive;

  /// No description provided for @localUserStateLocked.
  ///
  /// In en, this message translates to:
  /// **'Locked'**
  String get localUserStateLocked;

  /// No description provided for @localUserStateDisabled.
  ///
  /// In en, this message translates to:
  /// **'Disabled'**
  String get localUserStateDisabled;

  /// No description provided for @localUserAny.
  ///
  /// In en, this message translates to:
  /// **'Any'**
  String get localUserAny;

  /// No description provided for @localUserNetworksHint.
  ///
  /// In en, this message translates to:
  /// **'10.0.0.0/8, 2001:db8::/32'**
  String get localUserNetworksHint;

  /// No description provided for @localUserNetworksHelp.
  ///
  /// In en, this message translates to:
  /// **'Comma or newline separated CIDRs. Leave empty to allow any network.'**
  String get localUserNetworksHelp;

  /// No description provided for @localUserCountriesHelp.
  ///
  /// In en, this message translates to:
  /// **'Comma-separated two-letter ISO country codes (e.g. IT, DE). Leave empty to allow any country.'**
  String get localUserCountriesHelp;

  /// No description provided for @localUserCountriesGeoWarning.
  ///
  /// In en, this message translates to:
  /// **'Country limits need geolocation data on the Control Plane; without it this user cannot sign in to the portal.'**
  String get localUserCountriesGeoWarning;

  /// No description provided for @localUserDisable.
  ///
  /// In en, this message translates to:
  /// **'Disable'**
  String get localUserDisable;

  /// No description provided for @localUserEnable.
  ///
  /// In en, this message translates to:
  /// **'Enable'**
  String get localUserEnable;

  /// No description provided for @localUserSignOut.
  ///
  /// In en, this message translates to:
  /// **'Sign out everywhere'**
  String get localUserSignOut;

  /// No description provided for @localUserSignOutTitle.
  ///
  /// In en, this message translates to:
  /// **'Sign {email} out everywhere?'**
  String localUserSignOutTitle(String email);

  /// No description provided for @localUserSignOutBody.
  ///
  /// In en, this message translates to:
  /// **'This ends all portal sessions of the user. Their password, authenticator and enrolled devices stay.'**
  String get localUserSignOutBody;

  /// No description provided for @localUserSignedOut.
  ///
  /// In en, this message translates to:
  /// **'{email} is signed out of the portal.'**
  String localUserSignedOut(String email);

  /// No description provided for @localUserReset.
  ///
  /// In en, this message translates to:
  /// **'Reset'**
  String get localUserReset;

  /// No description provided for @localUserResetTitle.
  ///
  /// In en, this message translates to:
  /// **'Reset {email}?'**
  String localUserResetTitle(String email);

  /// No description provided for @localUserResetBody.
  ///
  /// In en, this message translates to:
  /// **'This signs the user out of all sessions and clears their password and authenticator. They must set a new password and authenticator using the new setup link.'**
  String get localUserResetBody;

  /// No description provided for @localUserDeleteTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete local account {email}?'**
  String localUserDeleteTitle(String email);

  /// No description provided for @localUserDeleteBody.
  ///
  /// In en, this message translates to:
  /// **'This removes the local account and signs the user out. The user\'s directory entry stays.'**
  String get localUserDeleteBody;

  /// No description provided for @localUserSetupLinkTitle.
  ///
  /// In en, this message translates to:
  /// **'Setup link for {email}'**
  String localUserSetupLinkTitle(String email);

  /// No description provided for @localUserSetupLinkHelp.
  ///
  /// In en, this message translates to:
  /// **'Send this link to the user. It works once and expires in 72 hours.'**
  String get localUserSetupLinkHelp;

  /// No description provided for @actionSearch.
  ///
  /// In en, this message translates to:
  /// **'Search'**
  String get actionSearch;

  /// No description provided for @actionClear.
  ///
  /// In en, this message translates to:
  /// **'Clear'**
  String get actionClear;

  /// No description provided for @actionShowSecret.
  ///
  /// In en, this message translates to:
  /// **'Show'**
  String get actionShowSecret;

  /// No description provided for @actionHideSecret.
  ///
  /// In en, this message translates to:
  /// **'Hide'**
  String get actionHideSecret;

  /// No description provided for @tablePageRange.
  ///
  /// In en, this message translates to:
  /// **'{from}-{to} of {total}'**
  String tablePageRange(int from, int to, int total);

  /// No description provided for @tablePrevPage.
  ///
  /// In en, this message translates to:
  /// **'Previous page'**
  String get tablePrevPage;

  /// No description provided for @tableNextPage.
  ///
  /// In en, this message translates to:
  /// **'Next page'**
  String get tableNextPage;

  /// No description provided for @emptyNoMatches.
  ///
  /// In en, this message translates to:
  /// **'No matching items'**
  String get emptyNoMatches;

  /// No description provided for @localUserDisableTitle.
  ///
  /// In en, this message translates to:
  /// **'Disable {email}?'**
  String localUserDisableTitle(String email);

  /// No description provided for @localUserDisableBody.
  ///
  /// In en, this message translates to:
  /// **'This signs the user out of all sessions and blocks sign-ins and device enrolments until the account is enabled again.'**
  String get localUserDisableBody;

  /// No description provided for @discardChangesTitle.
  ///
  /// In en, this message translates to:
  /// **'Discard unsaved changes?'**
  String get discardChangesTitle;

  /// No description provided for @discardChangesBody.
  ///
  /// In en, this message translates to:
  /// **'Reloading from the server will discard your unsaved edits.'**
  String get discardChangesBody;

  /// No description provided for @fieldVersion.
  ///
  /// In en, this message translates to:
  /// **'Version'**
  String get fieldVersion;

  /// No description provided for @fieldUpdate.
  ///
  /// In en, this message translates to:
  /// **'Update'**
  String get fieldUpdate;

  /// No description provided for @deviceUpdateInstallsBy.
  ///
  /// In en, this message translates to:
  /// **'Installs by {when}'**
  String deviceUpdateInstallsBy(String when);

  /// No description provided for @deviceUpdateWaitingForUser.
  ///
  /// In en, this message translates to:
  /// **'Waiting for the user'**
  String get deviceUpdateWaitingForUser;

  /// No description provided for @deviceUpdateUpdating.
  ///
  /// In en, this message translates to:
  /// **'Updating…'**
  String get deviceUpdateUpdating;

  /// No description provided for @deviceUpdateFailed.
  ///
  /// In en, this message translates to:
  /// **'Failed'**
  String get deviceUpdateFailed;

  /// No description provided for @deviceUpdateFailedWithError.
  ///
  /// In en, this message translates to:
  /// **'Failed: {error}'**
  String deviceUpdateFailedWithError(String error);

  /// No description provided for @deviceUpdateRequested.
  ///
  /// In en, this message translates to:
  /// **'Requested'**
  String get deviceUpdateRequested;

  /// No description provided for @deviceUpdateByHand.
  ///
  /// In en, this message translates to:
  /// **'Update by hand'**
  String get deviceUpdateByHand;

  /// No description provided for @deviceUpdateUpToDate.
  ///
  /// In en, this message translates to:
  /// **'Up to date'**
  String get deviceUpdateUpToDate;

  /// No description provided for @deviceUpdateUnknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown'**
  String get deviceUpdateUnknown;

  /// No description provided for @deviceUpdateAvailable.
  ///
  /// In en, this message translates to:
  /// **'Update available'**
  String get deviceUpdateAvailable;

  /// No description provided for @deviceUpdatesUpdateSelected.
  ///
  /// In en, this message translates to:
  /// **'Update selected ({count})'**
  String deviceUpdatesUpdateSelected(int count);

  /// No description provided for @deviceUpdatesSelectAllShown.
  ///
  /// In en, this message translates to:
  /// **'Select all shown by the filter'**
  String get deviceUpdatesSelectAllShown;

  /// No description provided for @deviceUpdatesClearSelection.
  ///
  /// In en, this message translates to:
  /// **'Clear selection'**
  String get deviceUpdatesClearSelection;

  /// No description provided for @deviceUpdatesFilterNotUpToDate.
  ///
  /// In en, this message translates to:
  /// **'Not up to date'**
  String get deviceUpdatesFilterNotUpToDate;

  /// No description provided for @deviceUpdateDialogTitle.
  ///
  /// In en, this message translates to:
  /// **'Request client update'**
  String get deviceUpdateDialogTitle;

  /// No description provided for @deviceUpdateDialogVersion.
  ///
  /// In en, this message translates to:
  /// **'Version'**
  String get deviceUpdateDialogVersion;

  /// No description provided for @deviceUpdateDialogVersionHelp.
  ///
  /// In en, this message translates to:
  /// **'Leave empty to use {version}.'**
  String deviceUpdateDialogVersionHelp(String version);

  /// No description provided for @deviceUpdateDialogVersionHelpEmpty.
  ///
  /// In en, this message translates to:
  /// **'Leave empty to use the tenant\'s effective version.'**
  String get deviceUpdateDialogVersionHelpEmpty;

  /// No description provided for @deviceUpdateDialogDeviceCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 device selected.} other{{count} devices selected.}}'**
  String deviceUpdateDialogDeviceCount(int count);

  /// No description provided for @deviceUpdateDialogByHandCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 device must be updated by hand.} other{{count} devices must be updated by hand.}}'**
  String deviceUpdateDialogByHandCount(int count);

  /// No description provided for @deviceUpdateDialogUserImpact.
  ///
  /// In en, this message translates to:
  /// **'Windows and Linux users can wait up to 24 hours. Then the update installs by itself and the connection drops for a few seconds. Android users must tap Update now.'**
  String get deviceUpdateDialogUserImpact;

  /// No description provided for @deviceUpdateDialogConfirm.
  ///
  /// In en, this message translates to:
  /// **'Update'**
  String get deviceUpdateDialogConfirm;

  /// No description provided for @deviceUpdatesResult.
  ///
  /// In en, this message translates to:
  /// **'Update requested: {requested}. Already up to date: {upToDate}.'**
  String deviceUpdatesResult(int requested, int upToDate);

  /// No description provided for @deviceUpdateCancel.
  ///
  /// In en, this message translates to:
  /// **'Cancel update'**
  String get deviceUpdateCancel;

  /// No description provided for @deviceUpdateCancelTitle.
  ///
  /// In en, this message translates to:
  /// **'Cancel update for {name}?'**
  String deviceUpdateCancelTitle(String name);

  /// No description provided for @deviceUpdateCancelBody.
  ///
  /// In en, this message translates to:
  /// **'The open update request will be cancelled. An installation that already started goes on.'**
  String get deviceUpdateCancelBody;

  /// No description provided for @deviceUpdateCancelled.
  ///
  /// In en, this message translates to:
  /// **'Update request cancelled'**
  String get deviceUpdateCancelled;

  /// No description provided for @postureMinClientVersionWarning.
  ///
  /// In en, this message translates to:
  /// **'Devices below the minimum version can only reach the remediation domains. Add the hosts of the update: github.com, *.githubusercontent.com and *.sigstore.dev, or your mirror and *.sigstore.dev.'**
  String get postureMinClientVersionWarning;

  /// No description provided for @policyHistoryButton.
  ///
  /// In en, this message translates to:
  /// **'History'**
  String get policyHistoryButton;

  /// No description provided for @policySaveWithNote.
  ///
  /// In en, this message translates to:
  /// **'Save with a note'**
  String get policySaveWithNote;

  /// No description provided for @policyHistoryTitle.
  ///
  /// In en, this message translates to:
  /// **'Policy history'**
  String get policyHistoryTitle;

  /// No description provided for @policyHistoryNoteLabel.
  ///
  /// In en, this message translates to:
  /// **'Note (optional)'**
  String get policyHistoryNoteLabel;

  /// No description provided for @policyHistoryVersion.
  ///
  /// In en, this message translates to:
  /// **'Version {version}'**
  String policyHistoryVersion(int version);

  /// No description provided for @policyHistoryUnknownAuthor.
  ///
  /// In en, this message translates to:
  /// **'Unknown author'**
  String get policyHistoryUnknownAuthor;

  /// No description provided for @policyHistoryRestoredFrom.
  ///
  /// In en, this message translates to:
  /// **'Restored from version {version}'**
  String policyHistoryRestoredFrom(int version);

  /// No description provided for @policyHistoryBaseline.
  ///
  /// In en, this message translates to:
  /// **'In force when the history started'**
  String get policyHistoryBaseline;

  /// No description provided for @policyHistoryInForce.
  ///
  /// In en, this message translates to:
  /// **'In force'**
  String get policyHistoryInForce;

  /// No description provided for @policyHistoryErased.
  ///
  /// In en, this message translates to:
  /// **'Content removed with a user it named'**
  String get policyHistoryErased;

  /// No description provided for @policyHistoryLoadMore.
  ///
  /// In en, this message translates to:
  /// **'Load more'**
  String get policyHistoryLoadMore;

  /// No description provided for @policyHistoryRetry.
  ///
  /// In en, this message translates to:
  /// **'Retry'**
  String get policyHistoryRetry;

  /// No description provided for @policyHistoryEmpty.
  ///
  /// In en, this message translates to:
  /// **'No policy versions recorded yet.'**
  String get policyHistoryEmpty;

  /// No description provided for @policyHistorySelectVersion.
  ///
  /// In en, this message translates to:
  /// **'Select a version to see what changed.'**
  String get policyHistorySelectVersion;

  /// No description provided for @policyHistoryAllVersions.
  ///
  /// In en, this message translates to:
  /// **'All versions'**
  String get policyHistoryAllVersions;

  /// No description provided for @policyHistoryCompareWith.
  ///
  /// In en, this message translates to:
  /// **'Compare with'**
  String get policyHistoryCompareWith;

  /// No description provided for @policyHistoryComparePrevious.
  ///
  /// In en, this message translates to:
  /// **'Previous version'**
  String get policyHistoryComparePrevious;

  /// No description provided for @policyHistoryCompareCurrent.
  ///
  /// In en, this message translates to:
  /// **'Version in force'**
  String get policyHistoryCompareCurrent;

  /// No description provided for @policyHistoryNoPrevious.
  ///
  /// In en, this message translates to:
  /// **'This is the oldest version kept. There is no previous version to compare with.'**
  String get policyHistoryNoPrevious;

  /// No description provided for @policyHistoryComparing.
  ///
  /// In en, this message translates to:
  /// **'Version {from} to version {to}'**
  String policyHistoryComparing(int from, int to);

  /// No description provided for @policyHistoryRestore.
  ///
  /// In en, this message translates to:
  /// **'Restore'**
  String get policyHistoryRestore;

  /// No description provided for @policyRestoreTitle.
  ///
  /// In en, this message translates to:
  /// **'Restore version {version}'**
  String policyRestoreTitle(int version);

  /// No description provided for @policyRestoreWarning.
  ///
  /// In en, this message translates to:
  /// **'These settings change on all devices as soon as you restore:'**
  String get policyRestoreWarning;

  /// No description provided for @policyRestoreConflict.
  ///
  /// In en, this message translates to:
  /// **'The policy changed in the meantime. Check the changes again.'**
  String get policyRestoreConflict;

  /// No description provided for @policyRestoreInvalid.
  ///
  /// In en, this message translates to:
  /// **'This version is no longer valid: {error}'**
  String policyRestoreInvalid(String error);

  /// No description provided for @policyHistoryNotKept.
  ///
  /// In en, this message translates to:
  /// **'This version is no longer kept.'**
  String get policyHistoryNotKept;

  /// No description provided for @policyRestoreSuccess.
  ///
  /// In en, this message translates to:
  /// **'Version {from} restored as version {to}'**
  String policyRestoreSuccess(int from, int to);

  /// No description provided for @policyDiffAdded.
  ///
  /// In en, this message translates to:
  /// **'Added'**
  String get policyDiffAdded;

  /// No description provided for @policyDiffRemoved.
  ///
  /// In en, this message translates to:
  /// **'Removed'**
  String get policyDiffRemoved;

  /// No description provided for @policyDiffChanged.
  ///
  /// In en, this message translates to:
  /// **'Changed'**
  String get policyDiffChanged;

  /// No description provided for @policyDiffReordered.
  ///
  /// In en, this message translates to:
  /// **'Order changed'**
  String get policyDiffReordered;

  /// No description provided for @policyDiffOn.
  ///
  /// In en, this message translates to:
  /// **'on'**
  String get policyDiffOn;

  /// No description provided for @policyDiffOff.
  ///
  /// In en, this message translates to:
  /// **'off'**
  String get policyDiffOff;

  /// No description provided for @policyDiffNotSet.
  ///
  /// In en, this message translates to:
  /// **'not set'**
  String get policyDiffNotSet;

  /// No description provided for @policyDiffShowJson.
  ///
  /// In en, this message translates to:
  /// **'Show JSON'**
  String get policyDiffShowJson;

  /// No description provided for @policyDiffHideJson.
  ///
  /// In en, this message translates to:
  /// **'Hide JSON'**
  String get policyDiffHideJson;

  /// No description provided for @policyDiffShowMore.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Show 1 more} other{Show {count} more}}'**
  String policyDiffShowMore(int count);

  /// No description provided for @policyDiffAndMore.
  ///
  /// In en, this message translates to:
  /// **'and {count} more'**
  String policyDiffAndMore(int count);

  /// No description provided for @policyDiffHiddenChanged.
  ///
  /// In en, this message translates to:
  /// **'The value changed (hidden)'**
  String get policyDiffHiddenChanged;

  /// No description provided for @policyDiffHiddenValue.
  ///
  /// In en, this message translates to:
  /// **'(hidden value)'**
  String get policyDiffHiddenValue;

  /// No description provided for @policyDiffOmitted.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 more change is not shown} other{{count} more changes are not shown}}'**
  String policyDiffOmitted(int count);

  /// No description provided for @policyDiffNoDifferences.
  ///
  /// In en, this message translates to:
  /// **'No differences'**
  String get policyDiffNoDifferences;

  /// No description provided for @policySectionDisableKillSwitch.
  ///
  /// In en, this message translates to:
  /// **'Disable kill switch'**
  String get policySectionDisableKillSwitch;

  /// No description provided for @policySectionSaasBlockApps.
  ///
  /// In en, this message translates to:
  /// **'Blocked apps'**
  String get policySectionSaasBlockApps;

  /// No description provided for @policySectionSaasBlockCategories.
  ///
  /// In en, this message translates to:
  /// **'Blocked categories'**
  String get policySectionSaasBlockCategories;

  /// No description provided for @policySectionSaasAllowApps.
  ///
  /// In en, this message translates to:
  /// **'Allowed apps'**
  String get policySectionSaasAllowApps;

  /// No description provided for @policySectionWebCategoryRules.
  ///
  /// In en, this message translates to:
  /// **'Category rules'**
  String get policySectionWebCategoryRules;

  /// No description provided for @policySectionWebMcp.
  ///
  /// In en, this message translates to:
  /// **'MCP'**
  String get policySectionWebMcp;

  /// No description provided for @policySectionMesh.
  ///
  /// In en, this message translates to:
  /// **'Mesh'**
  String get policySectionMesh;

  /// No description provided for @policySectionMeshRules.
  ///
  /// In en, this message translates to:
  /// **'Mesh rules'**
  String get policySectionMeshRules;

  /// No description provided for @policySectionMeshDirectLinks.
  ///
  /// In en, this message translates to:
  /// **'Direct links'**
  String get policySectionMeshDirectLinks;

  /// No description provided for @policySaveWithOptions.
  ///
  /// In en, this message translates to:
  /// **'Save with options'**
  String get policySaveWithOptions;

  /// No description provided for @policyConfirmSwitchTitle.
  ///
  /// In en, this message translates to:
  /// **'Undo unless I confirm within 10 minutes'**
  String get policyConfirmSwitchTitle;

  /// No description provided for @policyConfirmSwitchSubtitle.
  ///
  /// In en, this message translates to:
  /// **'If the change cuts off access, the previous policy comes back by itself.'**
  String get policyConfirmSwitchSubtitle;

  /// No description provided for @policyPendingCountdown.
  ///
  /// In en, this message translates to:
  /// **'Version {version} is undone in {time} unless it is confirmed'**
  String policyPendingCountdown(int version, String time);

  /// No description provided for @policyPendingCountdownSemantic.
  ///
  /// In en, this message translates to:
  /// **'Version {version} waits for confirmation'**
  String policyPendingCountdownSemantic(int version);

  /// No description provided for @policyPendingUndoing.
  ///
  /// In en, this message translates to:
  /// **'Version {version} is being undone'**
  String policyPendingUndoing(int version);

  /// No description provided for @policyPendingConfirm.
  ///
  /// In en, this message translates to:
  /// **'Confirm'**
  String get policyPendingConfirm;

  /// No description provided for @policyPendingRevert.
  ///
  /// In en, this message translates to:
  /// **'Undo now'**
  String get policyPendingRevert;

  /// No description provided for @policyPendingConfirmed.
  ///
  /// In en, this message translates to:
  /// **'Version {version} confirmed'**
  String policyPendingConfirmed(int version);

  /// No description provided for @policyPendingUndone.
  ///
  /// In en, this message translates to:
  /// **'Version {version} undone'**
  String policyPendingUndone(int version);

  /// No description provided for @policyPendingAlreadySettled.
  ///
  /// In en, this message translates to:
  /// **'This change was already confirmed or undone'**
  String get policyPendingAlreadySettled;

  /// No description provided for @policyPendingWasUndone.
  ///
  /// In en, this message translates to:
  /// **'Version {version} was undone'**
  String policyPendingWasUndone(int version);

  /// No description provided for @policyPendingSaveDisabled.
  ///
  /// In en, this message translates to:
  /// **'Confirm or undo the change that waits first'**
  String get policyPendingSaveDisabled;

  /// No description provided for @policyHistoryRevertedTo.
  ///
  /// In en, this message translates to:
  /// **'Undone, back to version {version}'**
  String policyHistoryRevertedTo(int version);
}

class _AppLocalizationsDelegate extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) => <String>['en', 'it'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'it':
      return AppLocalizationsIt();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
