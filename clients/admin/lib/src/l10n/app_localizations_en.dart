// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'OpenSASE Admin';

  @override
  String get navOverview => 'Overview';

  @override
  String get navTenants => 'Tenants';

  @override
  String get navUsers => 'Users';

  @override
  String get navPolicy => 'Policy';

  @override
  String get navPolicyTest => 'Policy test';

  @override
  String get navPrivateApps => 'Private apps';

  @override
  String get navConnectors => 'Connectors';

  @override
  String get navDevices => 'Devices';

  @override
  String get navEdges => 'Edges';

  @override
  String get navStatus => 'Status';

  @override
  String get navActivity => 'Activity';

  @override
  String get navSettings => 'Settings';

  @override
  String get actionSave => 'Save';

  @override
  String get actionCancel => 'Cancel';

  @override
  String get actionDelete => 'Delete';

  @override
  String get actionAdd => 'Add';

  @override
  String get actionEdit => 'Edit';

  @override
  String get actionCreate => 'Create';

  @override
  String get actionRevoke => 'Revoke';

  @override
  String get actionRefresh => 'Refresh';

  @override
  String get actionReload => 'Discard changes';

  @override
  String get actionClose => 'Close';

  @override
  String get actionCopy => 'Copy';

  @override
  String get actionLogout => 'Sign out';

  @override
  String get actionMoveUp => 'Move up';

  @override
  String get actionMoveDown => 'Move down';

  @override
  String get msgCopied => 'Copied to the clipboard';

  @override
  String get msgSaved => 'Saved. Device snapshots are being recompiled.';

  @override
  String msgError(String error) {
    return 'Error: $error';
  }

  @override
  String get msgSessionExpired => 'The admin token was rejected. Sign in again.';

  @override
  String get emptyNothingHere => 'Nothing here yet';

  @override
  String get emptyNoTenant => 'Create or select a tenant first.';

  @override
  String get tenantPicker => 'Tenant';

  @override
  String get loginTitle => 'OpenSASE administration';

  @override
  String get loginSubtitle => 'Paste the admin token of this Control Plane.';

  @override
  String get loginToken => 'Admin token';

  @override
  String get loginRemember => 'Remember for this tab';

  @override
  String get loginRememberHint =>
      'Kept in this tab\'s session storage until the tab is closed. Otherwise the token stays in memory only.';

  @override
  String get loginSubmit => 'Sign in';

  @override
  String loginFailed(String error) {
    return 'Sign-in failed: $error';
  }

  @override
  String get loginTokenRequired => 'Enter the admin token';

  @override
  String get fieldId => 'ID';

  @override
  String get fieldIdOptional => 'ID (optional, generated if empty)';

  @override
  String get fieldName => 'Name';

  @override
  String get fieldEmail => 'Email';

  @override
  String get fieldGroup => 'Group';

  @override
  String get fieldUser => 'User';

  @override
  String get fieldPlatform => 'Platform';

  @override
  String get fieldCreated => 'Created';

  @override
  String get fieldLastSeen => 'Last seen';

  @override
  String get fieldStatus => 'Status';

  @override
  String get fieldInvalidId => 'Letters, digits, \'.\', \'_\' and \'-\'; must start with a letter or digit';

  @override
  String get fieldRequired => 'Required';

  @override
  String get statusRevoked => 'Revoked';

  @override
  String get statusActive => 'Active';

  @override
  String get statusOnline => 'Online';

  @override
  String get statusOffline => 'Offline';

  @override
  String get never => 'never';

  @override
  String get tenantsCreate => 'New tenant';

  @override
  String get usersCreate => 'New user';

  @override
  String get usersProvisioningKey => 'Provisioning key';

  @override
  String provTitle(String user) {
    return 'Provisioning key for $user';
  }

  @override
  String get provMaxUses => 'Max uses';

  @override
  String get provValidHours => 'Valid for (hours)';

  @override
  String get provGenerate => 'Generate';

  @override
  String get provShownOnce => 'This key is shown only once. Copy it or let the user scan the QR code now.';

  @override
  String provExpires(String time) {
    return 'Expires $time';
  }

  @override
  String get provNoControlUrl => 'Set the control URL with its #sha256= pin in Settings to show an enrollment QR code.';

  @override
  String get provScan => 'Scan with the OpenSASE app to enroll';

  @override
  String get provLink => 'Enrollment link';

  @override
  String get settingsControlUrl => 'Control URL for enrollment';

  @override
  String get settingsControlUrlHint => 'https://cp.example.com:9443#sha256=<root CA SHA-256>';

  @override
  String get settingsControlUrlHelp =>
      'Put into enrollment QR codes. The #sha256= fragment pins the provider root CA (opensasectl prints it).';

  @override
  String get settingsUseOrigin => 'Use this origin';

  @override
  String get settingsTokenInfo =>
      'The admin token is held in memory, and in this tab\'s session storage only if you chose so at sign-in. It is never written to local storage.';

  @override
  String get policyTabForm => 'Form';

  @override
  String get policyTabJson => 'JSON';

  @override
  String get policyGeneral => 'General';

  @override
  String get policyDefaultAction => 'Default action';

  @override
  String get policyNotSet => 'Not set (server default)';

  @override
  String get policyAllowUserRules => 'Allow user rules';

  @override
  String get policyAllowUserRulesHelp => 'Users may add personal rules and per-app policies below the tenant layer.';

  @override
  String get policyLockdown => 'Lockdown';

  @override
  String get policyLockdownHelp => 'Apps without a tenant app policy are blocked; user rules can only block.';

  @override
  String get policyRules => 'Tenant rules';

  @override
  String get policyRulesHelp =>
      'Evaluated by priority, lowest first; the first match wins. All filled match fields must match.';

  @override
  String get policyApps => 'Per-app policies';

  @override
  String get policyAppsHelp => 'Mandatory verdicts per Android package and network.';

  @override
  String get policyDns => 'DNS';

  @override
  String get policyBlockResponse => 'Block response';

  @override
  String get policyBlocklists => 'Blocklists';

  @override
  String get policyAllowDomains => 'Allowed domains (override blocklists)';

  @override
  String get policyBlockDomains => 'Blocked domains';

  @override
  String get policyDecide => 'Cloud decisions (ask)';

  @override
  String get policyDecideDefault => 'Decide default';

  @override
  String get policyDecideBlockDomains => 'Domains blocked by the cloud';

  @override
  String get policyDecideBlockCidrs => 'CIDRs blocked by the cloud';

  @override
  String get policyOnePerLine => 'One per line; \"*.example.com\" also matches example.com';

  @override
  String policyJsonInvalid(String error) {
    return 'Invalid JSON: $error';
  }

  @override
  String get policyJsonLocked => 'The JSON tab has an error. Fix it to edit the form.';

  @override
  String get policyIssues => 'Fix these problems before saving:';

  @override
  String policyServerError(String error) {
    return 'The Control Plane rejected the policy: $error';
  }

  @override
  String get policyUnsaved => 'Unsaved changes';

  @override
  String get ruleNew => 'New rule';

  @override
  String get ruleEdit => 'Edit rule';

  @override
  String get rulePriority => 'Priority';

  @override
  String get ruleAction => 'Action';

  @override
  String get ruleLog => 'Log matching flows';

  @override
  String get ruleDescription => 'Description';

  @override
  String get ruleMatch => 'Match';

  @override
  String get ruleMatchAny => 'any';

  @override
  String get matchApps => 'Apps (package names)';

  @override
  String get matchNetworks => 'Networks';

  @override
  String get matchProtocols => 'Protocols';

  @override
  String get matchCidrs => 'Destination CIDRs';

  @override
  String get matchPorts => 'Destination ports';

  @override
  String get matchPortsHint => '443, 8000-8080';

  @override
  String get matchDomains => 'Domains';

  @override
  String get appPackage => 'Package name';

  @override
  String get appNew => 'New app policy';

  @override
  String get networkWifi => 'Wi-Fi';

  @override
  String get networkCellular => 'Mobile data';

  @override
  String get networkRoaming => 'Roaming';

  @override
  String get networkEthernet => 'Ethernet';

  @override
  String get networkUnknown => 'Unknown';

  @override
  String get actionAllow => 'Allow';

  @override
  String get actionBlock => 'Block';

  @override
  String get actionAsk => 'Ask cloud';

  @override
  String get actionUnset => 'Not set';

  @override
  String get blocklistNew => 'New blocklist';

  @override
  String get blocklistCategory => 'Category';

  @override
  String blocklistDomainsCount(int count) {
    return '$count domains';
  }

  @override
  String get privateAppsHelp =>
      'Private apps are reachable by name only, through a Connector group (ZTNA). Saving updates the tenant policy.';

  @override
  String get privateAppNew => 'New private app';

  @override
  String get privateAppEdit => 'Edit private app';

  @override
  String get privateAppPorts => 'TCP ports';

  @override
  String get privateAppUdpPorts => 'UDP ports';

  @override
  String get privateAppConnectorGroup => 'Connector group';

  @override
  String get privateAppUsers => 'Users (IDs or emails; empty = every user)';

  @override
  String get privateAppEveryone => 'everyone';

  @override
  String get connectorsCreate => 'New Connector';

  @override
  String connectorsCreated(String name) {
    return 'Connector $name created';
  }

  @override
  String get connectorsKeyHelp =>
      'Single-use key, valid 24 hours. Save it in a file and pass the file with opensase-connector -key-file at the first start.';

  @override
  String get connectorsGroupHint => 'default';

  @override
  String revokeConfirmTitle(String name) {
    return 'Revoke $name?';
  }

  @override
  String get revokeConfirmConnector =>
      'The connector\'s certificate stops working on the next Edge sync (about 10 seconds). This cannot be undone.';

  @override
  String get revokeConfirmDevice => 'The device loses access and must enroll again. This cannot be undone.';

  @override
  String get revokeConfirmEdge =>
      'The Edge is refused by the Control Plane; its ID cannot be reused. This cannot be undone.';

  @override
  String get edgesCreate => 'Register Edge';

  @override
  String get edgesCreateHelp => 'Register the Edge ID before starting the Edge with its certificate.';

  @override
  String get edgesFieldTenant => 'Tenant (Private Edge)';

  @override
  String get edgesFieldTenantHelp =>
      'Optional. Binds the Edge to one tenant; leave empty for a public multi-tenant Edge.';

  @override
  String get edgesPublic => 'public';

  @override
  String get flowsVerdict => 'Verdict';

  @override
  String get flowsLayer => 'Layer';

  @override
  String get flowsWhere => 'Where';

  @override
  String get flowsDevice => 'Device';

  @override
  String get flowsSearch => 'Search domain, IP, port, app, rule';

  @override
  String get flowsAny => 'Any';

  @override
  String get flowsAutoRefresh => 'Auto refresh (10 s)';

  @override
  String get flowsTime => 'Time';

  @override
  String get flowsDestination => 'Destination';

  @override
  String get flowsApp => 'App';

  @override
  String get flowsRule => 'Rule';

  @override
  String get flowsBytes => 'Bytes out/in';

  @override
  String flowsShown(int shown, int total) {
    return '$shown of $total flows';
  }

  @override
  String get overviewDevices => 'Active devices';

  @override
  String get overviewConnectorsOnline => 'Connectors online';

  @override
  String get overviewEdges => 'Edges';

  @override
  String get overviewBlocksHour => 'Blocks in the last hour';

  @override
  String overviewChartTitle(int count) {
    return 'Verdicts by layer (last $count flows)';
  }

  @override
  String overviewOf(int total) {
    return 'of $total';
  }

  @override
  String get verdictAllow => 'Allowed';

  @override
  String get verdictBlock => 'Blocked';

  @override
  String get verdictOther => 'Other';

  @override
  String get msgSettingsSaved => 'Settings saved';

  @override
  String get navAdminTokens => 'Admin tokens';

  @override
  String get adminTokensCreate => 'New admin token';

  @override
  String get adminTokensCreateHelp =>
      'An admin token administers this tenant only: users, policy, private apps, connectors, devices and activity. It cannot see other tenants, create tenants or manage Edges.';

  @override
  String get adminTokensNameHint => 'who or what uses it, e.g. ops team';

  @override
  String get adminTokensFieldDays => 'Valid for (days)';

  @override
  String get adminTokensFieldDaysHelp => 'From 1 to 365 days';

  @override
  String adminTokensCreated(String name) {
    return 'Admin token $name created';
  }

  @override
  String get adminTokensShownOnce => 'This token is shown only once. Copy it now and store it in a password manager.';

  @override
  String get adminTokensUseHelp =>
      'Sign in to the portal with it, or use it with opensasectl (-token-file or \$OPENSASE_ADMIN_TOKEN).';

  @override
  String get adminTokensEmpty => 'No admin tokens for this tenant yet';

  @override
  String get adminTokensThisSession => '(this session)';

  @override
  String get adminTokensRevokeOwn => 'This is the token of the current session: you will be signed out.';

  @override
  String get revokeConfirmAdminToken => 'The token stops working at once. This cannot be undone.';

  @override
  String get fieldExpires => 'Expires';

  @override
  String get fieldLastUsed => 'Last used';

  @override
  String get statusExpired => 'Expired';

  @override
  String get navAudit => 'Audit';

  @override
  String get auditEmpty => 'No admin changes recorded for this tenant yet';

  @override
  String get auditHelp => 'Every admin change on this tenant, by whom and with what result. Kept for 365 days.';

  @override
  String get fieldActor => 'Actor';

  @override
  String get fieldMethod => 'Action';

  @override
  String get fieldPath => 'Path';

  @override
  String get fieldResult => 'Result';

  @override
  String get auditActorSuper => 'super-admin';

  @override
  String get fieldTime => 'Time';

  @override
  String get navSaas => 'SaaS apps';

  @override
  String get saasHelp =>
      'Block well-known SaaS apps or whole categories. Enforced on DNS by devices and Edges, and on the TLS server name of every Edge flow, so apps cannot be reached by address either.';

  @override
  String get saasBlockCategory => 'Block every app of this category';

  @override
  String get saasDiscovered => 'Seen in recent flows:';

  @override
  String saasSeen(int count) {
    return '$count flows';
  }

  @override
  String get statusBlocked => 'Blocked';

  @override
  String get statusAllowed => 'Allowed';

  @override
  String get saasCatFileSharing => 'File sharing';

  @override
  String get saasCatWebmail => 'Webmail';

  @override
  String get saasCatAiAssistant => 'AI assistants';

  @override
  String get saasCatSocialMedia => 'Social media';

  @override
  String get saasCatMessaging => 'Messaging';

  @override
  String get saasCatCollaboration => 'Collaboration';

  @override
  String get saasCatStreaming => 'Streaming';

  @override
  String get saasCatCodeHosting => 'Code hosting and paste sites';

  @override
  String get navWeb => 'Web inspection';

  @override
  String get webHelp =>
      'Decrypt the tenant\'s HTTPS at the Edge to enforce URL rules and set request headers. Devices must trust the tenant\'s inspection root.';

  @override
  String get webInspect => 'Inspect TLS';

  @override
  String get webInspectHelp =>
      'The Edge terminates TLS with a certificate from the tenant\'s inspection root and checks every request. QUIC of these devices is refused, so browsers use inspected TCP.';

  @override
  String get webBlockEch => 'Block Encrypted Client Hello';

  @override
  String get webBlockEchHelp => 'Remove ECH from DNS answers so the Edge sees real server names';

  @override
  String get webBypass => 'Never decrypt';

  @override
  String get webBypassHelp =>
      'One domain per line (*.bank.example). For certificate-pinned apps, banking and health sites.';

  @override
  String get webRules => 'URL rules';

  @override
  String get webRulesHelp =>
      'Matched in order on each request; the first match decides, no match allows. Paths are normalized and case-insensitive.';

  @override
  String get webAddRule => 'Add rule';

  @override
  String get webDomains => 'Domains (comma-separated)';

  @override
  String get webPaths => 'Path prefixes (empty = every path)';

  @override
  String get webPathsInvalid => 'Each path must start with /';

  @override
  String get webMethods => 'Methods (empty = every method)';

  @override
  String get webAction => 'Action (allow or block)';

  @override
  String get webHeaders => 'Request headers';

  @override
  String get webHeadersHelp =>
      'Set on every request to a matching host, replacing what the client sent, for example to restrict a SaaS login to the company\'s own account.';

  @override
  String get webAddHeader => 'Add header';

  @override
  String get webHeaderName => 'Header name';

  @override
  String get webHeaderValue => 'Value';

  @override
  String get webRootButton => 'Inspection root';

  @override
  String get webRootTitle => 'Tenant inspection root';

  @override
  String get webRootHelp =>
      'Install this certificate as a trusted root on the tenant\'s devices (MDM, system store). Devices that do not trust it cannot open inspected sites.';

  @override
  String get webDlp => 'Data loss prevention';

  @override
  String get webDlpHelp =>
      'Scans uploads, and file downloads where enabled, on the inspected path (up to 8 MiB), including the text inside Office documents, PDF files and ZIP archives. Matches are recorded, never the data. Switch: also block bodies that cannot be scanned (too large or compressed).';

  @override
  String get webAddDlp => 'Add DLP rule';

  @override
  String get webDlpDetectors => 'Detectors (comma-separated)';

  @override
  String webDlpDetectorsHelp(String list) {
    return 'Built-in detectors: $list. Card numbers, IBANs and tax codes are checksum-validated.';
  }

  @override
  String get webDlpUnknown => 'Unknown detector';

  @override
  String get webDlpPatterns => 'Custom patterns (regular expressions, one per line)';

  @override
  String get webDlpDomains => 'Domains (empty = every inspected host)';

  @override
  String get webDlpMin => 'Matches needed';

  @override
  String get webDlpMinInvalid => 'At least 1';

  @override
  String get webDlpLog => 'Log';

  @override
  String get webDlpAllHosts => 'every host';

  @override
  String webDlpPatternCount(int n) {
    return '$n patterns';
  }

  @override
  String get webDlpBlockUnscanned => 'Block bodies that cannot be scanned';

  @override
  String get webAvUploads => 'Scan uploads for malware';

  @override
  String get webAvDownloads => 'Scan file downloads for malware';

  @override
  String get webAvDownloadsHelp =>
      'Attachments and file types (archives, executables, documents); web pages and streamed media are not held back. ClamAV on the Edge, up to 20 MiB.';

  @override
  String get webAvBlockUnscanned => 'Block what cannot be scanned';

  @override
  String get webAvBlockUnscannedHelp => 'Files over 20 MiB, partial (range) downloads, or no scanner reachable.';

  @override
  String get webDlpDownloads => 'Also scan file downloads';

  @override
  String get webDlpBoth => 'uploads and downloads';

  @override
  String get webDlpUploadsOnly => 'uploads';

  @override
  String get navCategories => 'Web categories';

  @override
  String get categoriesHelp =>
      'Block whole categories of sites from a public category list. Enforced by the Edge on DNS and on the server name of every connection; the tenant\'s DNS allow list wins.';

  @override
  String get categoriesNotLoaded =>
      'No category list is loaded on the Control Plane (flags -categories-file / -categories-url). Selected categories are saved but not enforced yet.';

  @override
  String categoriesSource(String source, String licence, String when) {
    return 'Source: $source ($licence), updated $when.';
  }

  @override
  String get categoriesFilter => 'Filter categories';

  @override
  String categoriesDomains(String n) {
    return '$n domains';
  }

  @override
  String categoriesUrls(String n) {
    return '$n pages (blocked on inspected traffic)';
  }

  @override
  String get categoriesRiskTitle => 'Risk';

  @override
  String get categoriesRiskHelp =>
      'Sites that no list knows yet. Newly registered domains and unknown sites are where new phishing and malware appear first. Blocked at DNS and on the destination of every connection.';

  @override
  String get categoriesNewlyRegistered => 'Newly registered domains';

  @override
  String get categoriesNewlyRegisteredHelp => 'Domains registered in the last 30 days, from daily public lists.';

  @override
  String get categoriesUnknown => 'Unknown sites';

  @override
  String get categoriesUnknownHelp =>
      'Domains in no category and not among the popular sites, and web connections that carry no site name. Your DNS allow list, private apps and internal zones are never unknown.';

  @override
  String categoriesKnownDomains(String n) {
    return 'built from $n known domains';
  }

  @override
  String get categoriesRiskNotLoaded => 'Lists not downloaded yet: this category matches nothing for now.';

  @override
  String get safeSearch => 'Force SafeSearch';

  @override
  String get safeSearchHelp =>
      'Search engines (Google, Bing, DuckDuckGo) answer with their safe results and YouTube runs in restricted mode, through DNS at the Edge; connections that try to reach them another way are reset.';

  @override
  String get adminTokensFieldRole => 'Role';

  @override
  String get adminTokensFieldRoleHelp =>
      'admin (everything in the tenant), policy-editor (read, and edit the policy) or viewer (read only)';

  @override
  String auditChainOk(int n) {
    return 'Audit chain intact: $n entries verified';
  }

  @override
  String auditChainBroken(int id, String reason) {
    return 'Audit chain broken at entry $id: $reason';
  }

  @override
  String auditChainHead(int id, String hash) {
    return 'Head: entry $id, $hash (keep a copy to check the history later)';
  }

  @override
  String get navSecurityEvents => 'Security events';

  @override
  String get secEventsHelp =>
      'Blocks and detections from DLP, malware scanning, URL rules, web categories, SafeSearch, SaaS control and TLS inspection, from the tenant\'s recent flows. The matched data itself is never recorded.';

  @override
  String secAll(int n) {
    return 'All · $n';
  }

  @override
  String get secEmpty => 'No security events in the recent flows.';

  @override
  String get secFieldKind => 'Kind';

  @override
  String get secFieldRule => 'Rule';

  @override
  String get secFieldHost => 'Host';

  @override
  String get secFieldDevice => 'Device';

  @override
  String get secLogged => 'Logged';

  @override
  String get secKindDlp => 'DLP';

  @override
  String get secKindMalware => 'Malware';

  @override
  String get secKindUrl => 'URL rule';

  @override
  String get secKindCategory => 'Category';

  @override
  String get secKindSafeSearch => 'SafeSearch';

  @override
  String get secKindSaas => 'SaaS';

  @override
  String get secKindInspection => 'Inspection';

  @override
  String get webDlpDatasets => 'Datasets (comma-separated)';

  @override
  String get webDlpDatasetsHelp =>
      'Exact values or protected documents uploaded with opensasectl dlp-dataset put; only their hashes are stored.';

  @override
  String get loginOidcTitle => 'Sign in with your organisation';

  @override
  String get loginOidcTenant => 'Tenant ID';

  @override
  String get loginOidcTenantRequired => 'Enter the tenant ID';

  @override
  String get loginOidcSubmit => 'Sign in with your organisation';

  @override
  String get loginOr => 'or';

  @override
  String get navSso => 'Single sign-on';

  @override
  String get ssoTitle => 'Single sign-on';

  @override
  String get ssoSubtitle => 'Authenticate portal administrators via an external identity provider.';

  @override
  String get ssoNotConfigured => 'Single sign-on is not configured for this tenant.';

  @override
  String get ssoConfigure => 'Configure SSO';

  @override
  String get ssoIssuer => 'Issuer URL';

  @override
  String get ssoClientId => 'Client ID';

  @override
  String get ssoSecretSet => 'Client secret configured';

  @override
  String get ssoRedirectUrl => 'Redirect URL';

  @override
  String get ssoRedirectUrlHelp => 'Register this callback URL with your identity provider.';

  @override
  String get ssoGroupRoles => 'Group to role mapping';

  @override
  String get ssoGroup => 'Identity provider group';

  @override
  String get ssoRole => 'Tenant role';

  @override
  String get ssoAddGroupMapping => 'Add group mapping';

  @override
  String get ssoEditTitle => 'Configure Single sign-on';

  @override
  String get ssoClientSecret => 'Client secret';

  @override
  String get ssoClientSecretHelp => 'Leave empty to keep the currently configured secret.';

  @override
  String get ssoDeleteConfirmTitle => 'Remove Single sign-on configuration?';

  @override
  String get ssoDeleteConfirmBody => 'Administrators will no longer be able to sign in via the identity provider.';

  @override
  String get ssoSaved => 'Single sign-on configuration saved';

  @override
  String get ssoDeleted => 'Single sign-on configuration removed';

  @override
  String get ssoErrorIssuer => 'Issuer must be HTTPS (or HTTP on localhost)';

  @override
  String get ssoErrorClientId => 'Client ID is required';

  @override
  String get ssoErrorGroups => 'At least one group mapping is required';

  @override
  String get yes => 'Yes';

  @override
  String get no => 'No';

  @override
  String get navDns => 'DNS';

  @override
  String get dnsTitle => 'DNS';

  @override
  String get dnsSubtitle => 'Manage resolver settings, internal DNS zone, and domain blocklists.';

  @override
  String get dnsResolver => 'Resolver';

  @override
  String get dnsBlockResponse => 'Block response';

  @override
  String get dnsBlockResponseNxdomain => 'NXDOMAIN';

  @override
  String get dnsBlockResponseZero => '0.0.0.0 / ::';

  @override
  String get dnsRedirectQueries => 'Redirect DNS queries to the Edge resolver';

  @override
  String get dnsRedirectQueriesHelp =>
      'Answers plain DNS queries sent to other resolvers with this policy instead of blocking them.';

  @override
  String get dnsLogQueries => 'Log allowed queries';

  @override
  String get dnsLogQueriesHelp => 'Record allowed DNS queries as flow records.';

  @override
  String get dnsInternalZone => 'Internal zone';

  @override
  String get dnsZoneName => 'Internal zone name';

  @override
  String get dnsZoneHelp => 'Devices receive names under <device>.<user>.<zone>.';

  @override
  String get dnsRecords => 'Records';

  @override
  String get dnsRecordName => 'Name';

  @override
  String get dnsRecordType => 'Type';

  @override
  String get dnsRecordValue => 'Value';

  @override
  String get dnsRecordTtl => 'TTL (seconds)';

  @override
  String get dnsAddRecord => 'Add record';

  @override
  String get dnsEditRecord => 'Edit record';

  @override
  String get dnsForwarders => 'Forwarders';

  @override
  String get dnsForwarderZone => 'Zone';

  @override
  String get dnsForwarderServers => 'Servers (comma-separated)';

  @override
  String get dnsForwarderThrough => 'Through';

  @override
  String get dnsForwarderEdge => 'Edge (public servers only)';

  @override
  String get dnsForwarderGroupHelp => 'A connector of this group asks the servers from the company network.';

  @override
  String get dnsAddForwarder => 'Add forwarder';

  @override
  String get dnsEditForwarder => 'Edit forwarder';

  @override
  String get dnsSecurityBlocklists => 'Security blocklists';

  @override
  String get dnsBuiltinLists => 'Built-in blocklists';

  @override
  String get dnsBuiltinEmpty => 'No built-in blocklists available';

  @override
  String get dnsCustomLists => 'Custom blocklists';

  @override
  String get dnsCustomListId => 'ID';

  @override
  String get dnsCustomListTitle => 'Title';

  @override
  String get dnsCustomListUrl => 'URL (https://)';

  @override
  String get dnsAddCustomList => 'Add custom list';

  @override
  String get dnsEditCustomList => 'Edit custom list';

  @override
  String get dnsDomainOverrides => 'Domain overrides';

  @override
  String get dnsAllowDomains => 'Allowed domains';

  @override
  String get dnsBlockDomains => 'Blocked domains';

  @override
  String get dnsAddDomain => 'Add domain';

  @override
  String get dnsDomainHint => 'example.com or *.example.com';

  @override
  String get dnsErrorNameRequired => 'Name is required';

  @override
  String get dnsErrorValueRequired => 'Value is required';

  @override
  String get dnsErrorInvalidIpv4 => 'Must be a valid IPv4 address';

  @override
  String get dnsErrorInvalidIpv6 => 'Must be a valid IPv6 address';

  @override
  String get dnsErrorInvalidTtl => 'TTL must be 0 or between 1 and 86400';

  @override
  String get dnsErrorZoneRequired => 'Zone is required';

  @override
  String get dnsErrorInvalidServers => 'Each server must be an IP or IP:port';

  @override
  String get dnsErrorPrivateNeedsConnector =>
      'These servers are not public: choose the connector group that reaches them';

  @override
  String get dnsErrorInvalidListId => 'ID must contain only lowercase letters, numbers, and hyphens';

  @override
  String get dnsErrorInvalidHttpsUrl => 'Must be a valid https:// URL';

  @override
  String get navOnboarding => 'Get started';

  @override
  String get onboardingTitle => 'Get started';

  @override
  String get onboardingSubtitle => 'Initial setup wizard for OpenSASE';

  @override
  String get onboardingStepWelcome => 'Welcome';

  @override
  String get onboardingStepOrg => 'Organisation';

  @override
  String get onboardingStepSso => 'Sign-in';

  @override
  String get onboardingStepPolicy => 'First policy';

  @override
  String get onboardingStepDns => 'DNS';

  @override
  String get onboardingStepConnectors => 'Private apps';

  @override
  String get onboardingStepDevices => 'Devices';

  @override
  String get onboardingStepDone => 'Done';

  @override
  String get onboardingWelcomeSuper => 'Deployment health and readiness status.';

  @override
  String get onboardingWelcomeTenant =>
      'Welcome to the OpenSASE admin portal. Complete the steps below to configure your organization.';

  @override
  String onboardingEdgesReporting(int reporting, int total) {
    return 'Edges reporting: $reporting of $total';
  }

  @override
  String onboardingCertWarning(String name, int days) {
    return 'Warning: Certificate \'$name\' expires in $days days';
  }

  @override
  String get onboardingCertsHealthy => 'All certificates are healthy';

  @override
  String get onboardingStepStatusDone => 'Done';

  @override
  String get onboardingStepStatusTodo => 'Not done';

  @override
  String get onboardingOrgHelp => 'Configure the tenant display name.';

  @override
  String onboardingOrgCurrent(String name, String id) {
    return 'Current organisation: $name ($id)';
  }

  @override
  String get onboardingOrgCreate => 'Create organisation';

  @override
  String get onboardingSsoHelp => 'Configure Single Sign-On using your OpenID Connect identity provider.';

  @override
  String get onboardingTestSignin => 'Test sign-in';

  @override
  String get onboardingSkipSso => 'Skip, use provisioning keys';

  @override
  String get onboardingAddGroup => 'Add group mapping';

  @override
  String get onboardingPolicyHelp => 'Choose a baseline security policy template for your tenant.';

  @override
  String get onboardingTemplateRecommended => 'Recommended';

  @override
  String get onboardingTemplateRecommendedDesc =>
      'Allow default action, block malware and phishing categories, and enforce SafeSearch.';

  @override
  String get onboardingTemplatePermissive => 'Permissive';

  @override
  String get onboardingTemplatePermissiveDesc => 'Allow default action with no category blocking.';

  @override
  String get onboardingPolicyPreview => 'Policy JSON preview';

  @override
  String get onboardingDnsHelp => 'Set internal DNS resolution and security blocklists.';

  @override
  String get onboardingDnsZone => 'Internal zone name';

  @override
  String get onboardingDnsBlocklist => 'Security blocklist';

  @override
  String get onboardingConnectorHelp => 'Deploy a Connector to securely broker access to private network applications.';

  @override
  String get onboardingConnectorCreate => 'Create Connector';

  @override
  String get onboardingConnectorDocker => 'Run with Docker';

  @override
  String get onboardingConnectorDockerHelp => 'Run this command on your connector host. The key is shown only once.';

  @override
  String get onboardingConnectorStatus => 'Live Connector status';

  @override
  String get onboardingPrivateAppsLink => 'Add private apps';

  @override
  String get onboardingSkip => 'Skip';

  @override
  String get onboardingDevicesHelp => 'Enroll user devices using a provisioning key or QR code.';

  @override
  String get onboardingKeyCreate => 'Generate provisioning key';

  @override
  String get onboardingPlatformAndroid => 'Android';

  @override
  String get onboardingPlatformAndroidDesc => 'Install the OpenSASE app and scan the QR code to enroll.';

  @override
  String get onboardingPlatformWindows => 'Windows';

  @override
  String get onboardingPlatformWindowsDesc =>
      'Download and run the Windows MSI installer, then supply the control URL and provisioning key.';

  @override
  String get onboardingPlatformLinux => 'Linux';

  @override
  String get onboardingPlatformLinuxDesc =>
      'Install the Linux package (deb or rpm) and run the enrollment command with the provisioning key.';

  @override
  String get onboardingDevicesLive => 'Live enrolled devices';

  @override
  String get onboardingDoneTitle => 'Setup complete!';

  @override
  String get onboardingDoneSubtitle =>
      'Your OpenSASE deployment is ready to secure your traffic and private applications.';

  @override
  String get onboardingLinkStatus => 'Status page';

  @override
  String get onboardingLinkPolicy => 'Policy editor';

  @override
  String get onboardingLinkDns => 'DNS settings';

  @override
  String get onboardingLinkDocs => 'Documentation';

  @override
  String get onboardingNext => 'Next';

  @override
  String get onboardingBack => 'Back';

  @override
  String get onboardingApply => 'Apply';

  @override
  String get policyTestSubtitle => 'Evaluate a sample flow against a device\'s signed policy snapshot.';

  @override
  String get policyTestDevice => 'Device';

  @override
  String get policyTestSelectDevice => 'Select a device';

  @override
  String get policyTestNoDevices => 'No enrolled devices found in this tenant.';

  @override
  String get policyTestProtocol => 'Protocol';

  @override
  String get policyTestDstIp => 'Destination IP';

  @override
  String get policyTestDstPort => 'Destination port';

  @override
  String get policyTestDomain => 'Domain';

  @override
  String get policyTestApp => 'Application package';

  @override
  String get policyTestAppHelp => 'Android package name (disabled in Edge mode)';

  @override
  String get policyTestNetwork => 'Network type';

  @override
  String get policyTestEdge => 'Evaluate as the Edge';

  @override
  String get policyTestEdgeHelp =>
      'Simulate evaluation on an Edge node (device attributes like app and network are ignored)';

  @override
  String get policyTestActionTest => 'Test';

  @override
  String get policyTestTesting => 'Testing...';

  @override
  String get policyTestInvalidIp => 'Enter a valid IPv4 or IPv6 address';

  @override
  String get policyTestInvalidPort => 'Port must be between 0 and 65535';

  @override
  String get policyTestResultTitle => 'Evaluation result';

  @override
  String get policyTestResultAction => 'Action';

  @override
  String get policyTestResultLayer => 'Layer';

  @override
  String get policyTestResultRuleId => 'Rule ID';

  @override
  String get policyTestResultReason => 'Reason';

  @override
  String get policyTestResultSnapshot => 'Snapshot version';

  @override
  String get navExperience => 'Experience';

  @override
  String get experienceSubtitle => 'Digital experience telemetry across devices and Edges.';

  @override
  String get experiencePeriod => 'Period';

  @override
  String get experiencePeriodHour1 => '1 hour';

  @override
  String get experiencePeriodHours24 => '24 hours';

  @override
  String get experiencePeriodDays7 => '7 days';

  @override
  String get experiencePeriodDays30 => '30 days';

  @override
  String get experienceFilterDevice => 'Filter by device name';

  @override
  String get experienceStatDevicesMeasured => 'Devices measured';

  @override
  String get experienceStatMedianRtt => 'Median RTT p50';

  @override
  String get experienceStatHighLossRows => 'Rows with loss > 2%';

  @override
  String get experienceColDevice => 'Device';

  @override
  String get experienceColEdge => 'Edge';

  @override
  String get experienceColSamples => 'Samples';

  @override
  String get experienceColRttP50 => 'RTT p50';

  @override
  String get experienceColRttP95 => 'RTT p95';

  @override
  String get experienceColLoss => 'Loss';

  @override
  String get experienceColDnsP50 => 'DNS p50';

  @override
  String get experienceColLast => 'Last sample';

  @override
  String get experienceEmpty => 'No digital experience data for this period';

  @override
  String get fieldPosture => 'Posture';

  @override
  String get postureCompliant => 'Compliant';

  @override
  String get postureNoReport => 'No report';

  @override
  String postureChecksFailing(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count checks failing',
      one: '1 check failing',
    );
    return '$_temp0';
  }

  @override
  String get postureDialogTitle => 'Device posture';

  @override
  String get postureOs => 'Operating system';

  @override
  String get postureOsVersion => 'OS version';

  @override
  String get postureClientVersion => 'Client version';

  @override
  String get postureDiskEncrypted => 'Disk encrypted';

  @override
  String get postureScreenLock => 'Screen lock';

  @override
  String get postureFirewall => 'Firewall';

  @override
  String get postureManaged => 'Managed';

  @override
  String get postureBootTime => 'Boot time';

  @override
  String get postureCollectedAt => 'Collected at';

  @override
  String get postureReportedAt => 'Reported at';

  @override
  String get postureFailingChecks => 'Failing checks';

  @override
  String get postureNone => 'None';

  @override
  String get postureUnknown => 'Unknown';

  @override
  String get policyPosture => 'Device posture';

  @override
  String get policyPostureHelp => 'Enforce minimum OS and client versions, required checks, and remediation access.';

  @override
  String get postureMinOsVersion => 'Minimum OS versions';

  @override
  String get postureMinClientVersion => 'Minimum client version';

  @override
  String get postureRequire => 'Required checks';

  @override
  String get postureRestrict => 'Restrict non-compliant devices';

  @override
  String get postureRestrictHelp =>
      'Devices failing posture receive a restricted snapshot allowing only remediation domains.';

  @override
  String get postureRemediationDomains => 'Remediation domains';

  @override
  String get postureRemediationDomainsHelp =>
      'Domains reachable from restricted devices (e.g. update servers or help pages).';

  @override
  String get postureAddDomain => 'Add domain';

  @override
  String get postureCheckDiskEncryption => 'Disk encryption';

  @override
  String get postureCheckScreenLock => 'Screen lock';

  @override
  String get postureCheckFirewall => 'Firewall (Windows)';

  @override
  String get postureCheckManaged => 'Managed profile or MDM';

  @override
  String get postureConditionAny => 'Any posture';

  @override
  String get postureConditionCompliant => 'Compliant only';

  @override
  String get postureConditionNoncompliant => 'Non-compliant only';

  @override
  String get usersExportData => 'Export data';

  @override
  String usersExportSuccess(String file) {
    return 'Exported user data to $file';
  }

  @override
  String get usersEraseData => 'Delete user and data';

  @override
  String usersEraseTitle(String user) {
    return 'Delete $user and all data?';
  }

  @override
  String get usersEraseBody =>
      'This permanently deletes the user, all of their devices (which will disconnect immediately), flow records, experience samples and personal rules. This cannot be undone.';

  @override
  String get usersEraseAuditNote =>
      'Admin audit entries are kept for accountability and removed only by audit retention.';

  @override
  String get usersEraseIdpNote =>
      'If SSO or SCIM is used, remove the user in the identity provider first, otherwise they can enrol again.';

  @override
  String usersEraseConfirmLabel(String email) {
    return 'Type $email to confirm';
  }

  @override
  String usersEraseSuccess(String user, int devices, int flows, int experience) {
    return 'User $user deleted: $devices devices, $flows flow records, $experience experience samples';
  }

  @override
  String get retentionTitle => 'Data retention';

  @override
  String get retentionHelp =>
      'Changes apply within about 10 minutes; shortening retention permanently deletes older records.';

  @override
  String get retentionFlowDays => 'Flow records (days)';

  @override
  String get retentionExperienceDays => 'Experience samples (days)';

  @override
  String retentionDefaultHelper(int days) {
    return '0 = Control Plane default ($days days)';
  }

  @override
  String get retentionDaysRangeError => 'Enter a whole number from 0 to 365';

  @override
  String retentionAuditInfo(int days) {
    return 'Admin audit: $days days (set by the Control Plane operator)';
  }

  @override
  String get retentionAdminOnly => 'Only tenant admins can change data retention.';

  @override
  String get retentionSaved => 'Data retention saved';

  @override
  String get logExportTitle => 'Log export';

  @override
  String get logExportHelp => 'Stream flow records and admin audit events continuously to external SIEMs and webhooks.';

  @override
  String get logExportEmpty => 'No export destinations configured yet.';

  @override
  String get logExportAdd => 'Add destination';

  @override
  String get logExportAddTitle => 'Add export destination';

  @override
  String get logExportEditTitle => 'Edit export destination';

  @override
  String get logExportKind => 'Kind';

  @override
  String get logExportKindSyslog => 'Syslog (TLS)';

  @override
  String get logExportKindWebhook => 'Webhook (HTTPS)';

  @override
  String get logExportStreams => 'Streams';

  @override
  String get logExportStreamFlows => 'Flow records';

  @override
  String get logExportStreamAudit => 'Admin audit';

  @override
  String get logExportEnabled => 'Enabled';

  @override
  String get logExportDisabled => 'Disabled';

  @override
  String get logExportAddress => 'Address (host:port)';

  @override
  String get logExportAddressHint => 'siem.example.com:6514';

  @override
  String get logExportCaPem => 'CA certificate (optional, PEM)';

  @override
  String get logExportCaPemHelp => 'Replaces the system root certificates when verifying the syslog server.';

  @override
  String get logExportUrl => 'Webhook URL';

  @override
  String get logExportUrlHint => 'https://siem.example.com/events';

  @override
  String get logExportAuthorization => 'Authorization header (optional)';

  @override
  String get logExportAuthorizationKeepHelp => 'Leave empty to keep the stored Authorization header.';

  @override
  String get logExportAuthorizationRemove => 'Remove stored Authorization header';

  @override
  String get logExportSigningSecret => 'Signing secret (optional)';

  @override
  String get logExportSigningSecretHelp =>
      '16 to 256 characters. Signs requests with X-OpenSASE-Signature (HMAC-SHA256).';

  @override
  String get logExportSigningSecretKeepHelp => 'Leave empty to keep the stored signing secret. 16 to 256 characters.';

  @override
  String get logExportSigningSecretRemove => 'Remove stored signing secret';

  @override
  String get logExportSendTest => 'Send test event';

  @override
  String get logExportTestOk => 'Test event delivered';

  @override
  String logExportTestFailed(String error) {
    return 'Test failed: $error';
  }

  @override
  String logExportLastDelivery(String when) {
    return 'Last delivery $when';
  }

  @override
  String get logExportNeverDelivered => 'Never delivered';

  @override
  String get logExportTimeJustNow => 'just now';

  @override
  String logExportTimeMinutesAgo(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: '$count minutes ago', one: '1 minute ago');
    return '$_temp0';
  }

  @override
  String logExportTimeHoursAgo(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: '$count hours ago', one: '1 hour ago');
    return '$_temp0';
  }

  @override
  String logExportTimeDaysAgo(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: '$count days ago', one: '1 day ago');
    return '$_temp0';
  }

  @override
  String logExportLag(int count) {
    return 'Lag: $count';
  }

  @override
  String logExportDropped(int count) {
    return 'Dropped: $count';
  }

  @override
  String get logExportSaved => 'Export destination saved';

  @override
  String get logExportDeleted => 'Export destination deleted';

  @override
  String logExportDeleteConfirmTitle(String name) {
    return 'Delete $name?';
  }

  @override
  String get logExportDeleteConfirmBody =>
      'Events will no longer be exported to this destination. This cannot be undone.';

  @override
  String get logExportErrorName => 'Name must be 1 to 64 characters';

  @override
  String get logExportErrorStreams => 'Select at least one stream';

  @override
  String get logExportErrorAddress => 'Address must be host:port';

  @override
  String get logExportErrorPort => 'Port must be between 1 and 65535';

  @override
  String get logExportErrorCaPemTooLarge => 'CA certificate must be at most 65536 bytes';

  @override
  String get logExportErrorCaPemInvalid => 'Must contain at least one PEM certificate';

  @override
  String get logExportErrorUrl => 'URL must start with https:// with a host and no credentials (max 2048 characters)';

  @override
  String get logExportErrorAuthTooLong => 'Authorization header must be at most 4096 bytes';

  @override
  String get logExportErrorAuthNewline => 'Authorization header must not contain line breaks';

  @override
  String get logExportErrorSigningSecret => 'Signing secret must be 16 to 256 characters';

  @override
  String get clientUpdatesTitle => 'Client updates';

  @override
  String get clientUpdatesHelp =>
      'Choose the OpenSASE client release recommended to devices and the automatic update window for Windows and Linux.';

  @override
  String clientUpdatesEffective(String version) {
    return 'Devices are told to run OpenSASE $version';
  }

  @override
  String get clientUpdatesEffectiveNone => 'Devices are not currently told to update (development build).';

  @override
  String get clientUpdatesRecommendedVersion => 'Recommended version';

  @override
  String get clientUpdatesRecommendedVersionHint => 'e.g. 1.2.0';

  @override
  String get clientUpdatesRecommendedVersionHelp => 'Leave empty to use this Control Plane\'s version.';

  @override
  String get clientUpdatesAutoUpdate => 'Automatic updates (Windows and Linux)';

  @override
  String get clientUpdatesAutoOff => 'Off';

  @override
  String get clientUpdatesAutoWindow => 'Maintenance window';

  @override
  String get clientUpdatesWindowStart => 'Start (HH:MM)';

  @override
  String get clientUpdatesWindowEnd => 'End (HH:MM)';

  @override
  String get clientUpdatesWindowHelp =>
      'Device local time (24-hour clock). Windows and Linux devices install updates automatically within this window.';

  @override
  String get clientUpdatesErrorVersion => 'Enter a valid version (e.g. 1.2.0) or leave empty';

  @override
  String get clientUpdatesErrorTime => 'Use 24-hour HH:MM format (00:00–23:59)';

  @override
  String get clientUpdatesErrorWindowSame => 'Start and end time must differ';

  @override
  String get clientUpdatesAdminOnly => 'Only tenant admins can change client update settings.';

  @override
  String get clientUpdatesSaved => 'Client update settings saved';

  @override
  String get matchCountries => 'Countries';

  @override
  String get matchCountriesHint => 'IT, US, DE';

  @override
  String matchCountriesInvalid(String code) {
    return 'Invalid country code \"$code\" (use two-letter ISO codes, e.g. IT, US)';
  }

  @override
  String get matchCountriesTooMany => 'At most 300 countries per rule';

  @override
  String get matchAsns => 'ASNs';

  @override
  String get matchAsnsHint => '13335, 15169';

  @override
  String get matchAsnsInvalid => 'Enter comma-separated ASN numbers (1 to 4294967295)';

  @override
  String get matchAsnsTooMany => 'At most 1000 ASNs per rule';

  @override
  String get matchGeoAttribution => 'IP geolocation by DB-IP. Country and ASN conditions are enforced by the Edge.';

  @override
  String get egressTitle => 'Egress addresses';

  @override
  String get egressHelp =>
      'Dedicated source IP addresses for this tenant\'s Internet traffic. Add the addresses of every Edge to SaaS allowlists so access continues across failover.';

  @override
  String get egressShared => 'Shared address';

  @override
  String get egressEmpty => 'No Edges are available for this tenant.';

  @override
  String get ssoTabOidc => 'OIDC';

  @override
  String get ssoTabSaml => 'SAML';

  @override
  String get ssoConflictRemoveOidc => 'Remove the OIDC configuration first';

  @override
  String get ssoConflictRemoveSaml => 'Remove the SAML configuration first';

  @override
  String get samlSpSection => 'Service Provider (give to your IdP)';

  @override
  String get samlSpHelp =>
      'Configure these values in your SAML 2.0 identity provider, or import the metadata URL directly.';

  @override
  String get samlEntityId => 'Entity ID';

  @override
  String get samlAcsUrl => 'ACS URL';

  @override
  String get samlMetadataUrl => 'Metadata URL';

  @override
  String get samlDownloadMetadata => 'Download metadata';

  @override
  String get samlIdpEntityId => 'IdP Entity ID';

  @override
  String get samlIdpSection => 'Identity Provider';

  @override
  String get samlMetadataSourceUrl => 'Metadata URL';

  @override
  String get samlMetadataSourceXml => 'Paste metadata XML';

  @override
  String get samlIdpMetadataUrl => 'IdP metadata URL';

  @override
  String get samlIdpMetadataUrlHint => 'https://idp.example.com/metadata.xml';

  @override
  String get samlIdpMetadataXml => 'IdP metadata XML';

  @override
  String get samlIdpMetadataXmlHint => '<EntityDescriptor ...>';

  @override
  String get samlGroupAttribute => 'Group attribute';

  @override
  String get samlGroupAttributeHint => 'groups';

  @override
  String get samlErrorMetadataUrl => 'Metadata URL must start with https://';

  @override
  String get samlErrorMetadataXml => 'Paste the IdP metadata XML';

  @override
  String get samlErrorGroupAttribute => 'Group attribute is required';

  @override
  String get samlTest => 'Test';

  @override
  String get samlTestOk => 'The metadata is valid';

  @override
  String get samlTestSsoUrl => 'Sign-in address';

  @override
  String samlTestCert(String subject, String date) {
    return 'Certificate $subject, valid until $date';
  }

  @override
  String samlTestCertExpired(String subject, String date) {
    return 'Certificate $subject expired on $date';
  }

  @override
  String get samlTestNote => 'Nothing was saved. To check the whole sign-in, save and sign in from a private window.';

  @override
  String get samlSaved => 'SAML configuration saved';

  @override
  String get samlDeleted => 'SAML configuration removed';

  @override
  String get samlDeleteConfirmTitle => 'Remove SAML configuration?';

  @override
  String get samlDeleteConfirmBody => 'Users will no longer be able to sign in or enroll with SAML.';

  @override
  String get ruleAuthMaxAge => 'Require sign-in within';

  @override
  String get ruleAuthMaxAgeHint => 'Optional (min 5 min)';

  @override
  String get ruleAuthMaxAgeHelp => 'Leave empty to allow without recent sign-in; minimum 5 minutes, maximum 30 days.';

  @override
  String get ruleAuthMaxAgeUnit => 'Unit';

  @override
  String get unitMinutes => 'Minutes';

  @override
  String get unitHours => 'Hours';

  @override
  String get ruleAuthMaxAgeInvalid => 'Enter between 5 minutes and 30 days';

  @override
  String ruleAuthMaxAgeChipMinutes(int n) {
    return 'Sign-in ≤ ${n}m';
  }

  @override
  String ruleAuthMaxAgeChipHours(int n) {
    return 'Sign-in ≤ ${n}h';
  }

  @override
  String get navSites => 'Sites';

  @override
  String get sitesSubtitle => 'Branch office sites and their active/standby Branch Connectors.';

  @override
  String get sitesEmpty => 'No sites configured yet.';

  @override
  String get sitesAdd => 'Add site';

  @override
  String get siteNew => 'New site';

  @override
  String get siteEdit => 'Edit site';

  @override
  String get siteFieldMode => 'Mode';

  @override
  String get siteModeNat => 'NAT';

  @override
  String get siteModeRouted => 'Routed';

  @override
  String get siteFieldSubnets => 'Subnets';

  @override
  String get siteSubnetsHint => '10.40.0.0/24, 10.41.0.0/24';

  @override
  String get siteSubnetsHelp => 'Comma-separated IPv4 or IPv6 CIDRs behind this site (1 to 32).';

  @override
  String get siteSubnetsTooMany => 'At most 32 subnets per site';

  @override
  String get siteErrorName => 'Name must be 1 to 64 characters';

  @override
  String get siteFieldConnectors => 'Connectors';

  @override
  String get siteConnectorsHelp => 'Select up to 2 enrolled devices to serve as this site\'s Branch Connectors.';

  @override
  String get siteNoConnectors => 'No connectors assigned yet.';

  @override
  String get siteNoDevices => 'No enrolled devices available in this tenant.';

  @override
  String get siteColConnector => 'Connector';

  @override
  String get siteColEdge => 'Edge';

  @override
  String get siteColVersion => 'Version';

  @override
  String get siteRoleActive => 'Active';

  @override
  String get siteRoleStandby => 'Standby';

  @override
  String get siteSaved => 'Site saved';

  @override
  String get siteDeleted => 'Site deleted';

  @override
  String siteDeleteConfirmTitle(String name) {
    return 'Delete $name?';
  }

  @override
  String get siteDeleteConfirmBody =>
      'Connectors stay enrolled as devices. In routed mode, the site\'s routes are removed. This cannot be undone.';

  @override
  String get matchSrcCidrs => 'Source subnets';

  @override
  String get matchSrcCidrsHint => '10.40.0.0/24, 10.40.0.10/32';

  @override
  String get matchSrcCidrsHelp =>
      'Comma-separated CIDRs. Applied at the Edge only (routed sites and Workload Gateways).';

  @override
  String get policyIps => 'Intrusion prevention';

  @override
  String get policyIpsHelp => 'Inspect forwarded tunnel traffic with Suricata on the Edge.';

  @override
  String get ipsModeOff => 'Off';

  @override
  String get ipsModeDetect => 'Detect';

  @override
  String get ipsModePrevent => 'Prevent';

  @override
  String get ipsModeOffDesc => 'Off: tunnel traffic is not sent to Suricata.';

  @override
  String get ipsModeDetectDesc =>
      'Detect: inspects forwarded packets with Suricata and logs alerts without blocking. This is the default.';

  @override
  String get ipsModePreventDesc => 'Prevent: inspects forwarded packets inline and drops traffic matching drop rules.';

  @override
  String get ipsAdminOnly => 'Only tenant admins can change the intrusion prevention mode.';

  @override
  String get flowsIpsAlerts => 'IPS alerts';

  @override
  String get ipsSeverityHigh => 'High';

  @override
  String get ipsSeverityMedium => 'Medium';

  @override
  String get ipsSeverityLow => 'Low';

  @override
  String ipsSeverityLevel(int level) {
    return 'Sev $level';
  }

  @override
  String get edgeIpsUp => 'Up';

  @override
  String get edgeIpsDown => 'Down';

  @override
  String get siteMapLabel => 'Mapped to (optional)';

  @override
  String get siteMapHelp =>
      'Use when another site has the same LAN subnet: the network reaches this subnet on the mapped addresses.';

  @override
  String get siteMapInvalid => 'Enter a subnet with the same prefix length';

  @override
  String actionTheme(String mode) {
    return 'Theme: $mode';
  }

  @override
  String get themeSystem => 'System';

  @override
  String get themeLight => 'Light';

  @override
  String get themeDark => 'Dark';

  @override
  String get policyLocalNetworks => 'Local networks';

  @override
  String get policyLocalNetworksHelp =>
      'Devices reach these networks directly, outside the tunnel: printers, file shares, the home router. Company sites stay in the tunnel even inside these ranges.';

  @override
  String get policyLocalNetworksEnforceFullTunnel => 'Enforce full tunnel';

  @override
  String get policyLocalNetworksEnforceFullTunnelHelp =>
      'Send everything into the tunnel, local networks included. Devices cannot reach printers, file shares or other hosts on their own network.';

  @override
  String get policyLocalNetworksDefaultList => 'Default list';

  @override
  String get policyLocalNetworksInputLabel => 'CIDR network';

  @override
  String get policyLocalNetworksRestoreDefaults => 'Restore defaults';

  @override
  String get policyLocalNetworksPublicWarning => 'Traffic to public networks in this list leaves without protection.';

  @override
  String get policyLocalNames => 'Local names';

  @override
  String get policyLocalNamesHelp =>
      'Names under these suffixes resolve through the device\'s own network while connected, so nas.lan or printer.home work. The network\'s router sees those queries and they are not filtered. Android does not support local names.';

  @override
  String get policyLocalNamesDefaultList => 'Default suffixes';

  @override
  String get policyLocalNamesNone => 'Off: every name resolves through the tunnel.';

  @override
  String get policyLocalNamesInputLabel => 'DNS suffix';

  @override
  String get policyLocalNamesTurnOff => 'Turn off';

  @override
  String get policyLocalNamesMdns => 'Resolve .local names (mDNS)';

  @override
  String get policyLocalNamesMdnsHelp =>
      'Lets devices find printers and other hosts that announce themselves on the local network.';

  @override
  String get webReadOnly => 'Read-only browsing';

  @override
  String get webActionReadOnly => 'Read-only';

  @override
  String get webReadOnlyHelp =>
      'Read-only sites can be read but nothing can be sent to them: only GET, HEAD and OPTIONS, no forms, logins, uploads, WebSocket or file downloads. Pages still run on the device: this is not browser isolation. Set it per site with the \"readonly\" action in a URL rule, or per category below.';

  @override
  String get webReadOnlyNeedsInspect =>
      'Read-only browsing needs TLS inspection. Turn inspection on, or the policy will be refused.';

  @override
  String get webReadOnlyCategories => 'Read-only categories';

  @override
  String get webReadOnlyCategoriesHelp =>
      'Category names from the Categories page, one per line. A blocked category stays blocked, and a URL rule for a host decides before its category.';

  @override
  String get webReadOnlyFailOpen => 'Allow sites that cannot be inspected';

  @override
  String get webReadOnlyFailOpenHelp =>
      'Off (default): a site whose outcome needs inspection (read-only or isolate) is blocked when the Edge cannot inspect it. On: it is allowed without restrictions and logged.';

  @override
  String get navIsolationNodes => 'Isolation nodes';

  @override
  String get isoNodesCreate => 'New isolation node';

  @override
  String get isoNodesCreateHelp =>
      'Choose the Edges the node connects to. The node runs disposable Chromium sessions for the isolate outcome (ADR-0059).';

  @override
  String get isoNodesFieldEdges => 'Edges';

  @override
  String get isoNodesFieldEdgesHelp => 'Edge IDs, separated by commas.';

  @override
  String isoNodesCreated(String name) {
    return 'Isolation node $name created';
  }

  @override
  String get isoNodesKeyHelp =>
      'Single-use key. Pass it to opensase-isolation-node with -provisioning-key-file (or OPENSASE_ISOLATION_KEY) at its first start.';

  @override
  String get isoNodesEdgesConnected => 'Edges connected';

  @override
  String get isoNodesSessions => 'Sessions';

  @override
  String get isoNodesVersions => 'Versions';

  @override
  String get isoNodesNotEnrolled => 'Not enrolled';

  @override
  String get isoNodesChromiumOld => 'Chromium image older than 21 days: rebuild it';

  @override
  String isoNodesEdgeUncovered(String edge) {
    return 'Edge $edge has no connected isolation node: its tenants get a block for isolated sites.';
  }

  @override
  String get isoNodesEmpty => 'No isolation node. Without one, the isolate outcome cannot be used.';

  @override
  String get revokeConfirmIsolationNode =>
      'The node\'s certificate stops working and its open sessions end. A new node needs a new provisioning key.';

  @override
  String get webActionIsolate => 'Isolate';

  @override
  String get webIsolation => 'Browser isolation';

  @override
  String get webIsolationHelp =>
      'Isolated sites open in a disposable remote browser: the user sees a video of the page and the site\'s code never runs on the device. Downloads, uploads and the clipboard are off. Set it per site with the \"isolate\" action in a URL rule, or per category below.';

  @override
  String get webIsolateUnavailable => 'No isolation node is available';

  @override
  String get webIsolateNeedsInspect => 'Turn on TLS inspection first';

  @override
  String get webIsolateCategories => 'Isolated categories';

  @override
  String get webIsolateCategoriesHelp =>
      'Category names from the Categories page, one per line. A blocked category stays blocked, and a URL rule for a host decides before its category.';

  @override
  String webIsolateOldClients(int count) {
    return '$count devices run a client too old for isolation: they get a block';
  }

  @override
  String webIsolateSessions(int count) {
    return 'Open sessions: $count';
  }

  @override
  String get policyTabForwarding => 'Forwarding';

  @override
  String get forwardingTitle => 'Forwarding rules';

  @override
  String get forwardingHelp =>
      'Choose where allowed flows to public destinations leave the network. Evaluated by priority, lowest first; the first match wins.';

  @override
  String get forwardingEmpty => 'No forwarding rules yet. Without rules, every flow leaves from the Edge.';

  @override
  String get forwardingNew => 'New forwarding rule';

  @override
  String get forwardingEdit => 'Edit forwarding rule';

  @override
  String get forwardingConditions => 'Conditions';

  @override
  String get forwardingExit => 'Exit';

  @override
  String get forwardingExitEdge => 'Edge';

  @override
  String get forwardingExitConnector => 'Connector';

  @override
  String get forwardingExitSite => 'Site';

  @override
  String get forwardingFallback => 'Fallback';

  @override
  String get forwardingFallbackBlock => 'Block the traffic';

  @override
  String get forwardingFallbackEdge => 'Leave from the Edge';

  @override
  String get forwardingFallbackHelp => 'Used when no connector of the group is connected.';

  @override
  String get forwardingConnectorGroup => 'Connector group';

  @override
  String get forwardingNoConnectors => 'No active connector groups found for this tenant.';

  @override
  String get forwardingConnectorNeedsDomain => 'At least one domain is required when exiting through a Connector.';

  @override
  String get forwardingUsers => 'Users';

  @override
  String get forwardingUsersHelp => 'User IDs or emails, one per line; empty = every user';

  @override
  String get forwardingGroups => 'Groups';

  @override
  String get forwardingGroupsHelp => 'Identity provider groups, one per line; empty = every group';

  @override
  String get forwardingDuplicateId => 'Duplicate rule ID';

  @override
  String get siteFieldEgress => 'Internet exit for forwarding rules';

  @override
  String get siteEgressHelp =>
      'Forwarding rules may send traffic to public addresses out of this site\'s own internet line. The connector needs version 1.1.0 or later.';

  @override
  String get siteEgressChip => 'Internet exit';

  @override
  String get forwardingNoEgressSites =>
      'No site allows internet exit. Turn on \"Internet exit for forwarding rules\" in a site first.';

  @override
  String get flowsExit => 'Exit';

  @override
  String get policyTestDstIpHelp =>
      'Optional with a domain. Without it, rules by address, country or ASN are not considered.';

  @override
  String get policyTestIpOrDomainRequired => 'Enter an IP address or a domain';

  @override
  String get policyTestResultExit => 'Exit';

  @override
  String get policyTestResultForwardRule => 'Forwarding rule';

  @override
  String get policyTestExitUnavailableEdge => 'This exit is not available now: the flow would leave from the Edge.';

  @override
  String get policyTestExitUnavailableBlock => 'This exit is not available now: the flow would be blocked.';

  @override
  String get forwardingTestDestination => 'Test a destination';

  @override
  String get forwardingTestSaveFirst => 'Save the policy first: the test uses the saved policy.';

  @override
  String get loginLocalTitle => 'Local account';

  @override
  String get loginLocalFailed => 'Sign-in failed. Check your email, password and code.';

  @override
  String get localFieldPassword => 'Password';

  @override
  String get localFieldRepeatPassword => 'Repeat password';

  @override
  String get localFieldCode => '6-digit code';

  @override
  String get localSetupTitle => 'Set up your account';

  @override
  String get localSetupScanHelp => 'Scan this QR code with your authenticator app, or enter the secret key manually.';

  @override
  String get localSetupManualSecret => 'Manual entry key';

  @override
  String get localSetupSubmit => 'Complete setup';

  @override
  String get localSetupPasswordLength => 'Password must be 12 to 128 characters';

  @override
  String get localSetupPasswordMismatch => 'Passwords do not match';

  @override
  String get localSetupCodeInvalid => 'Enter the 6-digit code from your authenticator app';

  @override
  String get localSetupDone =>
      'Your account is ready. Sign in on the portal, or enrol your device from the OpenSASE app.';

  @override
  String get localSetupInvalid => 'This setup link is not valid any more. Ask your administrator for a new one.';

  @override
  String get localAccountsTitle => 'Local accounts';

  @override
  String get localAccountsEmpty => 'No local accounts yet.';

  @override
  String get localUserAdd => 'Add local account';

  @override
  String get localUserEdit => 'Edit local account';

  @override
  String get localUserColRole => 'Portal role';

  @override
  String get localUserColDevices => 'Devices';

  @override
  String get localUserColNetworks => 'Networks';

  @override
  String get localUserColCountries => 'Countries';

  @override
  String get localUserRoleNone => 'No portal access';

  @override
  String get localUserRoleViewer => 'Viewer';

  @override
  String get localUserRolePolicyEditor => 'Policy editor';

  @override
  String get localUserRoleAdmin => 'Admin';

  @override
  String get localUserDevicesChip => 'Devices';

  @override
  String get localUserCanEnrolDevices => 'Can enrol devices';

  @override
  String get localUserStateSetupPending => 'Setup pending';

  @override
  String get localUserStateActive => 'Active';

  @override
  String get localUserStateLocked => 'Locked';

  @override
  String get localUserStateDisabled => 'Disabled';

  @override
  String get localUserAny => 'Any';

  @override
  String get localUserNetworksHint => '10.0.0.0/8, 2001:db8::/32';

  @override
  String get localUserNetworksHelp => 'Comma or newline separated CIDRs. Leave empty to allow any network.';

  @override
  String get localUserCountriesHelp =>
      'Comma-separated two-letter ISO country codes (e.g. IT, DE). Leave empty to allow any country.';

  @override
  String get localUserCountriesGeoWarning =>
      'Country limits need geolocation data on the Control Plane; without it this user cannot sign in to the portal.';

  @override
  String get localUserDisable => 'Disable';

  @override
  String get localUserEnable => 'Enable';

  @override
  String get localUserSignOut => 'Sign out everywhere';

  @override
  String localUserSignOutTitle(String email) {
    return 'Sign $email out everywhere?';
  }

  @override
  String get localUserSignOutBody =>
      'This ends all portal sessions of the user. Their password, authenticator and enrolled devices stay.';

  @override
  String localUserSignedOut(String email) {
    return '$email is signed out of the portal.';
  }

  @override
  String get localUserReset => 'Reset';

  @override
  String localUserResetTitle(String email) {
    return 'Reset $email?';
  }

  @override
  String get localUserResetBody =>
      'This signs the user out of all sessions and clears their password and authenticator. They must set a new password and authenticator using the new setup link.';

  @override
  String localUserDeleteTitle(String email) {
    return 'Delete local account $email?';
  }

  @override
  String get localUserDeleteBody =>
      'This removes the local account and signs the user out. The user\'s directory entry stays.';

  @override
  String localUserSetupLinkTitle(String email) {
    return 'Setup link for $email';
  }

  @override
  String get localUserSetupLinkHelp => 'Send this link to the user. It works once and expires in 72 hours.';

  @override
  String get actionSearch => 'Search';

  @override
  String get actionClear => 'Clear';

  @override
  String get actionShowSecret => 'Show';

  @override
  String get actionHideSecret => 'Hide';

  @override
  String tablePageRange(int from, int to, int total) {
    return '$from-$to of $total';
  }

  @override
  String get tablePrevPage => 'Previous page';

  @override
  String get tableNextPage => 'Next page';

  @override
  String get emptyNoMatches => 'No matching items';

  @override
  String localUserDisableTitle(String email) {
    return 'Disable $email?';
  }

  @override
  String get localUserDisableBody =>
      'This signs the user out of all sessions and blocks sign-ins and device enrolments until the account is enabled again.';

  @override
  String get discardChangesTitle => 'Discard unsaved changes?';

  @override
  String get discardChangesBody => 'Reloading from the server will discard your unsaved edits.';

  @override
  String get fieldVersion => 'Version';

  @override
  String get fieldUpdate => 'Update';

  @override
  String deviceUpdateInstallsBy(String when) {
    return 'Installs by $when';
  }

  @override
  String get deviceUpdateWaitingForUser => 'Waiting for the user';

  @override
  String get deviceUpdateUpdating => 'Updating…';

  @override
  String get deviceUpdateFailed => 'Failed';

  @override
  String deviceUpdateFailedWithError(String error) {
    return 'Failed: $error';
  }

  @override
  String get deviceUpdateRequested => 'Requested';

  @override
  String get deviceUpdateByHand => 'Update by hand';

  @override
  String get deviceUpdateUpToDate => 'Up to date';

  @override
  String get deviceUpdateUnknown => 'Unknown';

  @override
  String get deviceUpdateAvailable => 'Update available';

  @override
  String deviceUpdatesUpdateSelected(int count) {
    return 'Update selected ($count)';
  }

  @override
  String get deviceUpdatesSelectAllShown => 'Select all shown by the filter';

  @override
  String get deviceUpdatesClearSelection => 'Clear selection';

  @override
  String get deviceUpdatesFilterNotUpToDate => 'Not up to date';

  @override
  String get deviceUpdateDialogTitle => 'Request client update';

  @override
  String get deviceUpdateDialogVersion => 'Version';

  @override
  String deviceUpdateDialogVersionHelp(String version) {
    return 'Leave empty to use $version.';
  }

  @override
  String get deviceUpdateDialogVersionHelpEmpty => 'Leave empty to use the tenant\'s effective version.';

  @override
  String deviceUpdateDialogDeviceCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count devices selected.',
      one: '1 device selected.',
    );
    return '$_temp0';
  }

  @override
  String deviceUpdateDialogByHandCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count devices must be updated by hand.',
      one: '1 device must be updated by hand.',
    );
    return '$_temp0';
  }

  @override
  String get deviceUpdateDialogUserImpact =>
      'Windows and Linux users can wait up to 24 hours. Then the update installs by itself and the connection drops for a few seconds. Android users must tap Update now.';

  @override
  String get deviceUpdateDialogConfirm => 'Update';

  @override
  String deviceUpdatesResult(int requested, int upToDate) {
    return 'Update requested: $requested. Already up to date: $upToDate.';
  }

  @override
  String get deviceUpdateCancel => 'Cancel update';

  @override
  String deviceUpdateCancelTitle(String name) {
    return 'Cancel update for $name?';
  }

  @override
  String get deviceUpdateCancelBody =>
      'The open update request will be cancelled. An installation that already started goes on.';

  @override
  String get deviceUpdateCancelled => 'Update request cancelled';

  @override
  String get postureMinClientVersionWarning =>
      'Devices below the minimum version can only reach the remediation domains. Add the hosts of the update: github.com, *.githubusercontent.com and *.sigstore.dev, or your mirror and *.sigstore.dev.';

  @override
  String get policyHistoryButton => 'History';

  @override
  String get policySaveWithNote => 'Save with a note';

  @override
  String get policyHistoryTitle => 'Policy history';

  @override
  String get policyHistoryNoteLabel => 'Note (optional)';

  @override
  String policyHistoryVersion(int version) {
    return 'Version $version';
  }

  @override
  String get policyHistoryUnknownAuthor => 'Unknown author';

  @override
  String policyHistoryRestoredFrom(int version) {
    return 'Restored from version $version';
  }

  @override
  String get policyHistoryBaseline => 'In force when the history started';

  @override
  String get policyHistoryInForce => 'In force';

  @override
  String get policyHistoryErased => 'Content removed with a user it named';

  @override
  String get policyHistoryLoadMore => 'Load more';

  @override
  String get policyHistoryRetry => 'Retry';

  @override
  String get policyHistoryEmpty => 'No policy versions recorded yet.';

  @override
  String get policyHistorySelectVersion => 'Select a version to see what changed.';

  @override
  String get policyHistoryAllVersions => 'All versions';

  @override
  String get policyHistoryCompareWith => 'Compare with';

  @override
  String get policyHistoryComparePrevious => 'Previous version';

  @override
  String get policyHistoryCompareCurrent => 'Version in force';

  @override
  String get policyHistoryNoPrevious =>
      'This is the oldest version kept. There is no previous version to compare with.';

  @override
  String policyHistoryComparing(int from, int to) {
    return 'Version $from to version $to';
  }

  @override
  String get policyHistoryRestore => 'Restore';

  @override
  String policyRestoreTitle(int version) {
    return 'Restore version $version';
  }

  @override
  String get policyRestoreWarning => 'These settings change on all devices as soon as you restore:';

  @override
  String get policyRestoreConflict => 'The policy changed in the meantime. Check the changes again.';

  @override
  String policyRestoreInvalid(String error) {
    return 'This version is no longer valid: $error';
  }

  @override
  String get policyHistoryNotKept => 'This version is no longer kept.';

  @override
  String policyRestoreSuccess(int from, int to) {
    return 'Version $from restored as version $to';
  }

  @override
  String get policyDiffAdded => 'Added';

  @override
  String get policyDiffRemoved => 'Removed';

  @override
  String get policyDiffChanged => 'Changed';

  @override
  String get policyDiffReordered => 'Order changed';

  @override
  String get policyDiffOn => 'on';

  @override
  String get policyDiffOff => 'off';

  @override
  String get policyDiffNotSet => 'not set';

  @override
  String get policyDiffShowJson => 'Show JSON';

  @override
  String get policyDiffHideJson => 'Hide JSON';

  @override
  String policyDiffShowMore(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: 'Show $count more', one: 'Show 1 more');
    return '$_temp0';
  }

  @override
  String policyDiffAndMore(int count) {
    return 'and $count more';
  }

  @override
  String get policyDiffHiddenChanged => 'The value changed (hidden)';

  @override
  String get policyDiffHiddenValue => '(hidden value)';

  @override
  String policyDiffOmitted(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count more changes are not shown',
      one: '1 more change is not shown',
    );
    return '$_temp0';
  }

  @override
  String get policyDiffNoDifferences => 'No differences';

  @override
  String get policySectionDisableKillSwitch => 'Disable kill switch';

  @override
  String get policySectionSaasBlockApps => 'Blocked apps';

  @override
  String get policySectionSaasBlockCategories => 'Blocked categories';

  @override
  String get policySectionSaasAllowApps => 'Allowed apps';

  @override
  String get policySectionWebCategoryRules => 'Category rules';

  @override
  String get policySectionWebMcp => 'MCP';

  @override
  String get policySectionMesh => 'Mesh';

  @override
  String get policySectionMeshRules => 'Mesh rules';

  @override
  String get policySectionMeshDirectLinks => 'Direct links';

  @override
  String get policySaveWithOptions => 'Save with options';

  @override
  String get policyConfirmSwitchTitle => 'Undo unless I confirm within 10 minutes';

  @override
  String get policyConfirmSwitchSubtitle => 'If the change cuts off access, the previous policy comes back by itself.';

  @override
  String policyPendingCountdown(int version, String time) {
    return 'Version $version is undone in $time unless it is confirmed';
  }

  @override
  String policyPendingCountdownSemantic(int version) {
    return 'Version $version waits for confirmation';
  }

  @override
  String policyPendingUndoing(int version) {
    return 'Version $version is being undone';
  }

  @override
  String get policyPendingConfirm => 'Confirm';

  @override
  String get policyPendingRevert => 'Undo now';

  @override
  String policyPendingConfirmed(int version) {
    return 'Version $version confirmed';
  }

  @override
  String policyPendingUndone(int version) {
    return 'Version $version undone';
  }

  @override
  String get policyPendingAlreadySettled => 'This change was already confirmed or undone';

  @override
  String policyPendingWasUndone(int version) {
    return 'Version $version was undone';
  }

  @override
  String get policyPendingSaveDisabled => 'Confirm or undo the change that waits first';

  @override
  String policyHistoryRevertedTo(int version) {
    return 'Undone, back to version $version';
  }
}
