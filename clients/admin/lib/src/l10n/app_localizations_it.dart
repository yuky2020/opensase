// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Italian (`it`).
class AppLocalizationsIt extends AppLocalizations {
  AppLocalizationsIt([String locale = 'it']) : super(locale);

  @override
  String get appTitle => 'OpenSASE Admin';

  @override
  String get navOverview => 'Panoramica';

  @override
  String get navTenants => 'Tenant';

  @override
  String get navUsers => 'Utenti';

  @override
  String get navPolicy => 'Policy';

  @override
  String get navPolicyTest => 'Test policy';

  @override
  String get navPrivateApps => 'App private';

  @override
  String get navConnectors => 'Connettori';

  @override
  String get navDevices => 'Dispositivi';

  @override
  String get navEdges => 'Edge';

  @override
  String get navStatus => 'Stato';

  @override
  String get navActivity => 'Attività';

  @override
  String get navSettings => 'Impostazioni';

  @override
  String get actionSave => 'Salva';

  @override
  String get actionCancel => 'Annulla';

  @override
  String get actionDelete => 'Elimina';

  @override
  String get actionAdd => 'Aggiungi';

  @override
  String get actionEdit => 'Modifica';

  @override
  String get actionCreate => 'Crea';

  @override
  String get actionRevoke => 'Revoca';

  @override
  String get actionRefresh => 'Aggiorna';

  @override
  String get actionReload => 'Annulla modifiche';

  @override
  String get actionClose => 'Chiudi';

  @override
  String get actionCopy => 'Copia';

  @override
  String get actionLogout => 'Esci';

  @override
  String get actionMoveUp => 'Sposta su';

  @override
  String get actionMoveDown => 'Sposta giù';

  @override
  String get msgCopied => 'Copiato negli appunti';

  @override
  String get msgSaved => 'Salvato. Gli snapshot dei dispositivi vengono ricompilati.';

  @override
  String msgError(String error) {
    return 'Errore: $error';
  }

  @override
  String get msgSessionExpired => 'Il token admin è stato rifiutato. Accedi di nuovo.';

  @override
  String get emptyNothingHere => 'Ancora nessun elemento';

  @override
  String get emptyNoTenant => 'Crea o seleziona prima un tenant.';

  @override
  String get tenantPicker => 'Tenant';

  @override
  String get loginTitle => 'Amministrazione OpenSASE';

  @override
  String get loginSubtitle => 'Incolla il token admin di questo Control Plane.';

  @override
  String get loginToken => 'Token admin';

  @override
  String get loginRemember => 'Ricorda per questa scheda';

  @override
  String get loginRememberHint =>
      'Conservato nel session storage di questa scheda fino alla sua chiusura. Altrimenti il token resta solo in memoria.';

  @override
  String get loginSubmit => 'Accedi';

  @override
  String loginFailed(String error) {
    return 'Accesso non riuscito: $error';
  }

  @override
  String get loginTokenRequired => 'Inserisci il token admin';

  @override
  String get fieldId => 'ID';

  @override
  String get fieldIdOptional => 'ID (facoltativo, generato se vuoto)';

  @override
  String get fieldName => 'Nome';

  @override
  String get fieldEmail => 'Email';

  @override
  String get fieldGroup => 'Gruppo';

  @override
  String get fieldUser => 'Utente';

  @override
  String get fieldPlatform => 'Piattaforma';

  @override
  String get fieldCreated => 'Creato';

  @override
  String get fieldLastSeen => 'Ultimo contatto';

  @override
  String get fieldStatus => 'Stato';

  @override
  String get fieldInvalidId => 'Lettere, cifre, \'.\', \'_\' e \'-\'; deve iniziare con lettera o cifra';

  @override
  String get fieldRequired => 'Obbligatorio';

  @override
  String get statusRevoked => 'Revocato';

  @override
  String get statusActive => 'Attivo';

  @override
  String get statusOnline => 'Online';

  @override
  String get statusOffline => 'Offline';

  @override
  String get never => 'mai';

  @override
  String get tenantsCreate => 'Nuovo tenant';

  @override
  String get usersCreate => 'Nuovo utente';

  @override
  String get usersProvisioningKey => 'Chiave di provisioning';

  @override
  String provTitle(String user) {
    return 'Chiave di provisioning per $user';
  }

  @override
  String get provMaxUses => 'Utilizzi massimi';

  @override
  String get provValidHours => 'Valida per (ore)';

  @override
  String get provGenerate => 'Genera';

  @override
  String get provShownOnce =>
      'Questa chiave viene mostrata una sola volta. Copiala o fai scansionare il codice QR ora.';

  @override
  String provExpires(String time) {
    return 'Scade $time';
  }

  @override
  String get provNoControlUrl =>
      'Imposta l\'URL di controllo con il pin #sha256= nelle Impostazioni per mostrare il codice QR di registrazione.';

  @override
  String get provScan => 'Scansiona con l\'app OpenSASE per registrare il dispositivo';

  @override
  String get provLink => 'Link di registrazione';

  @override
  String get settingsControlUrl => 'URL di controllo per la registrazione';

  @override
  String get settingsControlUrlHint => 'https://cp.example.com:9443#sha256=<SHA-256 della root CA>';

  @override
  String get settingsControlUrlHelp =>
      'Inserito nei codici QR di registrazione. Il frammento #sha256= fissa la root CA del provider (lo stampa opensasectl).';

  @override
  String get settingsUseOrigin => 'Usa questa origine';

  @override
  String get settingsTokenInfo =>
      'Il token admin è tenuto in memoria, e nel session storage di questa scheda solo se lo hai scelto all\'accesso. Non viene mai scritto nel local storage.';

  @override
  String get policyTabForm => 'Modulo';

  @override
  String get policyTabJson => 'JSON';

  @override
  String get policyGeneral => 'Generale';

  @override
  String get policyDefaultAction => 'Azione predefinita';

  @override
  String get policyNotSet => 'Non impostato (predefinito del server)';

  @override
  String get policyAllowUserRules => 'Consenti regole utente';

  @override
  String get policyAllowUserRulesHelp =>
      'Gli utenti possono aggiungere regole personali e policy per app sotto il livello tenant.';

  @override
  String get policyLockdown => 'Lockdown';

  @override
  String get policyLockdownHelp =>
      'Le app senza una policy tenant sono bloccate; le regole utente possono solo bloccare.';

  @override
  String get policyRules => 'Regole tenant';

  @override
  String get policyRulesHelp =>
      'Valutate per priorità, dalla più bassa; vince la prima corrispondenza. Tutti i campi compilati devono corrispondere.';

  @override
  String get policyApps => 'Policy per app';

  @override
  String get policyAppsHelp => 'Verdetti obbligatori per pacchetto Android e rete.';

  @override
  String get policyDns => 'DNS';

  @override
  String get policyBlockResponse => 'Risposta di blocco';

  @override
  String get policyBlocklists => 'Blocklist';

  @override
  String get policyAllowDomains => 'Domini consentiti (prevalgono sulle blocklist)';

  @override
  String get policyBlockDomains => 'Domini bloccati';

  @override
  String get policyDecide => 'Decisioni cloud (ask)';

  @override
  String get policyDecideDefault => 'Predefinito decisione';

  @override
  String get policyDecideBlockDomains => 'Domini bloccati dal cloud';

  @override
  String get policyDecideBlockCidrs => 'CIDR bloccati dal cloud';

  @override
  String get policyOnePerLine => 'Uno per riga; \"*.example.com\" corrisponde anche a example.com';

  @override
  String policyJsonInvalid(String error) {
    return 'JSON non valido: $error';
  }

  @override
  String get policyJsonLocked => 'La scheda JSON contiene un errore. Correggilo per modificare il modulo.';

  @override
  String get policyIssues => 'Correggi questi problemi prima di salvare:';

  @override
  String policyServerError(String error) {
    return 'Il Control Plane ha rifiutato la policy: $error';
  }

  @override
  String get policyUnsaved => 'Modifiche non salvate';

  @override
  String get ruleNew => 'Nuova regola';

  @override
  String get ruleEdit => 'Modifica regola';

  @override
  String get rulePriority => 'Priorità';

  @override
  String get ruleAction => 'Azione';

  @override
  String get ruleLog => 'Registra i flussi corrispondenti';

  @override
  String get ruleDescription => 'Descrizione';

  @override
  String get ruleMatch => 'Corrispondenza';

  @override
  String get ruleMatchAny => 'qualsiasi';

  @override
  String get matchApps => 'App (nomi pacchetto)';

  @override
  String get matchNetworks => 'Reti';

  @override
  String get matchProtocols => 'Protocolli';

  @override
  String get matchCidrs => 'CIDR di destinazione';

  @override
  String get matchPorts => 'Porte di destinazione';

  @override
  String get matchPortsHint => '443, 8000-8080';

  @override
  String get matchDomains => 'Domini';

  @override
  String get appPackage => 'Nome pacchetto';

  @override
  String get appNew => 'Nuova policy app';

  @override
  String get networkWifi => 'Wi-Fi';

  @override
  String get networkCellular => 'Dati mobili';

  @override
  String get networkRoaming => 'Roaming';

  @override
  String get networkEthernet => 'Ethernet';

  @override
  String get networkUnknown => 'Sconosciuta';

  @override
  String get actionAllow => 'Consenti';

  @override
  String get actionBlock => 'Blocca';

  @override
  String get actionAsk => 'Chiedi al cloud';

  @override
  String get actionUnset => 'Non impostato';

  @override
  String get blocklistNew => 'Nuova blocklist';

  @override
  String get blocklistCategory => 'Categoria';

  @override
  String blocklistDomainsCount(int count) {
    return '$count domini';
  }

  @override
  String get privateAppsHelp =>
      'Le app private sono raggiungibili solo per nome, tramite un gruppo di connettori (ZTNA). Il salvataggio aggiorna la policy del tenant.';

  @override
  String get privateAppNew => 'Nuova app privata';

  @override
  String get privateAppEdit => 'Modifica app privata';

  @override
  String get privateAppPorts => 'Porte TCP';

  @override
  String get privateAppUdpPorts => 'Porte UDP';

  @override
  String get privateAppConnectorGroup => 'Gruppo connettori';

  @override
  String get privateAppUsers => 'Utenti (ID o email; vuoto = tutti)';

  @override
  String get privateAppEveryone => 'tutti';

  @override
  String get connectorsCreate => 'Nuovo connettore';

  @override
  String connectorsCreated(String name) {
    return 'Connettore $name creato';
  }

  @override
  String get connectorsKeyHelp =>
      'Chiave monouso, valida 24 ore. Salvala in un file e passa il file con opensase-connector -key-file al primo avvio.';

  @override
  String get connectorsGroupHint => 'default';

  @override
  String revokeConfirmTitle(String name) {
    return 'Revocare $name?';
  }

  @override
  String get revokeConfirmConnector =>
      'Il certificato del connector smette di funzionare alla prossima sincronizzazione degli Edge (circa 10 secondi). Operazione irreversibile.';

  @override
  String get revokeConfirmDevice =>
      'Il dispositivo perde l\'accesso e deve registrarsi di nuovo. Operazione irreversibile.';

  @override
  String get revokeConfirmEdge =>
      'L\'Edge viene rifiutato dal Control Plane; il suo ID non può essere riutilizzato. Operazione irreversibile.';

  @override
  String get edgesCreate => 'Registra Edge';

  @override
  String get edgesCreateHelp => 'Registra l\'ID dell\'Edge prima di avviarlo con il suo certificato.';

  @override
  String get edgesFieldTenant => 'Tenant (Private Edge)';

  @override
  String get edgesFieldTenantHelp =>
      'Facoltativo. Lega l\'Edge a un solo tenant; vuoto per un Edge pubblico multi-tenant.';

  @override
  String get edgesPublic => 'pubblico';

  @override
  String get flowsVerdict => 'Verdetto';

  @override
  String get flowsLayer => 'Livello';

  @override
  String get flowsWhere => 'Dove';

  @override
  String get flowsDevice => 'Dispositivo';

  @override
  String get flowsSearch => 'Cerca dominio, IP, porta, app, regola';

  @override
  String get flowsAny => 'Qualsiasi';

  @override
  String get flowsAutoRefresh => 'Aggiornamento automatico (10 s)';

  @override
  String get flowsTime => 'Ora';

  @override
  String get flowsDestination => 'Destinazione';

  @override
  String get flowsApp => 'App';

  @override
  String get flowsRule => 'Regola';

  @override
  String get flowsBytes => 'Byte uscita/entrata';

  @override
  String flowsShown(int shown, int total) {
    return '$shown di $total flussi';
  }

  @override
  String get overviewDevices => 'Dispositivi attivi';

  @override
  String get overviewConnectorsOnline => 'Connettori online';

  @override
  String get overviewEdges => 'Edge';

  @override
  String get overviewBlocksHour => 'Blocchi nell\'ultima ora';

  @override
  String overviewChartTitle(int count) {
    return 'Verdetti per livello (ultimi $count flussi)';
  }

  @override
  String overviewOf(int total) {
    return 'su $total';
  }

  @override
  String get verdictAllow => 'Consentito';

  @override
  String get verdictBlock => 'Bloccato';

  @override
  String get verdictOther => 'Altro';

  @override
  String get msgSettingsSaved => 'Impostazioni salvate';

  @override
  String get navAdminTokens => 'Token admin';

  @override
  String get adminTokensCreate => 'Nuovo token admin';

  @override
  String get adminTokensCreateHelp =>
      'Un token admin amministra solo questo tenant: utenti, policy, app private, connector, dispositivi e attività. Non vede gli altri tenant, non crea tenant e non gestisce gli Edge.';

  @override
  String get adminTokensNameHint => 'chi o cosa lo usa, ad es. team ops';

  @override
  String get adminTokensFieldDays => 'Validità (giorni)';

  @override
  String get adminTokensFieldDaysHelp => 'Da 1 a 365 giorni';

  @override
  String adminTokensCreated(String name) {
    return 'Token admin $name creato';
  }

  @override
  String get adminTokensShownOnce =>
      'Questo token viene mostrato una sola volta. Copialo ora e salvalo in un password manager.';

  @override
  String get adminTokensUseHelp =>
      'Usalo per accedere al portale, oppure con opensasectl (-token-file o \$OPENSASE_ADMIN_TOKEN).';

  @override
  String get adminTokensEmpty => 'Nessun token admin per questo tenant';

  @override
  String get adminTokensThisSession => '(questa sessione)';

  @override
  String get adminTokensRevokeOwn => 'È il token della sessione corrente: verrai disconnesso.';

  @override
  String get revokeConfirmAdminToken => 'Il token smette di funzionare subito. L\'operazione non si può annullare.';

  @override
  String get fieldExpires => 'Scade';

  @override
  String get fieldLastUsed => 'Ultimo uso';

  @override
  String get statusExpired => 'Scaduto';

  @override
  String get navAudit => 'Audit';

  @override
  String get auditEmpty => 'Nessuna modifica admin registrata per questo tenant';

  @override
  String get auditHelp =>
      'Ogni modifica admin su questo tenant, chi l\'ha fatta e con quale esito. Conservata per 365 giorni.';

  @override
  String get fieldActor => 'Autore';

  @override
  String get fieldMethod => 'Azione';

  @override
  String get fieldPath => 'Percorso';

  @override
  String get fieldResult => 'Esito';

  @override
  String get auditActorSuper => 'super-admin';

  @override
  String get fieldTime => 'Ora';

  @override
  String get navSaas => 'App SaaS';

  @override
  String get saasHelp =>
      'Blocca app SaaS note o intere categorie. Applicato al DNS da dispositivi ed Edge, e al nome del server TLS di ogni flusso sull\'Edge, così le app non sono raggiungibili nemmeno per indirizzo.';

  @override
  String get saasBlockCategory => 'Blocca tutte le app di questa categoria';

  @override
  String get saasDiscovered => 'Viste nei flussi recenti:';

  @override
  String saasSeen(int count) {
    return '$count flussi';
  }

  @override
  String get statusBlocked => 'Bloccata';

  @override
  String get statusAllowed => 'Consentita';

  @override
  String get saasCatFileSharing => 'Condivisione file';

  @override
  String get saasCatWebmail => 'Webmail';

  @override
  String get saasCatAiAssistant => 'Assistenti AI';

  @override
  String get saasCatSocialMedia => 'Social media';

  @override
  String get saasCatMessaging => 'Messaggistica';

  @override
  String get saasCatCollaboration => 'Collaborazione';

  @override
  String get saasCatStreaming => 'Streaming';

  @override
  String get saasCatCodeHosting => 'Hosting di codice e paste';

  @override
  String get navWeb => 'Ispezione web';

  @override
  String get webHelp =>
      'Decifra l\'HTTPS del tenant sull\'Edge per applicare regole sugli URL e impostare header delle richieste. I dispositivi devono fidarsi della root di ispezione del tenant.';

  @override
  String get webInspect => 'Ispeziona TLS';

  @override
  String get webInspectHelp =>
      'L\'Edge termina il TLS con un certificato della root di ispezione del tenant e controlla ogni richiesta. Il traffico QUIC di questi dispositivi viene rifiutato, così i browser usano TCP ispezionato.';

  @override
  String get webBlockEch => 'Blocca Encrypted Client Hello';

  @override
  String get webBlockEchHelp => 'Rimuove ECH dalle risposte DNS così l\'Edge vede i nomi reali dei server';

  @override
  String get webBypass => 'Non decifrare mai';

  @override
  String get webBypassHelp =>
      'Un dominio per riga (*.banca.example). Per app con certificate pinning, banche e siti sanitari.';

  @override
  String get webRules => 'Regole URL';

  @override
  String get webRulesHelp =>
      'Valutate in ordine su ogni richiesta; decide la prima che corrisponde, nessuna corrispondenza consente. I percorsi sono normalizzati e senza distinzione di maiuscole.';

  @override
  String get webAddRule => 'Aggiungi regola';

  @override
  String get webDomains => 'Domini (separati da virgola)';

  @override
  String get webPaths => 'Prefissi di percorso (vuoto = tutti)';

  @override
  String get webPathsInvalid => 'Ogni percorso deve iniziare con /';

  @override
  String get webMethods => 'Metodi (vuoto = tutti)';

  @override
  String get webAction => 'Azione (allow o block)';

  @override
  String get webHeaders => 'Header delle richieste';

  @override
  String get webHeadersHelp =>
      'Impostati su ogni richiesta verso un host corrispondente, sostituendo quelli del client, ad esempio per limitare il login a un SaaS all\'account aziendale.';

  @override
  String get webAddHeader => 'Aggiungi header';

  @override
  String get webHeaderName => 'Nome header';

  @override
  String get webHeaderValue => 'Valore';

  @override
  String get webRootButton => 'Root di ispezione';

  @override
  String get webRootTitle => 'Root di ispezione del tenant';

  @override
  String get webRootHelp =>
      'Installa questo certificato come root attendibile sui dispositivi del tenant (MDM, archivio di sistema). I dispositivi che non lo considerano attendibile non possono aprire i siti ispezionati.';

  @override
  String get webDlp => 'Prevenzione perdita di dati (DLP)';

  @override
  String get webDlpHelp =>
      'Analizza gli upload, e i download di file dove attivato, sul percorso ispezionato (fino a 8 MiB), compreso il testo dentro documenti Office, PDF e archivi ZIP. Vengono registrate le corrispondenze, mai i dati. Interruttore: blocca anche i contenuti non analizzabili (troppo grandi o compressi).';

  @override
  String get webAddDlp => 'Aggiungi regola DLP';

  @override
  String get webDlpDetectors => 'Rilevatori (separati da virgola)';

  @override
  String webDlpDetectorsHelp(String list) {
    return 'Rilevatori integrati: $list. Numeri di carta, IBAN e codici fiscali sono verificati col checksum.';
  }

  @override
  String get webDlpUnknown => 'Rilevatore sconosciuto';

  @override
  String get webDlpPatterns => 'Pattern personalizzati (espressioni regolari, uno per riga)';

  @override
  String get webDlpDomains => 'Domini (vuoto = tutti gli host ispezionati)';

  @override
  String get webDlpMin => 'Corrispondenze necessarie';

  @override
  String get webDlpMinInvalid => 'Almeno 1';

  @override
  String get webDlpLog => 'Registra';

  @override
  String get webDlpAllHosts => 'tutti gli host';

  @override
  String webDlpPatternCount(int n) {
    return '$n pattern';
  }

  @override
  String get webDlpBlockUnscanned => 'Blocca i contenuti non analizzabili';

  @override
  String get webAvUploads => 'Scansiona gli upload per malware';

  @override
  String get webAvDownloads => 'Scansiona i download di file per malware';

  @override
  String get webAvDownloadsHelp =>
      'Allegati e tipi di file (archivi, eseguibili, documenti); pagine web e media in streaming non vengono trattenuti. ClamAV sull\'Edge, fino a 20 MiB.';

  @override
  String get webAvBlockUnscanned => 'Blocca ciò che non si può analizzare';

  @override
  String get webAvBlockUnscannedHelp => 'File oltre 20 MiB, download parziali (range) o scanner non raggiungibile.';

  @override
  String get webDlpDownloads => 'Analizza anche i download di file';

  @override
  String get webDlpBoth => 'upload e download';

  @override
  String get webDlpUploadsOnly => 'upload';

  @override
  String get navCategories => 'Categorie web';

  @override
  String get categoriesHelp =>
      'Blocca intere categorie di siti da una lista pubblica di categorie. Applicato dall\'Edge sul DNS e sul nome del server di ogni connessione; la allow list DNS del tenant ha la precedenza.';

  @override
  String get categoriesNotLoaded =>
      'Nessuna lista di categorie caricata sul Control Plane (flag -categories-file / -categories-url). Le categorie scelte vengono salvate ma non ancora applicate.';

  @override
  String categoriesSource(String source, String licence, String when) {
    return 'Fonte: $source ($licence), aggiornata il $when.';
  }

  @override
  String get categoriesFilter => 'Filtra le categorie';

  @override
  String categoriesDomains(String n) {
    return '$n domini';
  }

  @override
  String categoriesUrls(String n) {
    return '$n pagine (bloccate sul traffico ispezionato)';
  }

  @override
  String get categoriesRiskTitle => 'Rischio';

  @override
  String get categoriesRiskHelp =>
      'Siti che nessuna lista conosce ancora. I domini registrati da poco e i siti sconosciuti sono dove compaiono per primi phishing e malware nuovi. Bloccati sul DNS e sulla destinazione di ogni connessione.';

  @override
  String get categoriesNewlyRegistered => 'Domini registrati da poco';

  @override
  String get categoriesNewlyRegisteredHelp =>
      'Domini registrati negli ultimi 30 giorni, da liste pubbliche giornaliere.';

  @override
  String get categoriesUnknown => 'Siti sconosciuti';

  @override
  String get categoriesUnknownHelp =>
      'Domini che non sono in nessuna categoria né tra i siti più visitati, e connessioni web senza nome del sito. La lista di domini permessi del DNS, le app private e le zone interne non sono mai sconosciuti.';

  @override
  String categoriesKnownDomains(String n) {
    return 'calcolato da $n domini conosciuti';
  }

  @override
  String get categoriesRiskNotLoaded => 'Liste non ancora scaricate: per ora questa categoria non blocca nulla.';

  @override
  String get safeSearch => 'Forza SafeSearch';

  @override
  String get safeSearchHelp =>
      'I motori di ricerca (Google, Bing, DuckDuckGo) rispondono con i risultati filtrati e YouTube è in modalità con restrizioni, tramite il DNS dell\'Edge; le connessioni che provano a raggiungerli in altro modo vengono chiuse.';

  @override
  String get adminTokensFieldRole => 'Ruolo';

  @override
  String get adminTokensFieldRoleHelp =>
      'admin (tutto nel tenant), policy-editor (lettura e modifica della policy) o viewer (sola lettura)';

  @override
  String auditChainOk(int n) {
    return 'Catena di audit integra: $n voci verificate';
  }

  @override
  String auditChainBroken(int id, String reason) {
    return 'Catena di audit interrotta alla voce $id: $reason';
  }

  @override
  String auditChainHead(int id, String hash) {
    return 'Testa: voce $id, $hash (conservane una copia per verificare la storia in futuro)';
  }

  @override
  String get navSecurityEvents => 'Eventi di sicurezza';

  @override
  String get secEventsHelp =>
      'Blocchi e rilevazioni di DLP, scansione malware, regole URL, categorie web, SafeSearch, controllo SaaS e ispezione TLS, dai flussi recenti del tenant. Il dato trovato non viene mai registrato.';

  @override
  String secAll(int n) {
    return 'Tutti · $n';
  }

  @override
  String get secEmpty => 'Nessun evento di sicurezza nei flussi recenti.';

  @override
  String get secFieldKind => 'Tipo';

  @override
  String get secFieldRule => 'Regola';

  @override
  String get secFieldHost => 'Host';

  @override
  String get secFieldDevice => 'Dispositivo';

  @override
  String get secLogged => 'Registrato';

  @override
  String get secKindDlp => 'DLP';

  @override
  String get secKindMalware => 'Malware';

  @override
  String get secKindUrl => 'Regola URL';

  @override
  String get secKindCategory => 'Categoria';

  @override
  String get secKindSafeSearch => 'SafeSearch';

  @override
  String get secKindSaas => 'SaaS';

  @override
  String get secKindInspection => 'Ispezione';

  @override
  String get webDlpDatasets => 'Dataset (separati da virgola)';

  @override
  String get webDlpDatasetsHelp =>
      'Valori esatti o documenti protetti caricati con opensasectl dlp-dataset put; ne vengono conservati solo gli hash.';

  @override
  String get loginOidcTitle => 'Accedi con la tua organizzazione';

  @override
  String get loginOidcTenant => 'ID tenant';

  @override
  String get loginOidcTenantRequired => 'Inserisci l\'ID del tenant';

  @override
  String get loginOidcSubmit => 'Accedi con la tua organizzazione';

  @override
  String get loginOr => 'oppure';

  @override
  String get navSso => 'Single sign-on';

  @override
  String get ssoTitle => 'Single sign-on';

  @override
  String get ssoSubtitle => 'Autentica gli amministratori del portale tramite un provider di identità esterno.';

  @override
  String get ssoNotConfigured => 'Il Single sign-on non è configurato per questo tenant.';

  @override
  String get ssoConfigure => 'Configura SSO';

  @override
  String get ssoIssuer => 'URL dell\'emittente';

  @override
  String get ssoClientId => 'ID client';

  @override
  String get ssoSecretSet => 'Segreto client configurato';

  @override
  String get ssoRedirectUrl => 'URL di reindirizzamento';

  @override
  String get ssoRedirectUrlHelp => 'Registra questo URL di callback presso il tuo provider di identità.';

  @override
  String get ssoGroupRoles => 'Mappatura gruppi-ruoli';

  @override
  String get ssoGroup => 'Gruppo provider di identità';

  @override
  String get ssoRole => 'Ruolo tenant';

  @override
  String get ssoAddGroupMapping => 'Aggiungi mappatura gruppo';

  @override
  String get ssoEditTitle => 'Configura Single sign-on';

  @override
  String get ssoClientSecret => 'Segreto client';

  @override
  String get ssoClientSecretHelp => 'Lascia vuoto per mantenere il segreto attualmente configurato.';

  @override
  String get ssoDeleteConfirmTitle => 'Rimuovere la configurazione di Single sign-on?';

  @override
  String get ssoDeleteConfirmBody => 'Gli amministratori non potranno più accedere tramite il provider di identità.';

  @override
  String get ssoSaved => 'Configurazione Single sign-on salvata';

  @override
  String get ssoDeleted => 'Configurazione Single sign-on rimossa';

  @override
  String get ssoErrorIssuer => 'L\'emittente deve essere HTTPS (o HTTP su localhost)';

  @override
  String get ssoErrorClientId => 'L\'ID client è obbligatorio';

  @override
  String get ssoErrorGroups => 'È richiesta almeno una mappatura di gruppo';

  @override
  String get yes => 'Sì';

  @override
  String get no => 'No';

  @override
  String get navDns => 'DNS';

  @override
  String get dnsTitle => 'DNS';

  @override
  String get dnsSubtitle => 'Gestisci le impostazioni del resolver, la zona DNS interna e le blocklist di domini.';

  @override
  String get dnsResolver => 'Resolver';

  @override
  String get dnsBlockResponse => 'Risposta di blocco';

  @override
  String get dnsBlockResponseNxdomain => 'NXDOMAIN';

  @override
  String get dnsBlockResponseZero => '0.0.0.0 / ::';

  @override
  String get dnsRedirectQueries => 'Reindirizza le query DNS al resolver Edge';

  @override
  String get dnsRedirectQueriesHelp =>
      'Risponde alle query DNS in chiaro inviate ad altri resolver con questa policy invece di bloccarle.';

  @override
  String get dnsLogQueries => 'Registra le query consentite';

  @override
  String get dnsLogQueriesHelp => 'Registra le query DNS consentite come record di flusso.';

  @override
  String get dnsInternalZone => 'Zona interna';

  @override
  String get dnsZoneName => 'Nome della zona interna';

  @override
  String get dnsZoneHelp => 'I dispositivi ricevono nomi del tipo <device>.<user>.<zone>.';

  @override
  String get dnsRecords => 'Record';

  @override
  String get dnsRecordName => 'Nome';

  @override
  String get dnsRecordType => 'Tipo';

  @override
  String get dnsRecordValue => 'Valore';

  @override
  String get dnsRecordTtl => 'TTL (secondi)';

  @override
  String get dnsAddRecord => 'Aggiungi record';

  @override
  String get dnsEditRecord => 'Modifica record';

  @override
  String get dnsForwarders => 'Inoltri';

  @override
  String get dnsForwarderZone => 'Zona';

  @override
  String get dnsForwarderServers => 'Server (separati da virgola)';

  @override
  String get dnsForwarderThrough => 'Tramite';

  @override
  String get dnsForwarderEdge => 'Edge (solo server pubblici)';

  @override
  String get dnsForwarderGroupHelp => 'Un connettore di questo gruppo interroga i server dalla rete aziendale.';

  @override
  String get dnsAddForwarder => 'Aggiungi inoltro';

  @override
  String get dnsEditForwarder => 'Modifica inoltro';

  @override
  String get dnsSecurityBlocklists => 'Blocklist di sicurezza';

  @override
  String get dnsBuiltinLists => 'Blocklist integrate';

  @override
  String get dnsBuiltinEmpty => 'Nessuna blocklist integrata disponibile';

  @override
  String get dnsCustomLists => 'Blocklist personalizzate';

  @override
  String get dnsCustomListId => 'ID';

  @override
  String get dnsCustomListTitle => 'Titolo';

  @override
  String get dnsCustomListUrl => 'URL (https://)';

  @override
  String get dnsAddCustomList => 'Aggiungi blocklist personalizzata';

  @override
  String get dnsEditCustomList => 'Modifica blocklist personalizzata';

  @override
  String get dnsDomainOverrides => 'Override dei domini';

  @override
  String get dnsAllowDomains => 'Domini consentiti';

  @override
  String get dnsBlockDomains => 'Domini bloccati';

  @override
  String get dnsAddDomain => 'Aggiungi dominio';

  @override
  String get dnsDomainHint => 'example.com o *.example.com';

  @override
  String get dnsErrorNameRequired => 'Il nome è obbligatorio';

  @override
  String get dnsErrorValueRequired => 'Il valore è obbligatorio';

  @override
  String get dnsErrorInvalidIpv4 => 'Deve essere un indirizzo IPv4 valido';

  @override
  String get dnsErrorInvalidIpv6 => 'Deve essere un indirizzo IPv6 valido';

  @override
  String get dnsErrorInvalidTtl => 'Il TTL deve essere 0 o compreso tra 1 e 86400';

  @override
  String get dnsErrorZoneRequired => 'La zona è obbligatoria';

  @override
  String get dnsErrorInvalidServers => 'Ciascun server deve essere un IP o IP:porta';

  @override
  String get dnsErrorPrivateNeedsConnector =>
      'Questi server non sono pubblici: scegli il gruppo di connettori che li raggiunge';

  @override
  String get dnsErrorInvalidListId => 'L\'ID deve contenere solo lettere minuscole, numeri e trattini';

  @override
  String get dnsErrorInvalidHttpsUrl => 'Deve essere un URL https:// valido';

  @override
  String get navOnboarding => 'Per iniziare';

  @override
  String get onboardingTitle => 'Per iniziare';

  @override
  String get onboardingSubtitle => 'Procedura guidata di configurazione iniziale per OpenSASE';

  @override
  String get onboardingStepWelcome => 'Benvenuto';

  @override
  String get onboardingStepOrg => 'Organizzazione';

  @override
  String get onboardingStepSso => 'Accesso';

  @override
  String get onboardingStepPolicy => 'Prima policy';

  @override
  String get onboardingStepDns => 'DNS';

  @override
  String get onboardingStepConnectors => 'App private';

  @override
  String get onboardingStepDevices => 'Dispositivi';

  @override
  String get onboardingStepDone => 'Completato';

  @override
  String get onboardingWelcomeSuper => 'Stato di salute e preparazione della distribuzione.';

  @override
  String get onboardingWelcomeTenant =>
      'Benvenuto nel portale di amministrazione di OpenSASE. Completa i passaggi seguenti per configurare la tua organizzazione.';

  @override
  String onboardingEdgesReporting(int reporting, int total) {
    return 'Edge attivi: $reporting su $total';
  }

  @override
  String onboardingCertWarning(String name, int days) {
    return 'Attenzione: Il certificato \'$name\' scade tra $days giorni';
  }

  @override
  String get onboardingCertsHealthy => 'Tutti i certificati sono validi';

  @override
  String get onboardingStepStatusDone => 'Completato';

  @override
  String get onboardingStepStatusTodo => 'Da completare';

  @override
  String get onboardingOrgHelp => 'Configura il nome visualizzato del tenant.';

  @override
  String onboardingOrgCurrent(String name, String id) {
    return 'Organizzazione attuale: $name ($id)';
  }

  @override
  String get onboardingOrgCreate => 'Crea organizzazione';

  @override
  String get onboardingSsoHelp => 'Configura il Single Sign-On utilizzando il tuo provider di identità OpenID Connect.';

  @override
  String get onboardingTestSignin => 'Verifica accesso';

  @override
  String get onboardingSkipSso => 'Salta, usa chiavi di provisioning';

  @override
  String get onboardingAddGroup => 'Aggiungi mappatura gruppo';

  @override
  String get onboardingPolicyHelp => 'Scegli un modello di policy di sicurezza di base per il tuo tenant.';

  @override
  String get onboardingTemplateRecommended => 'Consigliato';

  @override
  String get onboardingTemplateRecommendedDesc =>
      'Azione predefinita consenti, blocca categorie malware e phishing e applica SafeSearch.';

  @override
  String get onboardingTemplatePermissive => 'Permissivo';

  @override
  String get onboardingTemplatePermissiveDesc => 'Azione predefinita consenti senza alcun blocco di categoria.';

  @override
  String get onboardingPolicyPreview => 'Anteprima JSON della policy';

  @override
  String get onboardingDnsHelp => 'Imposta la risoluzione DNS interna e le blocklist di sicurezza.';

  @override
  String get onboardingDnsZone => 'Nome zona interna';

  @override
  String get onboardingDnsBlocklist => 'Blocklist di sicurezza';

  @override
  String get onboardingConnectorHelp =>
      'Distribuisci un Connector per instradare l\'accesso sicuro alle applicazioni di rete privata.';

  @override
  String get onboardingConnectorCreate => 'Crea Connector';

  @override
  String get onboardingConnectorDocker => 'Esegui con Docker';

  @override
  String get onboardingConnectorDockerHelp =>
      'Esegui questo comando sull\'host del connector. La chiave viene mostrata solo una volta.';

  @override
  String get onboardingConnectorStatus => 'Stato del Connector in tempo reale';

  @override
  String get onboardingPrivateAppsLink => 'Aggiungi app private';

  @override
  String get onboardingSkip => 'Salta';

  @override
  String get onboardingDevicesHelp =>
      'Registra i dispositivi utente utilizzando una chiave di provisioning o un codice QR.';

  @override
  String get onboardingKeyCreate => 'Genera chiave di provisioning';

  @override
  String get onboardingPlatformAndroid => 'Android';

  @override
  String get onboardingPlatformAndroidDesc => 'Installa l\'app OpenSASE e scansiona il codice QR per registrarti.';

  @override
  String get onboardingPlatformWindows => 'Windows';

  @override
  String get onboardingPlatformWindowsDesc =>
      'Scarica ed esegui il programma di installazione MSI per Windows, quindi inserisci l\'URL di controllo e la chiave di provisioning.';

  @override
  String get onboardingPlatformLinux => 'Linux';

  @override
  String get onboardingPlatformLinuxDesc =>
      'Installa il pacchetto Linux (deb o rpm) ed esegui il comando di registrazione con la chiave di provisioning.';

  @override
  String get onboardingDevicesLive => 'Dispositivi registrati in tempo reale';

  @override
  String get onboardingDoneTitle => 'Configurazione completata!';

  @override
  String get onboardingDoneSubtitle =>
      'La tua distribuzione OpenSASE è pronta per proteggere il traffico e le applicazioni private.';

  @override
  String get onboardingLinkStatus => 'Pagina di stato';

  @override
  String get onboardingLinkPolicy => 'Editor policy';

  @override
  String get onboardingLinkDns => 'Impostazioni DNS';

  @override
  String get onboardingLinkDocs => 'Documentazione';

  @override
  String get onboardingNext => 'Avanti';

  @override
  String get onboardingBack => 'Indietro';

  @override
  String get onboardingApply => 'Applica';

  @override
  String get policyTestSubtitle =>
      'Valuta un flusso di esempio rispetto allo snapshot firmato della policy del dispositivo.';

  @override
  String get policyTestDevice => 'Dispositivo';

  @override
  String get policyTestSelectDevice => 'Seleziona un dispositivo';

  @override
  String get policyTestNoDevices => 'Nessun dispositivo registrato trovato in questo tenant.';

  @override
  String get policyTestProtocol => 'Protocollo';

  @override
  String get policyTestDstIp => 'IP di destinazione';

  @override
  String get policyTestDstPort => 'Porta di destinazione';

  @override
  String get policyTestDomain => 'Dominio';

  @override
  String get policyTestApp => 'Pacchetto applicazione';

  @override
  String get policyTestAppHelp => 'Nome pacchetto Android (disabilitato in modalità Edge)';

  @override
  String get policyTestNetwork => 'Tipo di rete';

  @override
  String get policyTestEdge => 'Valuta come Edge';

  @override
  String get policyTestEdgeHelp =>
      'Simula la valutazione su un nodo Edge (gli attributi del dispositivo come app e rete vengono ignorati)';

  @override
  String get policyTestActionTest => 'Test';

  @override
  String get policyTestTesting => 'Test in corso...';

  @override
  String get policyTestInvalidIp => 'Inserisci un indirizzo IPv4 o IPv6 valido';

  @override
  String get policyTestInvalidPort => 'La porta deve essere compresa tra 0 e 65535';

  @override
  String get policyTestResultTitle => 'Risultato della valutazione';

  @override
  String get policyTestResultAction => 'Azione';

  @override
  String get policyTestResultLayer => 'Livello';

  @override
  String get policyTestResultRuleId => 'ID regola';

  @override
  String get policyTestResultReason => 'Motivo';

  @override
  String get policyTestResultSnapshot => 'Versione snapshot';

  @override
  String get navExperience => 'Esperienza';

  @override
  String get experienceSubtitle => 'Telemetria dell\'esperienza digitale tra dispositivi ed Edge.';

  @override
  String get experiencePeriod => 'Periodo';

  @override
  String get experiencePeriodHour1 => '1 ora';

  @override
  String get experiencePeriodHours24 => '24 ore';

  @override
  String get experiencePeriodDays7 => '7 giorni';

  @override
  String get experiencePeriodDays30 => '30 giorni';

  @override
  String get experienceFilterDevice => 'Filtra per nome dispositivo';

  @override
  String get experienceStatDevicesMeasured => 'Dispositivi misurati';

  @override
  String get experienceStatMedianRtt => 'RTT p50 mediano';

  @override
  String get experienceStatHighLossRows => 'Righe con perdita > 2%';

  @override
  String get experienceColDevice => 'Dispositivo';

  @override
  String get experienceColEdge => 'Edge';

  @override
  String get experienceColSamples => 'Campioni';

  @override
  String get experienceColRttP50 => 'RTT p50';

  @override
  String get experienceColRttP95 => 'RTT p95';

  @override
  String get experienceColLoss => 'Perdita';

  @override
  String get experienceColDnsP50 => 'DNS p50';

  @override
  String get experienceColLast => 'Ultimo campione';

  @override
  String get experienceEmpty => 'Nessun dato di esperienza digitale per questo periodo';

  @override
  String get fieldPosture => 'Posture';

  @override
  String get postureCompliant => 'Conforme';

  @override
  String get postureNoReport => 'Nessun report';

  @override
  String postureChecksFailing(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count controlli non superati',
      one: '1 controllo non superato',
    );
    return '$_temp0';
  }

  @override
  String get postureDialogTitle => 'Posture del dispositivo';

  @override
  String get postureOs => 'Sistema operativo';

  @override
  String get postureOsVersion => 'Versione SO';

  @override
  String get postureClientVersion => 'Versione client';

  @override
  String get postureDiskEncrypted => 'Disco crittografato';

  @override
  String get postureScreenLock => 'Blocco schermo';

  @override
  String get postureFirewall => 'Firewall';

  @override
  String get postureManaged => 'Gestito';

  @override
  String get postureBootTime => 'Ora di avvio';

  @override
  String get postureCollectedAt => 'Rilevato il';

  @override
  String get postureReportedAt => 'Segnalato il';

  @override
  String get postureFailingChecks => 'Controlli non superati';

  @override
  String get postureNone => 'Nessuno';

  @override
  String get postureUnknown => 'Sconosciuto';

  @override
  String get policyPosture => 'Posture dispositivo';

  @override
  String get policyPostureHelp =>
      'Applica versioni minime di SO e client, controlli richiesti e accesso di correzione.';

  @override
  String get postureMinOsVersion => 'Versioni minime del SO';

  @override
  String get postureMinClientVersion => 'Versione minima client';

  @override
  String get postureRequire => 'Controlli richiesti';

  @override
  String get postureRestrict => 'Limita dispositivi non conformi';

  @override
  String get postureRestrictHelp =>
      'I dispositivi non conformi ricevono uno snapshot limitato consentendo solo i domini di correzione.';

  @override
  String get postureRemediationDomains => 'Domini di correzione';

  @override
  String get postureRemediationDomainsHelp =>
      'Domini raggiungibili dai dispositivi limitati (es. server di aggiornamento o pagine di supporto).';

  @override
  String get postureAddDomain => 'Aggiungi dominio';

  @override
  String get postureCheckDiskEncryption => 'Crittografia disco';

  @override
  String get postureCheckScreenLock => 'Blocco schermo';

  @override
  String get postureCheckFirewall => 'Firewall (Windows)';

  @override
  String get postureCheckManaged => 'Profilo di lavoro o MDM';

  @override
  String get postureConditionAny => 'Qualsiasi posture';

  @override
  String get postureConditionCompliant => 'Solo conformi';

  @override
  String get postureConditionNoncompliant => 'Solo non conformi';

  @override
  String get usersExportData => 'Esporta dati';

  @override
  String usersExportSuccess(String file) {
    return 'Dati utente esportati in $file';
  }

  @override
  String get usersEraseData => 'Elimina utente e dati';

  @override
  String usersEraseTitle(String user) {
    return 'Eliminare $user e tutti i dati?';
  }

  @override
  String get usersEraseBody =>
      'Questa operazione elimina definitivamente l\'utente, tutti i suoi dispositivi (che verranno disconnessi subito), i record di flusso, i campioni di esperienza e le regole personali. L\'operazione non può essere annullata.';

  @override
  String get usersEraseAuditNote =>
      'Le voci del registro di audit admin vengono conservate per tracciabilità e rimosse solo dalla scadenza della conservazione dell\'audit.';

  @override
  String get usersEraseIdpNote =>
      'Se usi SSO o SCIM, rimuovi prima l\'utente nel provider di identità, altrimenti potrà registrarsi di nuovo.';

  @override
  String usersEraseConfirmLabel(String email) {
    return 'Digita $email per confermare';
  }

  @override
  String usersEraseSuccess(String user, int devices, int flows, int experience) {
    return 'Utente $user eliminato: $devices dispositivi, $flows record di flusso, $experience campioni di esperienza';
  }

  @override
  String get retentionTitle => 'Conservazione dati';

  @override
  String get retentionHelp =>
      'Le modifiche si applicano entro circa 10 minuti; ridurre la conservazione elimina definitivamente i record più vecchi.';

  @override
  String get retentionFlowDays => 'Record di flusso (giorni)';

  @override
  String get retentionExperienceDays => 'Campioni di esperienza (giorni)';

  @override
  String retentionDefaultHelper(int days) {
    return '0 = predefinito del Control Plane ($days giorni)';
  }

  @override
  String get retentionDaysRangeError => 'Inserisci un numero intero da 0 a 365';

  @override
  String retentionAuditInfo(int days) {
    return 'Audit admin: $days giorni (impostato dall\'operatore del Control Plane)';
  }

  @override
  String get retentionAdminOnly => 'Solo gli amministratori del tenant possono modificare la conservazione dei dati.';

  @override
  String get retentionSaved => 'Conservazione dati salvata';

  @override
  String get logExportTitle => 'Esportazione log';

  @override
  String get logExportHelp =>
      'Invia continuamente i record di flusso e gli eventi di audit admin a SIEM esterni e webhook.';

  @override
  String get logExportEmpty => 'Nessuna destinazione di esportazione configurata.';

  @override
  String get logExportAdd => 'Aggiungi destinazione';

  @override
  String get logExportAddTitle => 'Aggiungi destinazione di esportazione';

  @override
  String get logExportEditTitle => 'Modifica destinazione di esportazione';

  @override
  String get logExportKind => 'Tipo';

  @override
  String get logExportKindSyslog => 'Syslog (TLS)';

  @override
  String get logExportKindWebhook => 'Webhook (HTTPS)';

  @override
  String get logExportStreams => 'Flussi di eventi';

  @override
  String get logExportStreamFlows => 'Record di flusso';

  @override
  String get logExportStreamAudit => 'Audit admin';

  @override
  String get logExportEnabled => 'Abilitata';

  @override
  String get logExportDisabled => 'Disabilitata';

  @override
  String get logExportAddress => 'Indirizzo (host:porta)';

  @override
  String get logExportAddressHint => 'siem.example.com:6514';

  @override
  String get logExportCaPem => 'Certificato CA (facoltativo, PEM)';

  @override
  String get logExportCaPemHelp => 'Sostituisce i certificati root di sistema nella verifica del server syslog.';

  @override
  String get logExportUrl => 'URL webhook';

  @override
  String get logExportUrlHint => 'https://siem.example.com/events';

  @override
  String get logExportAuthorization => 'Header Authorization (facoltativo)';

  @override
  String get logExportAuthorizationKeepHelp => 'Lascia vuoto per mantenere l\'header Authorization salvato.';

  @override
  String get logExportAuthorizationRemove => 'Rimuovi l\'header Authorization salvato';

  @override
  String get logExportSigningSecret => 'Segreto di firma (facoltativo)';

  @override
  String get logExportSigningSecretHelp =>
      'Da 16 a 256 caratteri. Firma le richieste con X-OpenSASE-Signature (HMAC-SHA256).';

  @override
  String get logExportSigningSecretKeepHelp =>
      'Lascia vuoto per mantenere il segreto di firma salvato. Da 16 a 256 caratteri.';

  @override
  String get logExportSigningSecretRemove => 'Rimuovi il segreto di firma salvato';

  @override
  String get logExportSendTest => 'Invia evento di test';

  @override
  String get logExportTestOk => 'Evento di test consegnato';

  @override
  String logExportTestFailed(String error) {
    return 'Test non riuscito: $error';
  }

  @override
  String logExportLastDelivery(String when) {
    return 'Ultima consegna $when';
  }

  @override
  String get logExportNeverDelivered => 'Mai consegnato';

  @override
  String get logExportTimeJustNow => 'poco fa';

  @override
  String logExportTimeMinutesAgo(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: '$count minuti fa', one: '1 minuto fa');
    return '$_temp0';
  }

  @override
  String logExportTimeHoursAgo(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: '$count ore fa', one: '1 ora fa');
    return '$_temp0';
  }

  @override
  String logExportTimeDaysAgo(int count) {
    String _temp0 = intl.Intl.pluralLogic(count, locale: localeName, other: '$count giorni fa', one: '1 giorno fa');
    return '$_temp0';
  }

  @override
  String logExportLag(int count) {
    return 'Coda: $count';
  }

  @override
  String logExportDropped(int count) {
    return 'Scartati: $count';
  }

  @override
  String get logExportSaved => 'Destinazione di esportazione salvata';

  @override
  String get logExportDeleted => 'Destinazione di esportazione eliminata';

  @override
  String logExportDeleteConfirmTitle(String name) {
    return 'Eliminare $name?';
  }

  @override
  String get logExportDeleteConfirmBody =>
      'Gli eventi non saranno più esportati verso questa destinazione. L\'operazione non può essere annullata.';

  @override
  String get logExportErrorName => 'Il nome deve avere da 1 a 64 caratteri';

  @override
  String get logExportErrorStreams => 'Seleziona almeno un flusso di eventi';

  @override
  String get logExportErrorAddress => 'L\'indirizzo deve essere nel formato host:porta';

  @override
  String get logExportErrorPort => 'La porta deve essere compresa tra 1 e 65535';

  @override
  String get logExportErrorCaPemTooLarge => 'Il certificato CA non può superare 65536 byte';

  @override
  String get logExportErrorCaPemInvalid => 'Deve contenere almeno un certificato PEM';

  @override
  String get logExportErrorUrl =>
      'L\'URL deve iniziare con https://, includere un host e nessuna credenziale (max 2048 caratteri)';

  @override
  String get logExportErrorAuthTooLong => 'L\'header Authorization non può superare 4096 byte';

  @override
  String get logExportErrorAuthNewline => 'L\'header Authorization non può contenere interruzioni di riga';

  @override
  String get logExportErrorSigningSecret => 'Il segreto di firma deve avere da 16 a 256 caratteri';

  @override
  String get clientUpdatesTitle => 'Aggiornamenti client';

  @override
  String get clientUpdatesHelp =>
      'Scegli la versione del client OpenSASE consigliata ai dispositivi e la fascia di aggiornamento automatico per Windows e Linux.';

  @override
  String clientUpdatesEffective(String version) {
    return 'Ai dispositivi viene indicato di eseguire OpenSASE $version';
  }

  @override
  String get clientUpdatesEffectiveNone =>
      'Attualmente ai dispositivi non viene indicato alcun aggiornamento (build di sviluppo).';

  @override
  String get clientUpdatesRecommendedVersion => 'Versione consigliata';

  @override
  String get clientUpdatesRecommendedVersionHint => 'es. 1.2.0';

  @override
  String get clientUpdatesRecommendedVersionHelp => 'Lascia vuoto per usare la versione di questo Control Plane.';

  @override
  String get clientUpdatesAutoUpdate => 'Aggiornamenti automatici (Windows e Linux)';

  @override
  String get clientUpdatesAutoOff => 'Disattivati';

  @override
  String get clientUpdatesAutoWindow => 'Fascia di manutenzione';

  @override
  String get clientUpdatesWindowStart => 'Inizio (HH:MM)';

  @override
  String get clientUpdatesWindowEnd => 'Fine (HH:MM)';

  @override
  String get clientUpdatesWindowHelp =>
      'Ora locale del dispositivo (formato 24 ore). I dispositivi Windows e Linux installano gli aggiornamenti automaticamente in questa fascia.';

  @override
  String get clientUpdatesErrorVersion => 'Inserisci una versione valida (es. 1.2.0) oppure lascia vuoto';

  @override
  String get clientUpdatesErrorTime => 'Usa il formato 24 ore HH:MM (00:00–23:59)';

  @override
  String get clientUpdatesErrorWindowSame => 'L\'ora di inizio e quella di fine devono essere diverse';

  @override
  String get clientUpdatesAdminOnly =>
      'Solo gli amministratori del tenant possono modificare le impostazioni degli aggiornamenti client.';

  @override
  String get clientUpdatesSaved => 'Impostazioni degli aggiornamenti client salvate';

  @override
  String get matchCountries => 'Paesi';

  @override
  String get matchCountriesHint => 'IT, US, DE';

  @override
  String matchCountriesInvalid(String code) {
    return 'Codice paese non valido \"$code\" (usa codici ISO a due lettere, es. IT, US)';
  }

  @override
  String get matchCountriesTooMany => 'Al massimo 300 paesi per regola';

  @override
  String get matchAsns => 'ASN';

  @override
  String get matchAsnsHint => '13335, 15169';

  @override
  String get matchAsnsInvalid => 'Inserisci numeri ASN separati da virgola (da 1 a 4294967295)';

  @override
  String get matchAsnsTooMany => 'Al massimo 1000 ASN per regola';

  @override
  String get matchGeoAttribution => 'IP geolocation by DB-IP. Le condizioni su paesi e ASN sono applicate dall\'Edge.';

  @override
  String get egressTitle => 'Indirizzi di uscita';

  @override
  String get egressHelp =>
      'Indirizzi IP sorgente dedicati per il traffico Internet di questo tenant. Aggiungi gli indirizzi di ogni Edge alle allowlist dei servizi SaaS affinché l\'accesso resti attivo in caso di failover.';

  @override
  String get egressShared => 'Indirizzo condiviso';

  @override
  String get egressEmpty => 'Nessun Edge disponibile per questo tenant.';

  @override
  String get ssoTabOidc => 'OIDC';

  @override
  String get ssoTabSaml => 'SAML';

  @override
  String get ssoConflictRemoveOidc => 'Rimuovi prima la configurazione OIDC';

  @override
  String get ssoConflictRemoveSaml => 'Rimuovi prima la configurazione SAML';

  @override
  String get samlSpSection => 'Service Provider (da inserire nell\'IdP)';

  @override
  String get samlSpHelp =>
      'Configura questi valori nel tuo identity provider SAML 2.0 oppure importa direttamente l\'URL dei metadati.';

  @override
  String get samlEntityId => 'Entity ID';

  @override
  String get samlAcsUrl => 'URL ACS';

  @override
  String get samlMetadataUrl => 'URL metadati';

  @override
  String get samlDownloadMetadata => 'Scarica metadati';

  @override
  String get samlIdpEntityId => 'Entity ID IdP';

  @override
  String get samlIdpSection => 'Identity Provider';

  @override
  String get samlMetadataSourceUrl => 'URL dei metadati';

  @override
  String get samlMetadataSourceXml => 'Incolla XML dei metadati';

  @override
  String get samlIdpMetadataUrl => 'URL metadati IdP';

  @override
  String get samlIdpMetadataUrlHint => 'https://idp.example.com/metadata.xml';

  @override
  String get samlIdpMetadataXml => 'XML metadati IdP';

  @override
  String get samlIdpMetadataXmlHint => '<EntityDescriptor ...>';

  @override
  String get samlGroupAttribute => 'Attributo gruppi';

  @override
  String get samlGroupAttributeHint => 'groups';

  @override
  String get samlErrorMetadataUrl => 'L\'URL dei metadati deve iniziare con https://';

  @override
  String get samlErrorMetadataXml => 'Incolla l\'XML dei metadati dell\'IdP';

  @override
  String get samlErrorGroupAttribute => 'L\'attributo gruppi è obbligatorio';

  @override
  String get samlTest => 'Prova';

  @override
  String get samlTestOk => 'I metadati sono validi';

  @override
  String get samlTestSsoUrl => 'Indirizzo di accesso';

  @override
  String samlTestCert(String subject, String date) {
    return 'Certificato $subject, valido fino al $date';
  }

  @override
  String samlTestCertExpired(String subject, String date) {
    return 'Certificato $subject scaduto il $date';
  }

  @override
  String get samlTestNote =>
      'Non è stato salvato nulla. Per verificare tutto l\'accesso, salva e accedi da una finestra privata.';

  @override
  String get samlSaved => 'Configurazione SAML salvata';

  @override
  String get samlDeleted => 'Configurazione SAML rimossa';

  @override
  String get samlDeleteConfirmTitle => 'Rimuovere la configurazione SAML?';

  @override
  String get samlDeleteConfirmBody => 'Gli utenti non potranno più accedere o registrare dispositivi tramite SAML.';

  @override
  String get ruleAuthMaxAge => 'Richiedi accesso entro';

  @override
  String get ruleAuthMaxAgeHint => 'Opzionale (min 5 min)';

  @override
  String get ruleAuthMaxAgeHelp =>
      'Lascia vuoto per non richiedere un accesso recente; minimo 5 minuti, massimo 30 giorni.';

  @override
  String get ruleAuthMaxAgeUnit => 'Unità';

  @override
  String get unitMinutes => 'Minuti';

  @override
  String get unitHours => 'Ore';

  @override
  String get ruleAuthMaxAgeInvalid => 'Inserisci un valore tra 5 minuti e 30 giorni';

  @override
  String ruleAuthMaxAgeChipMinutes(int n) {
    return 'Accesso ≤ ${n}m';
  }

  @override
  String ruleAuthMaxAgeChipHours(int n) {
    return 'Accesso ≤ ${n}h';
  }

  @override
  String get navSites => 'Siti';

  @override
  String get sitesSubtitle => 'Sedi periferiche e relativi Branch Connector in modalità active/standby.';

  @override
  String get sitesEmpty => 'Nessun sito configurato.';

  @override
  String get sitesAdd => 'Aggiungi sito';

  @override
  String get siteNew => 'Nuovo sito';

  @override
  String get siteEdit => 'Modifica sito';

  @override
  String get siteFieldMode => 'Modalità';

  @override
  String get siteModeNat => 'NAT';

  @override
  String get siteModeRouted => 'Routed';

  @override
  String get siteFieldSubnets => 'Sottoreti';

  @override
  String get siteSubnetsHint => '10.40.0.0/24, 10.41.0.0/24';

  @override
  String get siteSubnetsHelp => 'CIDR IPv4 o IPv6 separati da virgola dietro questo sito (da 1 a 32).';

  @override
  String get siteSubnetsTooMany => 'Al massimo 32 sottoreti per sito';

  @override
  String get siteErrorName => 'Il nome deve avere da 1 a 64 caratteri';

  @override
  String get siteFieldConnectors => 'Connettori';

  @override
  String get siteConnectorsHelp => 'Seleziona fino a 2 dispositivi registrati come Branch Connector di questo sito.';

  @override
  String get siteNoConnectors => 'Nessun connettore assegnato.';

  @override
  String get siteNoDevices => 'Nessun dispositivo registrato disponibile in questo tenant.';

  @override
  String get siteColConnector => 'Connettore';

  @override
  String get siteColEdge => 'Edge';

  @override
  String get siteColVersion => 'Versione';

  @override
  String get siteRoleActive => 'Attivo';

  @override
  String get siteRoleStandby => 'Standby';

  @override
  String get siteSaved => 'Sito salvato';

  @override
  String get siteDeleted => 'Sito eliminato';

  @override
  String siteDeleteConfirmTitle(String name) {
    return 'Eliminare $name?';
  }

  @override
  String get siteDeleteConfirmBody =>
      'I connettori restano registrati come dispositivi. In modalità routed le rotte del sito vengono rimosse. L\'operazione non può essere annullata.';

  @override
  String get matchSrcCidrs => 'Sottoreti sorgente';

  @override
  String get matchSrcCidrsHint => '10.40.0.0/24, 10.40.0.10/32';

  @override
  String get matchSrcCidrsHelp =>
      'CIDR separati da virgola. Applicato solo sull\'Edge (siti routed e Workload Gateway).';

  @override
  String get policyIps => 'Prevenzione delle intrusioni';

  @override
  String get policyIpsHelp => 'Ispeziona il traffico inoltrato del tunnel con Suricata sull\'Edge.';

  @override
  String get ipsModeOff => 'Disattiva';

  @override
  String get ipsModeDetect => 'Rileva';

  @override
  String get ipsModePrevent => 'Blocca';

  @override
  String get ipsModeOffDesc => 'Disattiva: il traffico del tunnel non viene inviato a Suricata.';

  @override
  String get ipsModeDetectDesc =>
      'Rileva: ispeziona i pacchetti inoltrati con Suricata e registra gli avvisi senza bloccare. È l\'impostazione predefinita.';

  @override
  String get ipsModePreventDesc =>
      'Blocca: ispeziona i pacchetti inoltrati in linea e scarta il traffico corrispondente alle regole di blocco.';

  @override
  String get ipsAdminOnly =>
      'Solo gli amministratori del tenant possono modificare la modalità di prevenzione delle intrusioni.';

  @override
  String get flowsIpsAlerts => 'Avvisi IPS';

  @override
  String get ipsSeverityHigh => 'Alta';

  @override
  String get ipsSeverityMedium => 'Media';

  @override
  String get ipsSeverityLow => 'Bassa';

  @override
  String ipsSeverityLevel(int level) {
    return 'Gravità $level';
  }

  @override
  String get edgeIpsUp => 'Attivo';

  @override
  String get edgeIpsDown => 'Non attivo';

  @override
  String get siteMapLabel => 'Mappato su (opzionale)';

  @override
  String get siteMapHelp =>
      'Usalo quando un\'altra sede ha la stessa subnet LAN: la rete raggiunge questa subnet sugli indirizzi mappati.';

  @override
  String get siteMapInvalid => 'Inserisci una subnet con la stessa lunghezza di prefisso';

  @override
  String actionTheme(String mode) {
    return 'Tema: $mode';
  }

  @override
  String get themeSystem => 'Sistema';

  @override
  String get themeLight => 'Chiaro';

  @override
  String get themeDark => 'Scuro';

  @override
  String get policyLocalNetworks => 'Reti locali';

  @override
  String get policyLocalNetworksHelp =>
      'I dispositivi raggiungono queste reti direttamente, fuori dal tunnel: stampanti, condivisioni file, router domestico. I siti aziendali restano nel tunnel anche dentro questi intervalli.';

  @override
  String get policyLocalNetworksEnforceFullTunnel => 'Forza tunnel completo';

  @override
  String get policyLocalNetworksEnforceFullTunnelHelp =>
      'Invia tutto nel tunnel, reti locali comprese. I dispositivi non possono raggiungere stampanti, condivisioni file o altri host sulla propria rete.';

  @override
  String get policyLocalNetworksDefaultList => 'Elenco predefinito';

  @override
  String get policyLocalNetworksInputLabel => 'Rete CIDR';

  @override
  String get policyLocalNetworksRestoreDefaults => 'Ripristina predefiniti';

  @override
  String get policyLocalNetworksPublicWarning =>
      'Il traffico verso reti pubbliche in questo elenco esce senza protezione.';

  @override
  String get policyLocalNames => 'Nomi locali';

  @override
  String get policyLocalNamesHelp =>
      'I nomi sotto questi suffissi si risolvono tramite la rete del dispositivo mentre è connesso, quindi nas.lan o printer.home funzionano. Il router della rete vede queste richieste, che non vengono filtrate. Android non supporta i nomi locali.';

  @override
  String get policyLocalNamesDefaultList => 'Suffissi predefiniti';

  @override
  String get policyLocalNamesNone => 'Disattivati: ogni nome si risolve nel tunnel.';

  @override
  String get policyLocalNamesInputLabel => 'Suffisso DNS';

  @override
  String get policyLocalNamesTurnOff => 'Disattiva';

  @override
  String get policyLocalNamesMdns => 'Risolvi i nomi .local (mDNS)';

  @override
  String get policyLocalNamesMdnsHelp =>
      'Permette ai dispositivi di trovare stampanti e altri host che si annunciano sulla rete locale.';

  @override
  String get webReadOnly => 'Navigazione in sola lettura';

  @override
  String get webActionReadOnly => 'Sola lettura';

  @override
  String get webReadOnlyHelp =>
      'I siti in sola lettura si possono leggere ma non si può inviare nulla: solo GET, HEAD e OPTIONS, niente form, login, upload, WebSocket o download di file. Le pagine girano comunque sul dispositivo: non è browser isolation. Si imposta per sito con l\'azione \"readonly\" in una regola URL, o per categoria qui sotto.';

  @override
  String get webReadOnlyNeedsInspect =>
      'La navigazione in sola lettura richiede l\'ispezione TLS. Attiva l\'ispezione, altrimenti la policy verrà rifiutata.';

  @override
  String get webReadOnlyCategories => 'Categorie in sola lettura';

  @override
  String get webReadOnlyCategoriesHelp =>
      'Nomi delle categorie dalla pagina Categorie, uno per riga. Una categoria bloccata resta bloccata, e una regola URL per un host decide prima della sua categoria.';

  @override
  String get webReadOnlyFailOpen => 'Lascia passare i siti non ispezionabili';

  @override
  String get webReadOnlyFailOpenHelp =>
      'Spento (predefinito): un sito il cui esito richiede l\'ispezione (sola lettura o isolamento) viene bloccato quando l\'Edge non può ispezionarlo. Acceso: passa senza restrizioni e viene registrato.';

  @override
  String get navIsolationNodes => 'Nodi di isolamento';

  @override
  String get isoNodesCreate => 'Nuovo nodo di isolamento';

  @override
  String get isoNodesCreateHelp =>
      'Scegli gli Edge a cui il nodo si collega. Il nodo esegue sessioni Chromium usa e getta per l\'esito isolate (ADR-0059).';

  @override
  String get isoNodesFieldEdges => 'Edge';

  @override
  String get isoNodesFieldEdgesHelp => 'ID degli Edge, separati da virgole.';

  @override
  String isoNodesCreated(String name) {
    return 'Nodo di isolamento $name creato';
  }

  @override
  String get isoNodesKeyHelp =>
      'Chiave monouso. Passala a opensase-isolation-node con -provisioning-key-file (o OPENSASE_ISOLATION_KEY) al primo avvio.';

  @override
  String get isoNodesEdgesConnected => 'Edge collegati';

  @override
  String get isoNodesSessions => 'Sessioni';

  @override
  String get isoNodesVersions => 'Versioni';

  @override
  String get isoNodesNotEnrolled => 'Non registrato';

  @override
  String get isoNodesChromiumOld => 'Immagine Chromium più vecchia di 21 giorni: ricostruiscila';

  @override
  String isoNodesEdgeUncovered(String edge) {
    return 'L\'Edge $edge non ha nessun nodo di isolamento collegato: i suoi tenant ricevono un blocco per i siti isolati.';
  }

  @override
  String get isoNodesEmpty => 'Nessun nodo di isolamento. Senza un nodo l\'esito isolate non si può usare.';

  @override
  String get revokeConfirmIsolationNode =>
      'Il certificato del nodo smette di funzionare e le sue sessioni aperte terminano. Un nuovo nodo richiede una nuova chiave di provisioning.';

  @override
  String get webActionIsolate => 'Isolato';

  @override
  String get webIsolation => 'Browser isolation';

  @override
  String get webIsolationHelp =>
      'I siti isolati si aprono in un browser remoto usa e getta: l\'utente vede un video della pagina e il codice del sito non gira mai sul dispositivo. Download, upload e appunti sono disattivati. Si imposta per sito con l\'azione \"isolate\" in una regola URL, o per categoria qui sotto.';

  @override
  String get webIsolateUnavailable => 'Nessun nodo di isolamento disponibile';

  @override
  String get webIsolateNeedsInspect => 'Attiva prima l\'ispezione TLS';

  @override
  String get webIsolateCategories => 'Categorie isolate';

  @override
  String get webIsolateCategoriesHelp =>
      'Nomi delle categorie dalla pagina Categorie, uno per riga. Una categoria bloccata resta bloccata, e una regola URL per un host decide prima della sua categoria.';

  @override
  String webIsolateOldClients(int count) {
    return '$count dispositivi usano un client troppo vecchio per l\'isolamento: ricevono un blocco';
  }

  @override
  String webIsolateSessions(int count) {
    return 'Sessioni aperte: $count';
  }

  @override
  String get policyTabForwarding => 'Inoltro';

  @override
  String get forwardingTitle => 'Regole di inoltro';

  @override
  String get forwardingHelp =>
      'Scegli da dove escono dalla rete i flussi consentiti verso destinazioni pubbliche. Valutate per priorità crescente; la prima corrispondenza vince.';

  @override
  String get forwardingEmpty => 'Nessuna regola di inoltro. Senza regole ogni flusso esce dall\'Edge.';

  @override
  String get forwardingNew => 'Nuova regola di inoltro';

  @override
  String get forwardingEdit => 'Modifica regola di inoltro';

  @override
  String get forwardingConditions => 'Condizioni';

  @override
  String get forwardingExit => 'Uscita';

  @override
  String get forwardingExitEdge => 'Edge';

  @override
  String get forwardingExitConnector => 'Connettore';

  @override
  String get forwardingExitSite => 'Sito';

  @override
  String get forwardingFallback => 'Fallback';

  @override
  String get forwardingFallbackBlock => 'Blocca il traffico';

  @override
  String get forwardingFallbackEdge => 'Esci dall\'Edge';

  @override
  String get forwardingFallbackHelp => 'Usato quando nessun connettore del gruppo è connesso.';

  @override
  String get forwardingConnectorGroup => 'Gruppo connettori';

  @override
  String get forwardingNoConnectors => 'Nessun gruppo di connettori attivo trovato per questo tenant.';

  @override
  String get forwardingConnectorNeedsDomain => 'È richiesto almeno un dominio per l\'uscita tramite Connettore.';

  @override
  String get forwardingUsers => 'Utenti';

  @override
  String get forwardingUsersHelp => 'ID utente o email, uno per riga; vuoto = tutti gli utenti';

  @override
  String get forwardingGroups => 'Gruppi';

  @override
  String get forwardingGroupsHelp => 'Gruppi dell\'identity provider, uno per riga; vuoto = tutti i gruppi';

  @override
  String get forwardingDuplicateId => 'ID regola duplicato';

  @override
  String get siteFieldEgress => 'Uscita internet per le regole di inoltro';

  @override
  String get siteEgressHelp =>
      'Le regole di inoltro possono inviare il traffico verso indirizzi pubblici sulla linea internet di questo sito. Il connettore richiede la versione 1.1.0 o successiva.';

  @override
  String get siteEgressChip => 'Uscita internet';

  @override
  String get forwardingNoEgressSites =>
      'Nessun sito consente l\'uscita internet. Attiva prima \"Uscita internet per le regole di inoltro\" in un sito.';

  @override
  String get flowsExit => 'Uscita';

  @override
  String get policyTestDstIpHelp =>
      'Facoltativo con un dominio. Senza IP, le regole per indirizzo, paese o ASN non vengono considerate.';

  @override
  String get policyTestIpOrDomainRequired => 'Inserisci un indirizzo IP o un dominio';

  @override
  String get policyTestResultExit => 'Uscita';

  @override
  String get policyTestResultForwardRule => 'Regola di inoltro';

  @override
  String get policyTestExitUnavailableEdge => 'Questa uscita non è disponibile ora: il flusso uscirebbe dall\'Edge.';

  @override
  String get policyTestExitUnavailableBlock => 'Questa uscita non è disponibile ora: il flusso verrebbe bloccato.';

  @override
  String get forwardingTestDestination => 'Prova una destinazione';

  @override
  String get forwardingTestSaveFirst => 'Salva prima la policy: la prova usa la policy salvata.';

  @override
  String get loginLocalTitle => 'Account locale';

  @override
  String get loginLocalFailed => 'Accesso non riuscito. Controlla email, password e codice.';

  @override
  String get localFieldPassword => 'Password';

  @override
  String get localFieldRepeatPassword => 'Ripeti password';

  @override
  String get localFieldCode => 'Codice a 6 cifre';

  @override
  String get localSetupTitle => 'Configura il tuo account';

  @override
  String get localSetupScanHelp =>
      'Scansiona questo codice QR con la tua app di autenticazione, oppure inserisci manualmente la chiave segreta.';

  @override
  String get localSetupManualSecret => 'Chiave per inserimento manuale';

  @override
  String get localSetupSubmit => 'Completa configurazione';

  @override
  String get localSetupPasswordLength => 'La password deve avere da 12 a 128 caratteri';

  @override
  String get localSetupPasswordMismatch => 'Le password non corrispondono';

  @override
  String get localSetupCodeInvalid => 'Inserisci il codice a 6 cifre della tua app di autenticazione';

  @override
  String get localSetupDone =>
      'Il tuo account è pronto. Accedi al portale oppure registra il tuo dispositivo dall\'app OpenSASE.';

  @override
  String get localSetupInvalid =>
      'Questo link di configurazione non è più valido. Chiedine uno nuovo al tuo amministratore.';

  @override
  String get localAccountsTitle => 'Account locali';

  @override
  String get localAccountsEmpty => 'Ancora nessun account locale.';

  @override
  String get localUserAdd => 'Aggiungi account locale';

  @override
  String get localUserEdit => 'Modifica account locale';

  @override
  String get localUserColRole => 'Ruolo portale';

  @override
  String get localUserColDevices => 'Dispositivi';

  @override
  String get localUserColNetworks => 'Reti';

  @override
  String get localUserColCountries => 'Paesi';

  @override
  String get localUserRoleNone => 'Nessun accesso al portale';

  @override
  String get localUserRoleViewer => 'Lettore';

  @override
  String get localUserRolePolicyEditor => 'Editor policy';

  @override
  String get localUserRoleAdmin => 'Amministratore';

  @override
  String get localUserDevicesChip => 'Dispositivi';

  @override
  String get localUserCanEnrolDevices => 'Può registrare dispositivi';

  @override
  String get localUserStateSetupPending => 'Configurazione in attesa';

  @override
  String get localUserStateActive => 'Attivo';

  @override
  String get localUserStateLocked => 'Bloccato';

  @override
  String get localUserStateDisabled => 'Disabilitato';

  @override
  String get localUserAny => 'Qualsiasi';

  @override
  String get localUserNetworksHint => '10.0.0.0/8, 2001:db8::/32';

  @override
  String get localUserNetworksHelp => 'CIDR separati da virgola o a capo. Lascia vuoto per consentire qualsiasi rete.';

  @override
  String get localUserCountriesHelp =>
      'Codici paese ISO a due lettere separati da virgola (es. IT, DE). Lascia vuoto per consentire qualsiasi paese.';

  @override
  String get localUserCountriesGeoWarning =>
      'I limiti per paese richiedono i dati di geolocalizzazione sul Control Plane; senza di essi questo utente non può accedere al portale.';

  @override
  String get localUserDisable => 'Disabilita';

  @override
  String get localUserEnable => 'Abilita';

  @override
  String get localUserSignOut => 'Disconnetti ovunque';

  @override
  String localUserSignOutTitle(String email) {
    return 'Disconnettere $email ovunque?';
  }

  @override
  String get localUserSignOutBody =>
      'Questa operazione chiude tutte le sessioni dell\'utente nel portale. Password, autenticatore e dispositivi registrati restano.';

  @override
  String localUserSignedOut(String email) {
    return '$email è stato disconnesso dal portale.';
  }

  @override
  String get localUserReset => 'Reimposta';

  @override
  String localUserResetTitle(String email) {
    return 'Reimpostare $email?';
  }

  @override
  String get localUserResetBody =>
      'Questa operazione disconnette l\'utente da tutte le sessioni e cancella password e autenticatore. Dovrà impostare una nuova password e un nuovo autenticatore con il nuovo link di configurazione.';

  @override
  String localUserDeleteTitle(String email) {
    return 'Eliminare l\'account locale $email?';
  }

  @override
  String get localUserDeleteBody =>
      'Questa operazione rimuove l\'account locale e disconnette l\'utente. La voce utente nella directory rimane.';

  @override
  String localUserSetupLinkTitle(String email) {
    return 'Link di configurazione per $email';
  }

  @override
  String get localUserSetupLinkHelp => 'Invia questo link all\'utente. Funziona una sola volta e scade tra 72 ore.';

  @override
  String get actionSearch => 'Cerca';

  @override
  String get actionClear => 'Svuota';

  @override
  String get actionShowSecret => 'Mostra';

  @override
  String get actionHideSecret => 'Nascondi';

  @override
  String tablePageRange(int from, int to, int total) {
    return '$from-$to di $total';
  }

  @override
  String get tablePrevPage => 'Pagina precedente';

  @override
  String get tableNextPage => 'Pagina successiva';

  @override
  String get emptyNoMatches => 'Nessun elemento corrispondente';

  @override
  String localUserDisableTitle(String email) {
    return 'Disabilitare $email?';
  }

  @override
  String get localUserDisableBody =>
      'Questa operazione disconnette l\'utente da tutte le sessioni e blocca gli accessi e la registrazione dei dispositivi finché l\'account non viene riabilitato.';

  @override
  String get discardChangesTitle => 'Annullare le modifiche non salvate?';

  @override
  String get discardChangesBody => 'Il ricaricamento dal server annullerà le modifiche non salvate.';

  @override
  String get fieldVersion => 'Versione';

  @override
  String get fieldUpdate => 'Aggiornamento';

  @override
  String deviceUpdateInstallsBy(String when) {
    return 'Si installa entro $when';
  }

  @override
  String get deviceUpdateWaitingForUser => 'In attesa dell\'utente';

  @override
  String get deviceUpdateUpdating => 'Aggiornamento in corso…';

  @override
  String get deviceUpdateFailed => 'Non riuscito';

  @override
  String deviceUpdateFailedWithError(String error) {
    return 'Non riuscito: $error';
  }

  @override
  String get deviceUpdateRequested => 'Richiesto';

  @override
  String get deviceUpdateByHand => 'Aggiorna a mano';

  @override
  String get deviceUpdateUpToDate => 'Aggiornato';

  @override
  String get deviceUpdateUnknown => 'Sconosciuto';

  @override
  String get deviceUpdateAvailable => 'Aggiornamento disponibile';

  @override
  String deviceUpdatesUpdateSelected(int count) {
    return 'Aggiorna selezionati ($count)';
  }

  @override
  String get deviceUpdatesSelectAllShown => 'Seleziona tutti i filtrati';

  @override
  String get deviceUpdatesClearSelection => 'Deseleziona';

  @override
  String get deviceUpdatesFilterNotUpToDate => 'Non aggiornati';

  @override
  String get deviceUpdateDialogTitle => 'Richiedi aggiornamento client';

  @override
  String get deviceUpdateDialogVersion => 'Versione';

  @override
  String deviceUpdateDialogVersionHelp(String version) {
    return 'Lascia vuoto per usare $version.';
  }

  @override
  String get deviceUpdateDialogVersionHelpEmpty => 'Lascia vuoto per usare la versione effettiva del tenant.';

  @override
  String deviceUpdateDialogDeviceCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count dispositivi selezionati.',
      one: '1 dispositivo selezionato.',
    );
    return '$_temp0';
  }

  @override
  String deviceUpdateDialogByHandCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count dispositivi vanno aggiornati a mano.',
      one: '1 dispositivo va aggiornato a mano.',
    );
    return '$_temp0';
  }

  @override
  String get deviceUpdateDialogUserImpact =>
      'Gli utenti Windows e Linux possono aspettare fino a 24 ore. Poi l\'aggiornamento si installa da solo e la connessione cade per pochi secondi. Gli utenti Android devono toccare Aggiorna ora.';

  @override
  String get deviceUpdateDialogConfirm => 'Aggiorna';

  @override
  String deviceUpdatesResult(int requested, int upToDate) {
    return 'Aggiornamento richiesto: $requested. Già aggiornati: $upToDate.';
  }

  @override
  String get deviceUpdateCancel => 'Annulla aggiornamento';

  @override
  String deviceUpdateCancelTitle(String name) {
    return 'Annullare l\'aggiornamento per $name?';
  }

  @override
  String get deviceUpdateCancelBody =>
      'La richiesta di aggiornamento aperta verrà annullata. Un\'installazione già avviata continua.';

  @override
  String get deviceUpdateCancelled => 'Richiesta di aggiornamento annullata';

  @override
  String get postureMinClientVersionWarning =>
      'I dispositivi sotto la versione minima possono raggiungere solo i domini di correzione. Aggiungi gli host dell\'aggiornamento: github.com, *.githubusercontent.com e *.sigstore.dev, oppure il tuo mirror e *.sigstore.dev.';

  @override
  String get policyHistoryButton => 'Cronologia';

  @override
  String get policySaveWithNote => 'Salva con una nota';

  @override
  String get policyHistoryTitle => 'Cronologia policy';

  @override
  String get policyHistoryNoteLabel => 'Nota (facoltativa)';

  @override
  String policyHistoryVersion(int version) {
    return 'Versione $version';
  }

  @override
  String get policyHistoryUnknownAuthor => 'Autore sconosciuto';

  @override
  String policyHistoryRestoredFrom(int version) {
    return 'Ripristinata dalla versione $version';
  }

  @override
  String get policyHistoryBaseline => 'In vigore all\'inizio della cronologia';

  @override
  String get policyHistoryInForce => 'In vigore';

  @override
  String get policyHistoryErased => 'Contenuto rimosso con un utente citato';

  @override
  String get policyHistoryLoadMore => 'Carica altri';

  @override
  String get policyHistoryRetry => 'Riprova';

  @override
  String get policyHistoryEmpty => 'Nessuna versione della policy registrata.';

  @override
  String get policyHistorySelectVersion => 'Seleziona una versione per vedere cosa è cambiato.';

  @override
  String get policyHistoryAllVersions => 'Tutte le versioni';

  @override
  String get policyHistoryCompareWith => 'Confronta con';

  @override
  String get policyHistoryComparePrevious => 'Versione precedente';

  @override
  String get policyHistoryCompareCurrent => 'Versione in vigore';

  @override
  String get policyHistoryNoPrevious =>
      'Questa è la versione più vecchia conservata. Non c\'è una versione precedente con cui confrontarla.';

  @override
  String policyHistoryComparing(int from, int to) {
    return 'Dalla versione $from alla versione $to';
  }

  @override
  String get policyHistoryRestore => 'Ripristina';

  @override
  String policyRestoreTitle(int version) {
    return 'Ripristina versione $version';
  }

  @override
  String get policyRestoreWarning => 'Queste impostazioni cambiano su tutti i dispositivi appena ripristini:';

  @override
  String get policyRestoreConflict => 'La policy è cambiata nel frattempo. Controlla di nuovo le modifiche.';

  @override
  String policyRestoreInvalid(String error) {
    return 'Questa versione non è più valida: $error';
  }

  @override
  String get policyHistoryNotKept => 'Questa versione non è più conservata.';

  @override
  String policyRestoreSuccess(int from, int to) {
    return 'Versione $from ripristinata come versione $to';
  }

  @override
  String get policyDiffAdded => 'Aggiunto';

  @override
  String get policyDiffRemoved => 'Rimosso';

  @override
  String get policyDiffChanged => 'Modificato';

  @override
  String get policyDiffReordered => 'Ordine modificato';

  @override
  String get policyDiffOn => 'attivo';

  @override
  String get policyDiffOff => 'spento';

  @override
  String get policyDiffNotSet => 'non impostato';

  @override
  String get policyDiffShowJson => 'Mostra JSON';

  @override
  String get policyDiffHideJson => 'Nascondi JSON';

  @override
  String policyDiffShowMore(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Mostra altri $count',
      one: 'Mostra 1 altro',
    );
    return '$_temp0';
  }

  @override
  String policyDiffAndMore(int count) {
    return 'e altri $count';
  }

  @override
  String get policyDiffHiddenChanged => 'Il valore è cambiato (nascosto)';

  @override
  String get policyDiffHiddenValue => '(valore nascosto)';

  @override
  String policyDiffOmitted(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Altre $count modifiche non sono mostrate',
      one: '1 altra modifica non è mostrata',
    );
    return '$_temp0';
  }

  @override
  String get policyDiffNoDifferences => 'Nessuna differenza';

  @override
  String get policySectionDisableKillSwitch => 'Disattiva kill switch';

  @override
  String get policySectionSaasBlockApps => 'App bloccate';

  @override
  String get policySectionSaasBlockCategories => 'Categorie bloccate';

  @override
  String get policySectionSaasAllowApps => 'App consentite';

  @override
  String get policySectionWebCategoryRules => 'Regole per categoria';

  @override
  String get policySectionWebMcp => 'MCP';

  @override
  String get policySectionMesh => 'Mesh';

  @override
  String get policySectionMeshRules => 'Regole mesh';

  @override
  String get policySectionMeshDirectLinks => 'Collegamenti diretti';

  @override
  String get policySaveWithOptions => 'Salva con opzioni';

  @override
  String get policyConfirmSwitchTitle => 'Annulla se non confermo entro 10 minuti';

  @override
  String get policyConfirmSwitchSubtitle => 'Se la modifica blocca l\'accesso, la policy precedente torna da sola.';

  @override
  String policyPendingCountdown(int version, String time) {
    return 'La versione $version viene annullata tra $time se non viene confermata';
  }

  @override
  String policyPendingCountdownSemantic(int version) {
    return 'La versione $version attende conferma';
  }

  @override
  String policyPendingUndoing(int version) {
    return 'La versione $version sta per essere annullata';
  }

  @override
  String get policyPendingConfirm => 'Conferma';

  @override
  String get policyPendingRevert => 'Annulla subito';

  @override
  String policyPendingConfirmed(int version) {
    return 'Versione $version confermata';
  }

  @override
  String policyPendingUndone(int version) {
    return 'Versione $version annullata';
  }

  @override
  String get policyPendingAlreadySettled => 'Questa modifica è già stata confermata o annullata';

  @override
  String policyPendingWasUndone(int version) {
    return 'La versione $version è stata annullata';
  }

  @override
  String get policyPendingSaveDisabled => 'Prima conferma o annulla la modifica in attesa';

  @override
  String policyHistoryRevertedTo(int version) {
    return 'Annullata, di nuovo la versione $version';
  }
}
