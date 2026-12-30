const invoke = window.__TAURI__?.core?.invoke;

let lang = 'tr';
let selectedAvMode = 'quick';
let lastScan = null;
let lastAvReport = null;
let lastCustomReport = null;
let lastHookInstalled = false;
let pendingAppUpdate = null;
let pauseStatus = null;
let pauseTicker = null;
let currentSettings = {
  auto_scan_on_install: true,
  auto_scan_background: false,
  auto_scan_interval_hours: 24,
  realtime_watch_enabled: false,
  start_in_tray_on_boot: true,
  minimize_to_tray_on_close: true,
  auto_check_app_updates: true,
  auto_update_signatures: true,
  official_pkg_fp_shield: true,
  notifications_enabled: true,
  typosquatting_protection: true,
  yara_enabled: true,
  clamav_enabled: true,
  proc_scan_enabled: true,
  sandbox_builds: false,
  threat_intel_enabled: true,
  block_threshold: 'high',
  language: 'tr',
  trusted_packages: [],
  trusted_files: [],
  excluded_paths: ['/proc', '/sys', '/dev', '/run']
};

const I18N = {
  tr: {
    tagline: 'Antivirüs & Güvenlik',
    navHome: 'Genel Bakış',
    navAv: 'Virüs Taraması',
    navScan: 'AUR Kontrolü',
    navUpdates: 'Güncelleme Kalkanı',
    navVault: 'Karantina & Geçmiş',
    navSettings: 'Koruma Ayarları',
    protectedTitle: 'Koruma Aktif',
    unprotectedTitle: 'Kısmi Koruma',
    pausedTitle: 'Koruma Duraklatıldı',
    pausedBadge: 'DURAKLATILDI',
    pauseProtectionBtn: 'Korumayı Duraklat',
    resumeProtectionBtn: 'Korumayı Sürdür',
    pausedHeroTitle: 'Koruma geçici olarak duraklatıldı',
    pausedHeroDesc: 'Kurulum kalkanı, gerçek zamanlı izleme ve otomatik tarama askıya alındı. Korumayı yeniden başlatmak için “Korumayı Sürdür” düğmesine basın.',
    pauseDialogTitle: 'Korumayı Duraklat',
    pauseDialogDesc: 'Koruma seçtiğiniz süre boyunca duraklatılır; kurulum kalkanı engelleme yapmaz, gerçek zamanlı izleme ve otomatik tarama çalışmaz. Dilediğiniz an “Korumayı Sürdür” ile geri açabilirsiniz.',
    pause15: '15 dakika',
    pause60: '1 saat',
    pause1440: '24 saat',
    pauseUntilReboot: 'Bilgisayar açılana kadar',
    pauseUntilResume: 'Ben açana kadar',
    pauseCancelBtn: 'Vazgeç',
    pauseResumedMsg: 'Koruma yeniden aktif.',
    updateBadge: 'GÜNCELLEME',
    checkUpdateBtn: 'Denetle',
    homeUpdateDesc: 'AurShield sürümünü GitHub ve AUR üzerinden denetleyin.',
    homeTitle: 'Güvenlik Özeti',
    homeSubtitle: 'Arch Linux ve tüm Arch tabanlı dağıtımlar için tam kapsamlı antivirüs ve AUR güvenlik kalkanı.',
    heroProtected: 'Bilgisayarınız AurShield ile Korunuyor',
    heroProtectedDesc: 'Tek tıkla hızlı sistem taraması başlatın, kurulu uygulamaları denetleyin veya yeni bir AUR uygulamasını kurmadan önce kontrol edin.',
    ctaQuickAv: 'Hızlı Virüs Taraması',
    ctaScanApp: 'AUR Uygulaması Tara',
    checkNow: 'Güvenli mi?',
    kpiProtection: 'Kurulum Kalkanı',
    kpiProtectionNote: 'Zararlı kurulumları durdurur',
    kpiAutoScan: 'Otomatik Tarama',
    kpiAutoScanNote: 'Ayarlardan açılabilir',
    kpiQuarantine: 'Karantina',
    kpiQuarantineNote: 'İzole edilen tehdit',
    kpiEnv: 'Sistem Ortamı',
    avTitle: 'Virüs & Zararlı Yazılım Taraması',
    avSubtitle: 'Bilgisayarınızdaki kurulu uygulamaları, başlangıç dosyalarını veya seçtiğiniz bir klasörü zararlı yazılımlara karşı tarayın.',
    startSelectedScan: 'Seçili Taramayı Başlat',
    modeQuickTitle: 'Hızlı Sistem Taraması',
    modeQuickDesc: 'Başlangıç betikleri, cron görevleri, rootkit kütüphaneleri, /tmp ve İndirilenler klasörünü saniyeler içinde tarar.',
    modeAppsTitle: 'Kurulu Uygulama Taraması',
    modeAppsDesc: 'Kurulu AUR paket dosyalarını (pacman -Ql / mtree bütünlüğü), 3. parti depoları (Chaotic-AUR), AppImage dosyalarını ve yerel ikilileri denetler.',
    scanCacheBtn: 'Önbellek Taraması',
    protectedStoresTitle: 'Korunan Mağazalar & Topluluk Kaynakları',
    modeManualTitle: 'Manuel Klasör / Dosya Taraması',
    modeManualDesc: 'İndirdiğiniz bir dosyayı, USB belleği veya seçtiğiniz herhangi bir klasörü derinlemesine tarar.',
    modeFullTitle: 'Tam Sistem Taraması',
    modeFullDesc: 'Hızlı tarama + kurulu uygulamalar + /proc bellek ve /opt kapsamlı taraması.',
    manualPathLabel: 'Taranacak Klasör veya Dosya Yolu',
    pickFolderBtn: 'Klasör Seç',
    pickFileBtn: 'Dosya Seç',
    scanNowBtn: 'Şimdi Tara',
    quickFolders: 'Hızlı klasörler:',
    scanningSystem: 'Sistem taranıyor...',
    inProgress: 'Devam ediyor',
    stopScanBtn: 'Taramayı Durdur',
    stoppingScan: 'Durduruluyor...',
    liveFilesLabel: 'Taranan Dosya',
    liveAppsLabel: 'Denetlenen Uygulama',
    liveThreatsLabel: 'Bulunan Tehdit',
    liveElapsedLabel: 'Geçen Süre',
    rescanBtn: 'Tekrar Tara',
    copyReportBtn: 'Raporu Kopyala',
    scanDetailsTitle: 'Tarama Detayları & Taranan Konumlar',
    scanTitle: 'AUR Uygulama Kontrolü',
    scanSubtitle: 'Bir uygulamayı yüklemeden önce güvenli olup olmadığını sade ve anlaşılır biçimde öğrenin.',
    scanAction: 'Tara',
    scanning: 'Taranıyor...',
    popularExamples: 'Hızlı dene:',
    trustWord: 'Güven',
    safeInstallBtn: 'Güvenle Kur',
    blockedInstallBtn: 'Kurulum Engellendi',
    checkLastChange: 'Son Güncelleme Farkına Bak',
    pillarSource: 'İndirme Kaynağı',
    pillarBehavior: 'Zararlı Davranış',
    pillarCommunity: 'Topluluk Güveni',
    pillarIntegrity: 'Dosya Bütünlüğü',
    whyThisResult: 'İnceleme Özeti',
    advancedSourceBtn: 'Gelişmiş: Kurulum Kodunu Gör',
    noScanYet: 'Henüz bir uygulama taranmadı.',
    scanEmptyTitle: 'Tarama için bir AUR uygulaması arayın',
    scanEmptyDesc: 'AurShield uygulamanın indirme kaynağını, PKGBUILD kodunu, topluluk güvenini ve sisteminizde kurulu olup olmadığını sizin yerinize denetler.',
    updatesTitle: 'Güncelleme Kalkanı',
    updatesSubtitle: 'Bekleyen uygulama güncellemelerinde şüpheli kaynak değişikliği veya sonradan eklenen zararlı kod olup olmadığını denetler.',
    scanUpdatesBtn: 'Güncellemeleri Denetle',
    colApp: 'Uygulama',
    colVersion: 'Sürüm',
    colSafety: 'Güvenlik Durumu',
    colTrust: 'Güven Puanı',
    colAction: 'Detay',
    updatesHint: 'Bekleyen AUR güncellemelerini kontrol etmek için "Güncellemeleri Denetle" butonuna tıklayın.',
    diffExplain: 'Önceki sürüm ile yeni sürüm arasındaki güvenlik farkları:',
    showRawDiff: 'Gelişmiş: Satır satır teknik farkı (diff) göster',
    vaultTitle: 'Karantina Kasası & Tarama Geçmişi',
    vaultSubtitle: 'İzole edilen zararlı dosyaları yönetin, geçmiş taramalarınızı inceleyin veya bir dosyanın virüs itibarını sorgulayın.',
    refreshBtn: 'Yenile',
    quarantineSectionTitle: 'Karantinadaki Dosyalar',
    quarantineEmpty: 'Karantina kasası boş — izole edilmiş tehdit yok.',
    historySectionTitle: 'Son Tarama Geçmişi',
    histTime: 'Tarih',
    histTarget: 'Tarama Türü / Hedef',
    histScanned: 'Taranan',
    histResult: 'Sonuç',
    histActions: 'İşlemler',
    clearHistoryBtn: 'Tüm Geçmişi Temizle',
    detailsBtn: 'Detaylar',
    deleteHistoryBtn: 'Sil',
    closeBtn: 'Kapat',
    historyDetailTitle: 'Tarama Detayları',
    scannedLocationsLabel: 'Taranan Konumlar',
    historyFindingsTitle: 'Tespit Edilen Bulgular & Tehditler',
    deleteThisRecordBtn: 'Bu Kaydı Sil',
    rescanThisBtn: 'Bu Taramayı Tekrarla',
    clearHistoryConfirmTitle: 'Tüm Tarama Geçmişi Temizlensin mi?',
    clearHistoryConfirmBody: 'Kayıtlı tüm tarama geçmişi ve rapor kayıtları kalıcı olarak silinecektir. Karantinadaki dosyalarınız bundan etkilenmez.',
    confirmClearHistoryBtn: 'Tüm Geçmişi Temizle',
    historyEmpty: 'Henüz kayıtlı tarama yok.',
    hashCheckTitle: 'Dosya Virüs & İtibar Sorgusu (MalwareBazaar / VirusTotal)',
    hashCheckDesc: 'Dosya internete yüklenmez — yalnızca dijital parmak izi (SHA-256) kontrol edilir.',
    checkFileBtn: 'Dosyayı Kontrol Et',
    advancedScriptSummary: 'Gelişmiş: Manuel kurulum betiği (PKGBUILD / .install) test et',
    runScriptCheck: 'Betiği Tara',
    settingsTitle: 'Koruma & Otomatik Tarama Ayarları',
    settingsSubtitle: "Otomatik arka plan taramasını açıp kapatın ve AurShield'in koruma modüllerini özelleştirin.",
    saveSettingsBtn: 'Ayarları Kaydet ve Uygula',
    setAppUpdate: 'AurShield Uygulama Güncellemeleri (GitHub & AUR)',
    setAppUpdateDesc: 'GitHub Releases ve AUR üzerinden yeni AurShield sürümlerini otomatik kontrol eder; isterseniz tek tıkla manuel de kontrol edebilirsiniz.',
    checkAppUpdateBtn: 'Güncelleme Kontrol Et',
    updateNowBtn: 'Şimdi Güncelle',
    restartAppBtn: 'Uygulamayı Yeniden Başlat',
    setTrayAutostart: 'Bilgisayar Açılışında Arka Planda Gizli Başlat (Sistem Tepsisi)',
    setTrayAutostartDesc: 'Oturum açıldığında AurShield pencere açmadan sağ alttaki sistem tepsisinde otomatik olarak başlar.',
    setMinimizeTray: 'Pencere Kapatılınca Arka Planda Çalışmaya Devam Et',
    setMinimizeTrayDesc: 'Pencereyi kapattığınızda (X) uygulama kapanmaz, sistem tepsisinde gizli olarak çalışmaya devam eder.',
    setRealtimeWatch: 'Gerçek Zamanlı Dosya Koruması (Anlık inotify Kalkanı)',
    setRealtimeWatchDesc: 'İndirilenler, Masaüstü, başlangıç klasörleri ve /tmp, /dev/shm içine yeni düşen her dosyayı anında tarar ve tehdit bulduğunda bildirir.',
    setAutoBg: 'Otomatik Arka Plan Virüs Taraması',
    setAutoBgDesc: 'Bilgisayarınız açıldığında ve seçtiğiniz aralıklarla sisteminizi (systemd zamanlayıcı ile) otomatik tarar.',
    setInterval: 'Otomatik Tarama Sıklığı',
    setIntervalDesc: 'Otomatik tarama açıkken ne sıklıkla çalıştırılsın?',
    setNotify: 'Masaüstü Güvenlik Bildirimleri',
    setNotifyDesc: 'Arka plan taraması veya kurulum kalkanı tehdit yakaladığında anlık KDE/GNOME/Wayland bildirimi gösterir.',
    testNotifyBtn: 'Test Et',
    pkexecInstallBtn: 'Tek Tıkla Kur',
    pkexecRemoveBtn: 'Kaldır',
    whitelistTitle: 'Güvenilen Uygulamalar & Hariç Tutulan Klasörler',
    whitelistDesc: 'Kendi yazdığınız betikler veya güvendiğiniz uygulamalar yanlış alarm veriyorsa buradan istisna ekleyebilirsiniz.',
    trustedPkgsLabel: 'Güvenilen Paketler',
    excludedPathsLabel: 'Taramadan Hariç Tutulan Klasörler',
    trustedFilesLabel: 'Güvenilen Dosyalar (SHA-256 Kilitli)',
    trustedFilesHint: 'Dosya tek 1 bayt bile değişirse SHA-256 bozulur ve tarama otomatik yeniden devreye girer.',
    addBtn: 'Ekle',
    trustAppBtn: 'Bu Uygulamaya Güven',
    setAutoInstall: 'Otomatik Kurulum Kalkanı (Pacman Hook)',
    setAutoInstallDesc: 'pacman, paru, yay, Pamac, Octopi, Bauh ve tüm Arch uygulama mağazası kurulumlarını otomatik korur.',
    setTypo: 'Sahte / Taklit Uygulama Koruması',
    setTypoDesc: 'Popüler programların adını taklit eden zararlı paketleri tespit edip uyarır.',
    setYara: 'YARA Zararlı İmza Motoru',
    setYaraDesc: '24 yerleşik Linux tehdit kuralı + özel (~/.config/aurshield/rules/*.yar) imzaları tarar.',
    setAutoUpdateDb: 'Otomatik Güvenli İmza Güncellemesi (Günde 1 Kez)',
    setAutoUpdateDbDesc: 'Yalnızca doğrulanmış SHA-256 / C2 IP / URLhaus imzalarını ve seçilmiş AurShield YARA kurallarını atomik (bozulmaz) biçimde arka planda yeniler.',
    setFpShield: 'Resmi Paket Yanlış-Alarm Kalkanı (Arch & Dağıtım Depoları)',
    setFpShieldDesc: 'Resmi imzalı Arch Linux ve dağıtım depolarındaki paketlerde (Steam, Proton, derleyiciler vb.) sezgisel yanlış alarmları bastırır; kesin SHA-256 virüs eşleşmelerini asla atlamaz.',
    noAutoDeleteGuarantee: '✓ Güvenlik Garantisi: AurShield hiçbir dosyayı siz onaylamadan asla otomatik silmez veya karantinaya taşımaz; kritik sistem dizinleri (/usr, /etc, /lib, /boot) kilitlidir.',
    setClamav: 'Yerleşik Virüs İmza Veritabanı & ClamAV',
    setClamavDesc: 'Ek yazılım gerekmeden yerleşik SHA-256 / C2 IP / zararlı alan adı imzalarını çevrimdışı tarar (ClamAV kuruluysa ek katman olarak çalışır).',
    updateDbBtn: 'İmzaları Güncelle',
    setProc: 'Canlı Bellek & Çalışan Süreç Taraması (/proc)',
    setProcDesc: "RAM'de çalışan fileless (memfd) zararlıları, kendini silen süreçleri ve LD_PRELOAD enjeksiyonlarını yakalar.",
    setSandbox: "İzole Derleme Sandbox'ı (Dahili Rust / bubblewrap)",
    setSandboxDesc: 'Ek paket gerekmeden yerleşik Linux namespace sandbox ile AUR paketlerini ağsız ve $HOME gizli olarak derler.',
    scanProcsBtn: 'Bellek & Süreçleri Tara',
    setIntel: 'MalwareBazaar / VirusTotal Hash Kontrolü',
    setIntelDesc: 'İndirilen dosyaların SHA-256 özetlerini küresel tehdit veritabanlarıyla karşılaştırır.',
    setStrictness: 'Koruma Hassasiyeti',
    setStrictnessDesc: 'Hangi risk düzeyinde otomatik uyarı ve engelleme devreye girsin?',
    advancedHookSummary: 'Gelişmiş: Pacman sistem kancası (ALPM Hook) kurulumu',
    copyBtn: 'Kopyala',
    flaggedLinesNote: 'Riskli bulunan satırlar kırmızı ile işaretlenir.',
    riskConfirmTitle: 'Bu Uygulamayı Kurmanız Önerilmez',
    riskConfirmBody: 'AurShield bu uygulamada bilgisayarınıza veya hesaplarınıza zarar verebilecek ciddi tehditler tespit etti. Yine de devam etmek istediğinize emin misiniz?',
    cancelSafe: 'Vazgeç ve Güvende Kal',
    proceedRisky: 'Riski Bilerek Kur',
    techEvidence: 'Teknik kanıtı ve kod satırını gör',
    cleanSummary: 'Hiçbir zararlı yazılım, bilgi hırsızı veya şüpheli komut bulunmadı.',
    quarantineBtn: 'Karantinaya Al',
    restoreBtn: 'Geri Yükle',
    deleteBtn: 'Kalıcı Sil',
    deleteConfirmTitle: 'Dosyayı Kalıcı Olarak Sil?',
    deleteConfirmBody: 'Bu dosya geri dönüşümsüz olarak silinecektir. Emin değilseniz bunun yerine "Karantinaya Al" seçeneğini kullanabilirsiniz.',
    cancelDeleteBtn: 'Vazgeç',
    confirmDeleteBtn: 'Kalıcı Olarak Sil'
  },
  en: {
    tagline: 'Antivirus & Security',
    navHome: 'Overview',
    navAv: 'Virus Scan',
    navScan: 'AUR Check',
    navUpdates: 'Update Shield',
    navVault: 'Quarantine & History',
    navSettings: 'Protection',
    protectedTitle: 'Protection Active',
    unprotectedTitle: 'Partial Protection',
    pausedTitle: 'Protection Paused',
    pausedBadge: 'PAUSED',
    pauseProtectionBtn: 'Pause Protection',
    resumeProtectionBtn: 'Resume Protection',
    pausedHeroTitle: 'Protection is temporarily paused',
    pausedHeroDesc: 'The install shield, real-time watcher and auto-scan are suspended. Press “Resume Protection” to turn protection back on.',
    pauseDialogTitle: 'Pause Protection',
    pauseDialogDesc: 'Protection will be paused for the duration you choose; the install shield will not block packages, real-time watching and auto-scan will not run. You can resume at any time with “Resume Protection”.',
    pause15: '15 minutes',
    pause60: '1 hour',
    pause1440: '24 hours',
    pauseUntilReboot: 'Until the computer restarts',
    pauseUntilResume: 'Until I resume',
    pauseCancelBtn: 'Cancel',
    pauseResumedMsg: 'Protection is active again.',
    updateBadge: 'UPDATE',
    checkUpdateBtn: 'Check',
    homeUpdateDesc: 'Check the AurShield release via GitHub and AUR.',
    homeTitle: 'Security Overview',
    homeSubtitle: 'Complete antivirus and AUR supply-chain protection for Arch Linux & all Arch-based distros.',
    heroProtected: 'Your PC is Protected by AurShield',
    heroProtectedDesc: 'Run a quick virus scan, audit installed apps, or inspect any AUR app before installing.',
    ctaQuickAv: 'Quick Virus Scan',
    ctaScanApp: 'Check an AUR App',
    checkNow: 'Is it safe?',
    kpiProtection: 'Install Shield',
    kpiProtectionNote: 'Stops malicious installs',
    kpiAutoScan: 'Auto-Scan',
    kpiAutoScanNote: 'Configurable in Settings',
    kpiQuarantine: 'Quarantine',
    kpiQuarantineNote: 'Isolated threats',
    kpiEnv: 'System',
    avTitle: 'Virus & Malware Scanner',
    avSubtitle: 'Scan installed apps, startup files, or any folder/file on your PC for Linux threats.',
    startSelectedScan: 'Start Selected Scan',
    modeQuickTitle: 'Quick System Scan',
    modeQuickDesc: 'Scans startup scripts, cron jobs, LD_PRELOAD rootkits, /tmp, and Downloads in seconds.',
    modeAppsTitle: 'Installed Apps Scan',
    modeAppsDesc: 'Audits installed AUR package files (pacman -Ql / mtree integrity), 3rd-party repos (Chaotic-AUR), AppImages, and local binaries.',
    scanCacheBtn: 'Cache Scan',
    protectedStoresTitle: 'Protected App Stores & Community Sources',
    modeManualTitle: 'Manual Folder / File Scan',
    modeManualDesc: 'Deeply scans any downloaded file, USB drive, or custom folder you choose.',
    modeFullTitle: 'Full System Scan',
    modeFullDesc: 'Comprehensive scan covering Quick Scan, Installed Apps, live /proc memory, and /opt.',
    manualPathLabel: 'Folder or File Path to Scan',
    pickFolderBtn: 'Browse Folder',
    pickFileBtn: 'Browse File',
    scanNowBtn: 'Scan Now',
    quickFolders: 'Quick paths:',
    scanningSystem: 'Scanning system...',
    inProgress: 'Running',
    stopScanBtn: 'Stop Scan',
    stoppingScan: 'Stopping...',
    liveFilesLabel: 'Files Scanned',
    liveAppsLabel: 'Apps Checked',
    liveThreatsLabel: 'Threats Found',
    liveElapsedLabel: 'Elapsed',
    rescanBtn: 'Scan Again',
    copyReportBtn: 'Copy Summary',
    scanDetailsTitle: 'Scan Details & Scanned Locations',
    scanTitle: 'AUR App Safety Check',
    scanSubtitle: 'Check if an AUR application is trustworthy in plain language before installing it.',
    scanAction: 'Scan',
    scanning: 'Scanning...',
    popularExamples: 'Quick check:',
    trustWord: 'Trust',
    safeInstallBtn: 'Install Safely',
    blockedInstallBtn: 'Install Blocked',
    checkLastChange: 'Inspect Latest Update',
    pillarSource: 'Download Source',
    pillarBehavior: 'Threat Behavior',
    pillarCommunity: 'Community Trust',
    pillarIntegrity: 'File Integrity',
    whyThisResult: 'Review Summary',
    advancedSourceBtn: 'Advanced: View Install Script',
    noScanYet: 'No application scanned yet.',
    scanEmptyTitle: 'Search an AUR app to inspect',
    scanEmptyDesc: 'AurShield audits the download source, PKGBUILD script, community trust, and whether the package is already installed on your system.',
    updatesTitle: 'Update Shield',
    updatesSubtitle: 'Checks pending updates for sudden download domain changes or newly injected malware.',
    scanUpdatesBtn: 'Check Pending Updates',
    colApp: 'Application',
    colVersion: 'Version',
    colSafety: 'Safety Status',
    colTrust: 'Trust Score',
    colAction: 'Details',
    updatesHint: 'Click "Check Pending Updates" to inspect AUR upgrades waiting on your system.',
    diffExplain: 'Security differences between the previous and new version:',
    showRawDiff: 'Advanced: View line-by-line technical diff',
    vaultTitle: 'Quarantine Vault & Scan History',
    vaultSubtitle: 'Manage isolated threats, review past scans, or check file reputation.',
    refreshBtn: 'Refresh',
    quarantineSectionTitle: 'Quarantined Files',
    quarantineEmpty: 'Quarantine vault is empty — no isolated threats.',
    historySectionTitle: 'Recent Scan History',
    histTime: 'Timestamp',
    histTarget: 'Scan Type / Target',
    histScanned: 'Scanned',
    histResult: 'Result',
    histActions: 'Actions',
    clearHistoryBtn: 'Clear All History',
    detailsBtn: 'Details',
    deleteHistoryBtn: 'Delete',
    closeBtn: 'Close',
    historyDetailTitle: 'Scan Details',
    scannedLocationsLabel: 'Scanned Locations',
    historyFindingsTitle: 'Detected Findings & Threats',
    deleteThisRecordBtn: 'Delete This Record',
    rescanThisBtn: 'Rescan Now',
    clearHistoryConfirmTitle: 'Clear All Scan History?',
    clearHistoryConfirmBody: 'All saved scan history entries and reports will be permanently removed. Your quarantined files will not be affected.',
    confirmClearHistoryBtn: 'Clear All History',
    historyEmpty: 'No recorded scans yet.',
    hashCheckTitle: 'File Reputation Lookup (MalwareBazaar / VirusTotal)',
    hashCheckDesc: 'Files are never uploaded — only their SHA-256 fingerprint is checked.',
    checkFileBtn: 'Check File',
    advancedScriptSummary: 'Advanced: Manually test a PKGBUILD / .install script',
    runScriptCheck: 'Scan Script',
    settingsTitle: 'Protection & Auto-Scan Settings',
    settingsSubtitle: 'Turn background automatic scanning on/off and customize protection modules.',
    saveSettingsBtn: 'Save & Apply Settings',
    setAppUpdate: 'AurShield App Updates (GitHub & AUR)',
    setAppUpdateDesc: 'Automatically checks GitHub Releases & AUR for newer AurShield versions, or check manually anytime.',
    checkAppUpdateBtn: 'Check for Updates',
    updateNowBtn: 'Update Now',
    restartAppBtn: 'Restart App',
    setTrayAutostart: 'Start Hidden in System Tray at Login',
    setTrayAutostartDesc: 'Automatically launches AurShield silently in the system tray whenever you sign in.',
    setMinimizeTray: 'Keep Running in System Tray on Close',
    setMinimizeTrayDesc: 'Clicking the window close button (X) hides AurShield to the system tray instead of exiting.',
    setRealtimeWatch: 'Real-Time File Protection (Instant inotify Shield)',
    setRealtimeWatchDesc: 'Instantly scans every file dropped into Downloads, Desktop, autostart folders, /tmp, and /dev/shm.',
    setAutoBg: 'Automatic Background Virus Scan',
    setAutoBgDesc: 'Automatically scans your system on boot and at your chosen interval via systemd user timer.',
    setInterval: 'Auto-Scan Frequency',
    setIntervalDesc: 'How often should automatic background scanning run?',
    setNotify: 'Desktop Security Notifications',
    setNotifyDesc: 'Shows instant KDE/GNOME/Wayland alerts when background scans or the install shield catch a threat.',
    testNotifyBtn: 'Test Alert',
    pkexecInstallBtn: '1-Click Install',
    pkexecRemoveBtn: 'Remove',
    whitelistTitle: 'Trusted Apps & Excluded Folders',
    whitelistDesc: 'Add exceptions here if your own scripts or trusted apps trigger false alarms.',
    trustedPkgsLabel: 'Trusted Packages',
    excludedPathsLabel: 'Excluded Folders',
    trustedFilesLabel: 'Trusted Files (SHA-256 Pinned)',
    trustedFilesHint: 'If a file changes by even 1 byte, its SHA-256 mismatch automatically resumes full scanning.',
    addBtn: 'Add',
    trustAppBtn: 'Trust This App',
    setAutoInstall: 'Automatic Install Shield (Pacman Hook)',
    setAutoInstallDesc: 'Protects pacman, paru, yay, Pamac, Octopi, Bauh, and all Arch app store installs automatically.',
    setTypo: 'Fake / Lookalike App Protection',
    setTypoDesc: 'Warns you when a package mimics the name of a popular app.',
    setYara: 'YARA Signature Engine',
    setYaraDesc: 'Scans 24 built-in Linux malware rules + custom (~/.config/aurshield/rules/*.yar) rules.',
    setAutoUpdateDb: 'Safe Automatic Signature Updates (Daily)',
    setAutoUpdateDbDesc: 'Silently updates verified SHA-256 / C2 IP / URLhaus feeds and curated AurShield YARA rules atomically in the background.',
    setFpShield: 'Official Package False-Positive Shield (Arch & Distro Repos)',
    setFpShieldDesc: 'Suppresses heuristic false alarms on signed official Arch Linux & derivative packages (Steam, Proton, compilers) while never skipping exact SHA-256 malware matches.',
    noAutoDeleteGuarantee: '✓ Safety Guarantee: AurShield never auto-deletes or auto-quarantines any file without your approval; critical OS paths (/usr, /etc, /lib, /boot) are locked.',
    setClamav: 'Built-in Malware Signature DB & ClamAV',
    setClamavDesc: 'Scans offline SHA-256, C2 IP, and malicious domain feeds with zero extra packages (ClamAV acts as an optional bonus layer if installed).',
    updateDbBtn: 'Update Signatures',
    setProc: 'Live Memory & Running Process Audit (/proc)',
    setProcDesc: 'Catches fileless memfd payloads, deleted binaries running from RAM, and injected LD_PRELOAD.',
    setSandbox: 'Isolated Build Sandbox (Built-in Rust / bubblewrap)',
    setSandboxDesc: 'Builds AUR packages offline with an isolated $HOME via built-in Linux namespaces — no external package required.',
    scanProcsBtn: 'Scan Memory & Processes',
    setIntel: 'MalwareBazaar / VirusTotal Hash Check',
    setIntelDesc: 'Checks downloaded file SHA-256 digests against global threat feeds.',
    setStrictness: 'Protection Sensitivity',
    setStrictnessDesc: 'Choose which risk level triggers automatic blocking.',
    advancedHookSummary: 'Advanced: Pacman ALPM Hook setup',
    copyBtn: 'Copy',
    flaggedLinesNote: 'Risky lines are highlighted in red.',
    riskConfirmTitle: 'Installing This App Is Not Recommended',
    riskConfirmBody: 'AurShield detected serious threats that could harm your PC or steal personal data. Continue anyway?',
    cancelSafe: 'Cancel & Stay Safe',
    proceedRisky: 'Install at Own Risk',
    techEvidence: 'View technical evidence & code',
    cleanSummary: 'No malware, infostealers, or suspicious commands were found.',
    quarantineBtn: 'Quarantine',
    restoreBtn: 'Restore',
    deleteBtn: 'Delete Permanently',
    deleteConfirmTitle: 'Delete File Permanently?',
    deleteConfirmBody: 'This file will be permanently removed and cannot be recovered. If unsure, use "Quarantine" instead.',
    cancelDeleteBtn: 'Cancel',
    confirmDeleteBtn: 'Delete Permanently'
  }
};

function t(k) { return I18N[lang][k] || k; }
function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add('hidden'), 3400);
}

// Navigation
const navButtons = Array.from(document.querySelectorAll('.nav-btn'));
const viewSections = Array.from(document.querySelectorAll('.view-section'));

const mainCanvasEl = document.querySelector('.main-canvas');

function syncMainScrollState() {
  if (!mainCanvasEl) return;
  mainCanvasEl.classList.toggle('is-scrolled', mainCanvasEl.scrollTop > 4);
}

mainCanvasEl?.addEventListener('scroll', syncMainScrollState, { passive: true });

function switchView(viewName) {
  navButtons.forEach(btn => {
    if (btn.dataset.view === viewName) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });
  viewSections.forEach(sec => {
    sec.hidden = sec.id !== `view-${viewName}`;
  });
  if (mainCanvasEl) {
    mainCanvasEl.scrollTop = 0;
    mainCanvasEl.classList.remove('is-scrolled');
  }
  if (viewName === 'vault') refreshVaultAndHistory();
}

navButtons.forEach(btn => btn.addEventListener('click', () => switchView(btn.dataset.view)));
document.querySelectorAll('[data-jump]').forEach(btn => btn.addEventListener('click', () => switchView(btn.dataset.jump)));

function verdictInfo(verdict, targetName) {
  const tr = lang === 'tr';
  if (verdict === 'critical') {
    return {
      cardClass: 'state-danger', pillClass: 'badge-danger', stroke: 'var(--error)',
      pill: tr ? 'TEHLİKELİ — KURMAYIN' : 'DANGEROUS — DO NOT INSTALL',
      headline: tr ? `'${targetName}' ciddi güvenlik tehdidi içeriyor` : `'${targetName}' contains serious security threats`,
      sub: tr ? 'Bu uygulama bilgisayarınızdan veri çalabilir veya izniniz olmadan gizli komut çalıştırabilir.' : 'This app may steal data or run hidden malicious commands.'
    };
  }
  if (verdict === 'high') {
    return {
      cardClass: 'state-danger', pillClass: 'badge-danger', stroke: 'var(--error)',
      pill: tr ? 'YÜKSEK RİSK — ÖNERİLMEZ' : 'HIGH RISK — NOT RECOMMENDED',
      headline: tr ? `'${targetName}' güvenli görünmüyor` : `'${targetName}' looks unsafe`,
      sub: tr ? 'Şüpheli davranışlar veya sahte uygulama belirtileri bulundu.' : 'Suspicious behavior or lookalike signals found.'
    };
  }
  if (verdict === 'medium') {
    return {
      cardClass: 'state-warn', pillClass: 'badge-warn', stroke: 'var(--warning)',
      pill: tr ? 'DİKKATLİ OLUN' : 'PROCEED WITH CAUTION',
      headline: tr ? `'${targetName}' için bazı uyarılar var` : `'${targetName}' has a few warnings`,
      sub: tr ? 'Doğrudan virüs bulunmadı ancak doğrulama veya topluluk güveni zayıf.' : 'No direct malware found, but verification or community trust is limited.'
    };
  }
  return {
    cardClass: 'state-safe', pillClass: 'badge-safe', stroke: 'var(--success)',
    pill: tr ? 'Güvenli' : 'Safe',
    headline: tr ? `'${targetName}' temiz ve güvenilir görünüyor` : `'${targetName}' looks clean and safe`,
    sub: tr ? 'Bilinen zararlı yazılım, gizli indirme veya şüpheli bir kurulum adımı tespit edilmedi.' : 'No known malware, hidden downloads, or suspicious install steps detected.'
  };
}

function sevBadge(sev) {
  const tr = lang === 'tr';
  if (sev === 'critical') return { cls: 'badge-danger', txt: tr ? 'Kritik Tehlike' : 'Critical' };
  if (sev === 'high') return { cls: 'badge-danger', txt: tr ? 'Yüksek Risk' : 'High Risk' };
  if (sev === 'medium') return { cls: 'badge-warn', txt: tr ? 'Dikkat' : 'Caution' };
  if (sev === 'low') return { cls: 'badge-info', txt: tr ? 'Küçük Not' : 'Minor' };
  return { cls: 'badge-info', txt: tr ? 'Bilgi' : 'Info' };
}

const ADVISORY_RULE_IDS = new Set([
  'AS301', 'AS302', 'AS303', 'AS304', 'AS305',
  'AV006', 'ELF005', 'ELF006', 'ELF007'
]);

function isFindingActionableThreat(f) {
  if (!f) return false;
  if (f.severity === 'low' || f.severity === 'info') return false;
  if (f.category === 'reputation') return false;
  return !ADVISORY_RULE_IDS.has(f.rule_id);
}

function classifyFindingTarget(f) {
  const tr = lang === 'tr';
  const raw = (f?.file || '').trim();
  if (raw.startsWith('AUR:')) {
    const pkg = raw.slice(4).trim();
    return {
      kind: 'aur',
      pillText: tr ? 'AUR UYGULAMASI' : 'AUR PACKAGE',
      pillClass: 'kind-aur',
      display: pkg,
      copyValue: pkg,
      aurPkg: pkg,
      filePath: null,
      parentDir: null
    };
  }
  if (raw.startsWith('Depo:') || raw === '/etc/pacman.conf') {
    return {
      kind: 'repo',
      pillText: tr ? '3. PARTİ DEPO' : '3RD-PARTY REPO',
      pillClass: 'kind-repo',
      display: raw,
      copyValue: '/etc/pacman.conf',
      aurPkg: null,
      filePath: null,
      parentDir: null
    };
  }
  if (raw.startsWith('PID ')) {
    return {
      kind: 'proc',
      pillText: tr ? 'CANLI SÜREÇ' : 'LIVE PROCESS',
      pillClass: 'kind-proc',
      display: raw,
      copyValue: f.snippet || raw,
      aurPkg: null,
      filePath: null,
      parentDir: null
    };
  }
  if (raw.startsWith('/')) {
    const hasInner = raw.includes(' :: ');
    const diskPath = hasInner ? raw.split(' :: ')[0] : raw;
    const slashIdx = diskPath.lastIndexOf('/');
    const parentDir = slashIdx > 0 ? diskPath.slice(0, slashIdx) : null;
    return {
      kind: 'file',
      pillText: hasInner ? (tr ? 'ARŞİV İÇİ' : 'ARCHIVE') : (tr ? 'DOSYA' : 'FILE'),
      pillClass: '',
      display: f.line ? `${raw}:${f.line}` : raw,
      copyValue: raw,
      aurPkg: null,
      filePath: diskPath,
      parentDir
    };
  }
  return {
    kind: 'generic',
    pillText: tr ? 'HEDEF' : 'TARGET',
    pillClass: '',
    display: raw || 'AUR / PKGBUILD',
    copyValue: raw || '',
    aurPkg: null,
    filePath: null,
    parentDir: null
  };
}

function renderPlainReasons(container, findings, allowQuarantine = false) {
  const tr = lang === 'tr';
  if (!findings || findings.length === 0) {
    container.innerHTML = `
      <div class="reason-item" style="border-color:color-mix(in srgb, var(--success) 35%, var(--border));">
        <div class="reason-head">
          <h5 class="reason-title" style="color:var(--success);">✓ ${tr ? 'Her şey temiz görünüyor' : 'Everything looks clean'}</h5>
        </div>
        <p class="reason-explain">${t('cleanSummary')}</p>
      </div>`;
    return;
  }

  const protectedPrefixes = ['/bin/', '/sbin/', '/lib/', '/lib64/', '/usr/bin/', '/usr/lib/', '/usr/lib32/', '/usr/share/', '/boot/', '/etc/', '/proc/', '/sys/', '/dev/', '/var/lib/pacman/'];
  const threatCount = findings.filter(isFindingActionableThreat).length;
  const warnCount = findings.length - threatCount;
  const showToolbar = allowQuarantine && (findings.length > 1 || (threatCount > 0 && warnCount > 0));

  let activeFilter = 'all';
  let searchQuery = '';

  const buildCardsHtml = () => {
    const q = searchQuery.trim().toLowerCase();
    const visible = findings
      .map((f, idx) => ({ f, idx, isThreat: isFindingActionableThreat(f), target: classifyFindingTarget(f) }))
      .filter(({ f, isThreat, target }) => {
        if (activeFilter === 'threats' && !isThreat) return false;
        if (activeFilter === 'warnings' && isThreat) return false;
        if (!q) return true;
        const hay = `${target.display} ${f.title_tr} ${f.title_en} ${f.rule_id} ${f.snippet || ''}`.toLowerCase();
        return hay.includes(q);
      });

    if (visible.length === 0) {
      return `<div class="reason-item" style="font-size:13px;color:var(--muted);">${tr ? 'Seçilen filtreye uyan bulgu yok.' : 'No findings match the active filter.'}</div>`;
    }

    return visible.map(({ f, idx, isThreat, target }) => {
      const sb = sevBadge(f.severity);
      const title = tr ? f.title_tr : f.title_en;
      const explain = tr ? f.explanation_tr : f.explanation_en;
      const isProtectedSys = target.filePath && protectedPrefixes.some(p => target.filePath.startsWith(p));
      const canQuarantine = allowQuarantine && target.filePath && !isProtectedSys;
      const isTrustedAur = target.aurPkg && (currentSettings.trusted_packages || []).some(p => p.toLowerCase() === target.aurPkg.toLowerCase());
      const isTrustedFile = target.filePath && (currentSettings.trusted_files || []).some(e => e.path === target.filePath);
      const isSharedDangerDir = (dir) => {
        if (!dir || dir === '/') return true;
        const clean = dir.replace(/\/+$/, '');
        return ['/usr/local/bin', '/tmp', '/var/tmp', '/dev/shm'].includes(clean)
          || clean.endsWith('/.local/bin')
          || clean.endsWith('/Downloads')
          || clean.endsWith('/İndirilenler')
          || clean.endsWith('/Applications')
          || clean.endsWith('/AppImages');
      };
      const isInfoOnly = (f.severity || '').toLowerCase() === 'info';
      const tierBadge = isThreat
        ? `<span class="badge badge-danger">${tr ? 'Tehdit' : 'Threat'}</span>`
        : (isInfoOnly
          ? `<span class="badge badge-info">${tr ? 'Bilgi (INFO)' : 'Info'}</span>`
          : `<span class="badge badge-warn">${tr ? 'Uyarı / İtibar' : 'Advisory'}</span>`);

      const actionButtons = [];
      if (allowQuarantine && target.aurPkg) {
        actionButtons.push(`<button type="button" class="btn btn-primary btn-sm inspect-aur-hit-btn" data-pkg="${escapeHtml(target.aurPkg)}">${tr ? 'PKGBUILD İncele' : 'Inspect PKGBUILD'}</button>`);
        actionButtons.push(`<button type="button" class="btn btn-sm trust-aur-hit-btn" data-pkg="${escapeHtml(target.aurPkg)}" ${isTrustedAur ? 'disabled' : ''}>${isTrustedAur ? (tr ? 'Güvenilenlerde ✓' : 'Trusted ✓') : (tr ? 'Güvenilenlere Ekle' : 'Trust Package')}</button>`);
      }
      if (canQuarantine) {
        actionButtons.push(`<button type="button" class="btn btn-sm trust-file-hit-btn" data-file="${escapeHtml(target.filePath)}" ${isTrustedFile ? 'disabled' : ''}>${isTrustedFile ? (tr ? 'Güvenilenlerde (SHA-256) ✓' : 'Trusted (SHA-256) ✓') : (tr ? 'Bu Dosyaya Güven (SHA-256)' : 'Trust File (SHA-256)')}</button>`);
        actionButtons.push(`<button type="button" class="btn btn-sm quarantine-hit-btn" data-q-idx="${idx}">${t('quarantineBtn')}</button>`);
        actionButtons.push(`<button type="button" class="btn btn-danger btn-sm delete-hit-btn" data-d-idx="${idx}">${t('deleteBtn')}</button>`);
        if (target.parentDir && !isSharedDangerDir(target.parentDir)) {
          actionButtons.push(`<button type="button" class="btn btn-sm exclude-dir-hit-btn" data-dir="${escapeHtml(target.parentDir)}">${tr ? 'Klasörü Hariç Tut' : 'Exclude Folder'}</button>`);
        }
      }

      return `
        <article class="reason-item ${isThreat ? 'tier-threat' : 'tier-warning'}">
          <div class="finding-target-strip">
            <div class="finding-target-main" title="${escapeHtml(target.display)}">
              <span class="target-kind-pill ${target.pillClass}">${escapeHtml(target.pillText)}</span>
              <span class="finding-target-path">${escapeHtml(target.display)}</span>
            </div>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              ${tierBadge}
              <span class="badge ${sb.cls}">${sb.txt}</span>
              ${target.copyValue ? `<button type="button" class="btn btn-sm copy-target-btn" data-copy="${escapeHtml(target.copyValue)}" style="padding:3px 8px;font-size:11px;">${tr ? 'Kopyala' : 'Copy'}</button>` : ''}
            </div>
          </div>
          <div class="reason-head">
            <h5 class="reason-title">${escapeHtml(title)}</h5>
            ${actionButtons.length ? `<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">${actionButtons.join('')}</div>` : ''}
          </div>
          <p class="reason-explain">${escapeHtml(explain)}</p>
          <details class="tech-drawer">
            <summary>${t('techEvidence')} (${escapeHtml(f.rule_id)})</summary>
            ${f.snippet ? `<pre class="code-box">${escapeHtml(f.snippet)}</pre>` : `<div style="font-size:12px;color:var(--muted);margin-top:6px;">${escapeHtml(target.display)}</div>`}
          </details>
        </article>
      `;
    }).join('');
  };

  const bindCardActions = (listRoot) => {
    listRoot.querySelectorAll('.copy-target-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(btn.dataset.copy || '');
          showToast(tr ? '✓ Hedef yolu panoya kopyalandı.' : '✓ Target copied to clipboard.');
        } catch {}
      });
    });

    listRoot.querySelectorAll('.inspect-aur-hit-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const pkg = btn.dataset.pkg;
        if (!pkg) return;
        const histDlg = document.getElementById('history-detail-dialog');
        if (histDlg?.open) histDlg.close();
        runAurScan(pkg);
      });
    });

    listRoot.querySelectorAll('.trust-aur-hit-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const pkg = btn.dataset.pkg;
        if (!pkg) return;
        const existing = currentSettings.trusted_packages || [];
        if (!existing.some(p => p.toLowerCase() === pkg.toLowerCase())) {
          currentSettings.trusted_packages = [...existing, pkg];
          await persistCurrentSettings(false);
        }
        btn.disabled = true;
        btn.textContent = tr ? 'Güvenilenlerde ✓' : 'Trusted ✓';
        showToast(tr ? `✓ '${pkg}' güvenilen uygulamalara eklendi.` : `✓ Added '${pkg}' to trusted packages.`);
      });
    });

    listRoot.querySelectorAll('.trust-file-hit-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const filePath = btn.dataset.file;
        if (!filePath || !invoke) return;
        try {
          const entry = await invoke('trust_file_cmd', { filePath });
          const existing = (currentSettings.trusted_files || []).filter(e => e.path !== entry.path);
          currentSettings.trusted_files = [...existing, entry];
          renderWhitelistChips();
          btn.disabled = true;
          btn.textContent = tr ? 'Güvenilenlerde (SHA-256) ✓' : 'Trusted (SHA-256) ✓';
          const shortSha = (entry.sha256 || '').slice(0, 10);
          showToast(
            tr
              ? `✓ Dosya SHA-256 (${shortSha}…) ile güvenilenlere kilitlendi.`
              : `✓ File pinned as trusted with SHA-256 (${shortSha}…).`
          );
        } catch (err) {
          showToast(`${err}`);
        }
      });
    });

    listRoot.querySelectorAll('.exclude-dir-hit-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const dir = btn.dataset.dir;
        if (!dir) return;
        const existing = currentSettings.excluded_paths || [];
        if (!existing.includes(dir)) {
          currentSettings.excluded_paths = [...existing, dir];
          await persistCurrentSettings(false);
        }
        btn.disabled = true;
        btn.textContent = tr ? 'Hariç Tutuldu ✓' : 'Excluded ✓';
        showToast(tr ? `✓ '${dir}' taramadan hariç tutuldu.` : `✓ Excluded '${dir}' from scans.`);
      });
    });

    if (allowQuarantine) {
      listRoot.querySelectorAll('.quarantine-hit-btn').forEach(btn => {
        btn.addEventListener('click', async () => {
          const idx = btn.dataset.qIdx;
          const f = findings[Number(idx)];
          if (!f?.file || !invoke) return;
          const diskPath = f.file.split(' :: ')[0];
          try {
            const entry = await invoke('quarantine_file_cmd', {
              filePath: diskPath,
              reason: tr ? f.title_tr : f.title_en
            });
            btn.disabled = true;
            btn.textContent = tr ? 'Karantinada ✓' : 'Quarantined ✓';
            const delBtn = listRoot.querySelector(`.delete-hit-btn[data-d-idx="${idx}"]`);
            if (delBtn) delBtn.disabled = true;
            showToast(`✓ ${entry.original_path} → Karantina (${entry.id})`);
            refreshVaultAndHistory();
          } catch (err) {
            showToast(`${err}`);
          }
        });
      });

      listRoot.querySelectorAll('.delete-hit-btn').forEach(btn => {
        btn.addEventListener('click', () => {
          const idx = btn.dataset.dIdx;
          const f = findings[Number(idx)];
          if (!f?.file || !invoke) return;
          const diskPath = f.file.split(' :: ')[0];
          const dlg = document.getElementById('delete-confirm-dialog');
          document.getElementById('delete-confirm-path').textContent = diskPath;
          dlg._pendingDelete = { filePath: diskPath, idx, container: listRoot, btn };
          dlg.showModal();
        });
      });
    }
  };

  if (showToolbar) {
    container.innerHTML = `
      <div class="finding-toolbar">
        <div class="finding-filter-tabs">
          <button type="button" class="filter-tab active" data-filter="all">${tr ? 'Tümü' : 'All'} (${findings.length})</button>
          <button type="button" class="filter-tab tab-danger" data-filter="threats">${tr ? 'Gerçek Tehditler' : 'Threats'} (${threatCount})</button>
          <button type="button" class="filter-tab tab-warn" data-filter="warnings">${tr ? 'Uyarılar & İtibar' : 'Advisories'} (${warnCount})</button>
        </div>
        <input type="search" class="finding-search-input" placeholder="${tr ? 'Uygulama, dosya yolu veya kural ara...' : 'Search app, file path, or rule...'}" />
      </div>
      <div class="finding-cards-slot reasons-list"></div>
    `;
    const slot = container.querySelector('.finding-cards-slot');
    const rerenderCards = () => {
      slot.innerHTML = buildCardsHtml();
      bindCardActions(slot);
    };
    container.querySelectorAll('.filter-tab').forEach(tab => {
      tab.addEventListener('click', () => {
        activeFilter = tab.dataset.filter;
        container.querySelectorAll('.filter-tab').forEach(t => t.classList.toggle('active', t === tab));
        rerenderCards();
      });
    });
    container.querySelector('.finding-search-input')?.addEventListener('input', (e) => {
      searchQuery = e.target.value || '';
      rerenderCards();
    });
    rerenderCards();
  } else {
    container.innerHTML = buildCardsHtml();
    bindCardActions(container);
  }
}

const deleteConfirmDialog = document.getElementById('delete-confirm-dialog');
deleteConfirmDialog?.addEventListener('close', async () => {
  const val = deleteConfirmDialog.returnValue;
  deleteConfirmDialog.returnValue = '';
  const pending = deleteConfirmDialog._pendingDelete;
  deleteConfirmDialog._pendingDelete = null;
  if (val !== 'confirm' || !pending || !invoke) return;
  try {
    const removed = await invoke('delete_threat_file_cmd', { filePath: pending.filePath });
    pending.btn.disabled = true;
    pending.btn.textContent = lang === 'tr' ? 'Silindi ✓' : 'Deleted ✓';
    const qBtn = pending.container.querySelector(`.quarantine-hit-btn[data-q-idx="${pending.idx}"]`);
    if (qBtn) qBtn.disabled = true;
    showToast(`✓ ${lang === 'tr' ? 'Kalıcı olarak silindi' : 'Permanently deleted'}: ${removed}`);
  } catch (err) {
    showToast(`${err}`);
  }
});

// --- ANTIVIRUS SCANNER CONTROLLER ---
const modeCards = Array.from(document.querySelectorAll('.mode-card'));
modeCards.forEach(card => {
  card.addEventListener('click', () => {
    selectedAvMode = card.dataset.avMode;
    modeCards.forEach(c => c.classList.toggle('active', c === card));
    document.getElementById('manual-path-box').classList.toggle('hidden', selectedAvMode !== 'manual');
  });
});

function bindManualShortcuts() {
  document.querySelectorAll('.manual-shortcut').forEach(chip => {
    chip.onclick = () => {
      document.getElementById('av-manual-input').value = chip.dataset.path;
    };
  });
}
bindManualShortcuts();

function formatElapsed(ms) {
  const secs = Math.max(0, Math.floor(ms / 1000));
  const m = String(Math.floor(secs / 60)).padStart(2, '0');
  const s = String(secs % 60).padStart(2, '0');
  return `${m}:${s}`;
}

let avElapsedTimer = null;
let avScanStartedAt = 0;
let lastAvScanMode = 'quick';

function updateLiveScanProgress(p) {
  if (!p) return;
  const phaseEl = document.getElementById('av-progress-label');
  const pctEl = document.getElementById('av-progress-pct');
  const barEl = document.getElementById('av-progress-bar-fill');
  const filesEl = document.getElementById('av-live-files');
  const appsEl = document.getElementById('av-live-apps');
  const threatsEl = document.getElementById('av-live-threats');
  const elapsedEl = document.getElementById('av-live-elapsed');
  const itemEl = document.getElementById('av-live-item');

  if (phaseEl && p.phase) phaseEl.textContent = p.phase;
  const pct = Math.min(100, Math.max(4, Number(p.progress_pct || 0)));
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (barEl) barEl.style.width = `${pct}%`;
  if (filesEl) filesEl.textContent = Number(p.files_scanned || 0).toLocaleString();
  if (appsEl) appsEl.textContent = Number(p.apps_checked || 0).toLocaleString();
  if (threatsEl) {
    const tCount = Number(p.threats_found || 0);
    const wCount = Number(p.warnings_found || 0);
    threatsEl.textContent = wCount > 0 ? `${tCount} (+${wCount})` : String(tCount);
    threatsEl.style.color = tCount > 0 ? 'var(--error)' : (wCount > 0 ? 'var(--warning)' : 'var(--success)');
  }
  if (elapsedEl) elapsedEl.textContent = formatElapsed(p.elapsed_ms || 0);
  if (itemEl && p.current_item) {
    itemEl.textContent = `${lang === 'tr' ? 'Taranıyor' : 'Scanning'}: ${p.current_item}`;
  }
}

function renderAvReport(rep) {
  lastAvReport = rep;
  const card = document.getElementById('av-result-card');
  card.classList.remove('hidden');

  const tr = lang === 'tr';
  const threats = Number(rep.threats_found || 0);
  const warnings = Number(rep.warnings_found || 0);
  const hasThreats = threats > 0;
  const hasWarnings = warnings > 0;
  const cancelled = Boolean(rep.cancelled);

  card.className = `verdict-card ${hasThreats ? 'state-danger' : ((hasWarnings || cancelled) ? 'state-warn' : 'state-safe')}`;

  const pill = document.getElementById('av-verdict-pill');
  pill.className = `badge ${hasThreats ? 'badge-danger' : ((hasWarnings || cancelled) ? 'badge-warn' : 'badge-safe')}`;
  if (hasThreats) {
    const warnSuffix = hasWarnings ? (tr ? ` · ${warnings} UYARI` : ` · ${warnings} ADVISORY`) : '';
    const stopSuffix = cancelled ? (tr ? ' (DURDURULDU)' : ' (STOPPED)') : '';
    pill.textContent = tr ? `${threats} GERÇEK TEHDİT${warnSuffix}${stopSuffix}` : `${threats} THREAT(S)${warnSuffix}${stopSuffix}`;
  } else if (hasWarnings) {
    pill.textContent = tr
      ? `0 TEHDİT · ${warnings} İTİBAR / GÜVENLİK UYARISI${cancelled ? ' (DURDURULDU)' : ''}`
      : `0 THREATS · ${warnings} ADVISORY NOTICE(S)${cancelled ? ' (STOPPED)' : ''}`;
  } else if (cancelled) {
    pill.textContent = tr ? 'TARAMA DURDURULDU' : 'SCAN STOPPED';
  } else {
    pill.textContent = tr ? 'SİSTEM TEMİZ' : 'SYSTEM CLEAN';
  }

  document.getElementById('av-result-title').textContent = hasThreats
    ? (tr ? 'Zararlı veya yüksek riskli öğeler tespit edildi' : 'Malicious or high-risk items detected')
    : (hasWarnings
      ? (tr ? 'Zararlı yazılım bulunmadı — incelenebilecek itibar/güvenlik uyarıları var' : 'No malware detected — advisory notices available to review')
      : (cancelled
        ? (tr ? 'Tarama kullanıcı tarafından durduruldu — şu ana kadar tehdit bulunmadı' : 'Scan stopped by user — no threats found so far')
        : (tr ? 'Hiçbir zararlı yazılım bulunmadı' : 'No malware or threats found')));

  const durStr = rep.duration_ms >= 1000
    ? `${(rep.duration_ms / 1000).toFixed(1)} sn`
    : `${rep.duration_ms} ms`;
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of (rep.findings || [])) {
    const s = (f.severity || 'info').toLowerCase();
    if (s in sevCounts) sevCounts[s] += 1;
  }
  const sevSummary = tr
    ? `${sevCounts.critical} Kritik · ${sevCounts.high} Yüksek · ${sevCounts.medium} Orta · ${sevCounts.low + sevCounts.info} Bilgi`
    : `${sevCounts.critical} Critical · ${sevCounts.high} High · ${sevCounts.medium} Medium · ${sevCounts.low + sevCounts.info} Info`;
  document.getElementById('av-result-stats').textContent = tr
    ? `${rep.files_scanned.toLocaleString()} dosya · ${rep.apps_checked.toLocaleString()} uygulama/süreç · ${sevSummary} · ${durStr}`
    : `${rep.files_scanned.toLocaleString()} files · ${rep.apps_checked.toLocaleString()} apps/processes · ${sevSummary} · ${durStr}`;

  const limitNotice = document.getElementById('av-limit-notice');
  if (limitNotice) {
    if (rep.file_limit_reached && rep.file_limit > 0) {
      limitNotice.classList.remove('hidden');
      limitNotice.textContent = tr
        ? `⚠ Bu tarama ${rep.file_limit.toLocaleString()} dosya güvenlik sınırına ulaştı. Kalan klasörleri incelemek için Manuel Klasör Taraması ile alt klasör seçebilirsiniz.`
        : `⚠ This scan reached its ${rep.file_limit.toLocaleString()}-file cap. Use Manual Folder Scan on specific subfolders for deeper coverage.`;
    } else {
      limitNotice.classList.add('hidden');
      limitNotice.textContent = '';
    }
  }

  const detSummary = document.getElementById('av-details-summary');
  const detBody = document.getElementById('av-details-body');
  const locs = rep.scanned_locations || [];
  if (detSummary) {
    detSummary.textContent = tr
      ? `Tarama Detayları & Taranan Konumlar (${locs.length} konum · ${rep.started_at})`
      : `Scan Details & Scanned Locations (${locs.length} locations · ${rep.started_at})`;
  }
  if (detBody) {
    const locList = locs.length > 0
      ? locs.map(l => `<div>• <code>${escapeHtml(l)}</code></div>`).join('')
      : `<div>${tr ? 'Konum kaydı yok.' : 'No locations recorded.'}</div>`;
    const skippedInfo = rep.skipped_large_files > 0
      ? `<div><strong>${tr ? 'İçerik Taraması Atlanan Büyük Dosya (>64 MiB, SHA-256 tarandı):' : 'Deep-Content Skipped Large Files (>64 MiB, SHA-256 checked):'}</strong> ${rep.skipped_large_files.toLocaleString()}</div>`
      : '';
    const limitInfo = rep.file_limit > 0
      ? `<div><strong>${tr ? 'Dosya Sınırı:' : 'File Cap:'}</strong> ${rep.files_scanned.toLocaleString()} / ${rep.file_limit.toLocaleString()}${rep.file_limit_reached ? (tr ? ' (sınıra ulaşıldı)' : ' (limit reached)') : ''}</div>`
      : '';
    detBody.innerHTML = `
      <div><strong>${tr ? 'Hedef:' : 'Target:'}</strong> ${escapeHtml(rep.target_summary)}</div>
      <div><strong>${tr ? 'Aktif Motorlar:' : 'Active Engines:'}</strong> Yerleşik İmza DB (SHA-256 / C2 IP / URLhaus) · YARA · Derin ELF/Entropi · Canlı /proc · Resmi Paket Yanlış-Alarm Kalkanı</div>
      ${limitInfo}
      ${skippedInfo}
      <div style="margin-top:4px;"><strong>${tr ? 'Taranan Konumlar:' : 'Scanned Locations:'}</strong></div>
      <div style="display:flex;flex-direction:column;gap:2px;max-height:160px;overflow:auto;padding-left:4px;">${locList}</div>
    `;
  }

  renderPlainReasons(document.getElementById('av-findings-list'), rep.findings, true);
}

const AV_CARD_MODES = new Set(['quick', 'apps', 'manual', 'full']);

async function startAntivirusScan(modeOverride = null) {
  if (!invoke) return;
  const mode = modeOverride || selectedAvMode;
  lastAvScanMode = mode;
  switchView('antivirus');
  if (AV_CARD_MODES.has(mode)) {
    selectedAvMode = mode;
    modeCards.forEach(c => c.classList.toggle('active', c.dataset.avMode === mode));
    document.getElementById('manual-path-box').classList.toggle('hidden', mode !== 'manual');
  }

  const manualPath = mode === 'manual' ? document.getElementById('av-manual-input').value.trim() : null;
  const prog = document.getElementById('av-progress-card');
  const startBtn = document.getElementById('av-start-btn');
  const procBtn = document.getElementById('av-proc-btn');
  const cacheBtn = document.getElementById('av-cache-btn');
  const cancelBtn = document.getElementById('av-cancel-btn');

  // Reset live progress stats
  updateLiveScanProgress({
    phase: t('scanningSystem'),
    current_item: manualPath || (lang === 'tr' ? 'Tarama başlatılıyor...' : 'Starting scan...'),
    files_scanned: 0,
    apps_checked: 0,
    threats_found: 0,
    elapsed_ms: 0,
    progress_pct: 6
  });

  prog.classList.remove('hidden');
  startBtn.disabled = true;
  if (procBtn) procBtn.disabled = true;
  if (cacheBtn) cacheBtn.disabled = true;
  if (cancelBtn) {
    cancelBtn.disabled = false;
    cancelBtn.textContent = t('stopScanBtn');
  }

  avScanStartedAt = Date.now();
  clearInterval(avElapsedTimer);
  avElapsedTimer = setInterval(() => {
    const el = document.getElementById('av-live-elapsed');
    if (el) el.textContent = formatElapsed(Date.now() - avScanStartedAt);
  }, 500);

  try {
    const rep = await invoke('run_antivirus_scan_cmd', { mode, manualPath });
    renderAvReport(rep);
    refreshVaultAndHistory();
  } catch (err) {
    showToast(`${err}`);
  } finally {
    clearInterval(avElapsedTimer);
    prog.classList.add('hidden');
    startBtn.disabled = false;
    if (procBtn) procBtn.disabled = false;
    if (cacheBtn) cacheBtn.disabled = false;
  }
}

document.getElementById('av-cancel-btn')?.addEventListener('click', async () => {
  if (!invoke) return;
  const btn = document.getElementById('av-cancel-btn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = t('stoppingScan');
  }
  await invoke('cancel_antivirus_scan_cmd');
  showToast(lang === 'tr' ? 'Tarama durduruluyor...' : 'Stopping scan...');
});

document.getElementById('av-rescan-btn')?.addEventListener('click', () => startAntivirusScan(lastAvScanMode));
document.getElementById('av-close-result-btn')?.addEventListener('click', () => {
  lastAvReport = null;
  document.getElementById('av-result-card')?.classList.add('hidden');
});
document.getElementById('av-copy-report-btn')?.addEventListener('click', async () => {
  if (!lastAvReport) return;
  const r = lastAvReport;
  const summary = [
    `AurShield Tarama Raporu (${r.started_at})`,
    `Mod: ${r.target_summary}`,
    `Durum: ${r.cancelled ? 'DURDURULDU' : (r.threats_found > 0 ? `${r.threats_found} TEHDİT` : 'TEMİZ')}`,
    `Taranan: ${r.files_scanned} dosya, ${r.apps_checked} uygulama/süreç (${r.duration_ms} ms)${r.file_limit_reached ? ` [Sınır: ${r.file_limit}]` : ''}`,
    `Konumlar: ${(r.scanned_locations || []).join(', ')}`,
    ...(r.findings || []).map(f => `- [${f.rule_id}] ${f.title_tr} (${f.file || '-'})`)
  ].join('\n');
  try {
    await navigator.clipboard.writeText(summary);
    showToast(lang === 'tr' ? '✓ Tarama raporu panoya kopyalandı.' : '✓ Scan summary copied to clipboard.');
  } catch {}
});

async function pickPathIntoInput(inputId, pickDir) {
  if (!invoke) return;
  const input = document.getElementById(inputId);
  const current = input?.value?.trim() || null;
  try {
    const chosen = await invoke('pick_path_cmd', { pickDir, initialDir: current });
    if (chosen && input) {
      input.value = chosen;
      input.focus();
    }
  } catch (err) {
    showToast(`${err}`);
  }
}

document.getElementById('av-start-btn').addEventListener('click', () => startAntivirusScan());
document.getElementById('av-proc-btn')?.addEventListener('click', () => startAntivirusScan('processes'));
document.getElementById('av-cache-btn')?.addEventListener('click', () => startAntivirusScan('cache'));
document.getElementById('av-manual-form')?.addEventListener('submit', e => {
  e.preventDefault();
  startAntivirusScan('manual');
});
document.getElementById('av-pick-dir-btn')?.addEventListener('click', () => pickPathIntoInput('av-manual-input', true));
document.getElementById('av-pick-file-btn')?.addEventListener('click', () => pickPathIntoInput('av-manual-input', false));
document.getElementById('home-quick-av-btn').addEventListener('click', () => startAntivirusScan('quick'));
document.getElementById('update-db-btn')?.addEventListener('click', async () => {
  if (!invoke) return;
  showToast('Virüs imza veritabanı güncelleniyor...');
  try {
    const msg = await invoke('update_virus_db_cmd');
    showToast(`✓ ${msg}`);
    await init();
  } catch (err) {
    showToast(`${err}`);
  }
});

// --- AUR PACKAGE CHECKER ---
function updateTrustPillars(report) {
  const tr = lang === 'tr';
  const ids = new Set((report.findings || []).map(f => f.rule_id));
  const cats = new Set((report.findings || []).map(f => f.category));
  const setP = (id, cls, txt) => {
    const el = document.getElementById(id);
    el.className = `pillar-state ${cls}`;
    el.textContent = txt;
  };

  if (ids.has('AS006') || ids.has('AS402')) setP('pillar-source', 'bad', tr ? '✕ Şüpheli adres' : '✕ Suspicious host');
  else if (ids.has('AS201') || ids.has('AS202')) setP('pillar-source', 'warn', tr ? '! Doğrulanmamış' : '! Unfamiliar host');
  else setP('pillar-source', 'ok', tr ? '✓ Güvenilir kaynak' : '✓ Trusted source');

  const badBeh = ['download_and_execute', 'obfuscation', 'reverse_shell', 'credential_theft', 'privilege_escalation', 'trojan_source', 'network_in_hook', 'persistence'].some(c => cats.has(c));
  setP('pillar-behavior', badBeh ? 'bad' : 'ok', badBeh ? (tr ? '✕ Tehdit bulundu' : '✕ Threat detected') : (tr ? '✓ Temiz' : '✓ Clean'));

  const lowComm = report.aur_info && (!report.aur_info.Maintainer || report.aur_info.NumVotes < 5);
  if (cats.has('typosquatting')) setP('pillar-community', 'bad', tr ? '✕ Taklit isim!' : '✕ Lookalike name!');
  else if (ids.has('AS301') || ids.has('AS302') || ids.has('AS304') || lowComm) setP('pillar-community', 'warn', tr ? '! Yeni / Sahipsiz' : '! New / Orphaned');
  else setP('pillar-community', 'ok', tr ? '✓ Topluluk onaylı' : '✓ Established');

  if (ids.has('AS203') || ids.has('AS205') || ids.has('AS501')) setP('pillar-integrity', 'bad', tr ? '✕ Doğrulama yok' : '✕ Unverified');
  else if (ids.has('AS204')) setP('pillar-integrity', 'warn', tr ? '! Eski doğrulama' : '! Weak hash');
  else setP('pillar-integrity', 'ok', tr ? '✓ Doğrulandı' : '✓ Verified');
}

function clearAurScanResult() {
  lastScan = null;
  document.getElementById('verdict-card')?.classList.add('hidden');
  document.getElementById('scan-empty-card')?.classList.remove('hidden');
  const inp = document.getElementById('pkg-input');
  if (inp) inp.value = '';
}

function renderScanResult(data) {
  lastScan = data;
  const { report } = data;
  const tr = lang === 'tr';
  const trustScore = Math.max(0, 100 - report.score);
  const vi = verdictInfo(report.verdict, report.target);

  document.getElementById('scan-empty-card')?.classList.add('hidden');
  const verdictCard = document.getElementById('verdict-card');
  verdictCard.className = `verdict-card ${vi.cardClass}`;
  const circumference = 2 * Math.PI * 42;
  const arc = document.getElementById('trust-arc');
  const ratio = report.verdict === 'critical' || report.verdict === 'high' ? 1 : Math.max(0.15, trustScore / 100);
  arc.style.strokeDashoffset = (circumference * (1 - ratio)).toFixed(2);
  arc.style.stroke = vi.stroke;

  document.getElementById('trust-score-num').textContent = trustScore;
  const pill = document.getElementById('verdict-pill');
  pill.textContent = vi.pill;
  pill.className = `badge ${vi.pillClass}`;

  const installedVer = (data.installed_version || '').trim() || null;
  const aurVer = report.aur_info?.Version || null;
  const isInstalled = Boolean(installedVer);
  const hasUpdate = Boolean(isInstalled && aurVer && installedVer !== aurVer);

  const instPill = document.getElementById('installed-pill');
  if (instPill) {
    if (hasUpdate) {
      instPill.textContent = tr
        ? `↑ Kurulu: ${installedVer} → ${aurVer}`
        : `↑ Installed: ${installedVer} → ${aurVer}`;
      instPill.className = 'badge badge-info';
    } else if (isInstalled) {
      instPill.textContent = tr ? `✓ Kurulu (${installedVer})` : `✓ Installed (${installedVer})`;
      instPill.className = 'badge badge-safe';
    } else {
      instPill.className = 'badge badge-info hidden';
    }
  }

  document.getElementById('verdict-headline').textContent = vi.headline;
  document.getElementById('verdict-sub').textContent = vi.sub;

  const metaEl = document.getElementById('verdict-meta');
  if (report.aur_info) {
    const m = report.aur_info.Maintainer || (tr ? 'Bakımcısı yok' : 'No maintainer');
    const instMeta = isInstalled
      ? `<span>·</span><span>${tr ? 'Kurulu' : 'Installed'}: <strong style="color:var(--success);">${escapeHtml(installedVer)}</strong></span>`
      : '';
    metaEl.innerHTML = `<span>${tr ? 'Sürüm' : 'Version'}: <strong>${escapeHtml(report.aur_info.Version)}</strong></span>${instMeta}<span>·</span><span>${tr ? 'Bakımcı' : 'Maintainer'}: <strong>${escapeHtml(m)}</strong></span><span>·</span><span>${tr ? 'Oy' : 'Votes'}: <strong>${report.aur_info.NumVotes}</strong></span>`;
  } else metaEl.textContent = '';

  updateTrustPillars(report);
  document.getElementById('inspect-source-btn').disabled = Object.keys(data.files || {}).length === 0;
  document.getElementById('inspect-diff-btn').disabled = !report.aur_info;
  const trustBtn = document.getElementById('trust-pkg-btn');
  if (trustBtn) {
    trustBtn.disabled = !report.aur_info;
    const isTrusted = (currentSettings.trusted_packages || []).some(
      p => p.toLowerCase() === report.target.toLowerCase()
    );
    trustBtn.textContent = isTrusted
      ? (tr ? '✓ Güvenilenlerde' : '✓ Trusted')
      : (tr ? 'Bu Uygulamaya Güven' : 'Trust This App');
  }

  const installBtn = document.getElementById('launch-install-btn');
  installBtn.disabled = !report.aur_info;
  const isRisky = report.verdict === 'critical' || report.verdict === 'high';
  if (hasUpdate) {
    if (isRisky) {
      installBtn.className = 'btn btn-danger';
      installBtn.textContent = tr ? 'Güncelleme Engellendi' : 'Update Blocked';
    } else {
      installBtn.className = 'btn btn-primary';
      installBtn.textContent = tr ? 'Güvenle Güncelle' : 'Update Safely';
    }
  } else if (isInstalled) {
    if (isRisky) {
      installBtn.className = 'btn btn-danger';
      installBtn.textContent = tr ? '⚠ Kurulu (Riskli) · Yeniden Kur' : '⚠ Installed (Risky) · Reinstall';
    } else {
      installBtn.className = 'btn';
      installBtn.textContent = tr ? '✓ Kurulu · Yeniden Kur' : '✓ Installed · Reinstall';
    }
  } else if (isRisky) {
    installBtn.className = 'btn btn-danger';
    installBtn.textContent = t('blockedInstallBtn');
  } else {
    installBtn.className = 'btn btn-primary';
    installBtn.textContent = t('safeInstallBtn');
  }

  renderPlainReasons(document.getElementById('findings-list'), report.findings, false);
}

document.getElementById('scan-close-result-btn')?.addEventListener('click', clearAurScanResult);
document.getElementById('diff-close-btn')?.addEventListener('click', () => {
  document.getElementById('diff-card')?.classList.add('hidden');
});

async function runAurScan(pkgName) {
  switchView('scan');
  document.getElementById('pkg-input').value = pkgName;
  if (!invoke) return;
  const btn = document.getElementById('scan-btn');
  btn.disabled = true;
  btn.textContent = t('scanning');
  try {
    const res = await invoke('scan_aur_package_cmd', { package: pkgName });
    renderScanResult(res);
  } catch (err) {
    showToast(`${err}`);
  } finally {
    btn.disabled = false;
    btn.textContent = t('scanAction');
  }
}

async function runDiffScan(pkgName) {
  if (!invoke) return;
  try {
    const res = await invoke('scan_aur_diff_cmd', { package: pkgName });
    switchView('updates');
    const card = document.getElementById('diff-card');
    card.classList.remove('hidden');
    document.getElementById('diff-title').textContent = `${pkgName} (${res.old_commit} → ${res.new_commit})`;
    const vi = verdictInfo(res.report.verdict, pkgName);
    const badge = document.getElementById('diff-verdict');
    badge.textContent = vi.pill;
    badge.className = `badge ${vi.pillClass}`;
    renderPlainReasons(document.getElementById('diff-findings'), res.report.findings, false);
    document.getElementById('diff-output').textContent = res.diff_lines.map(l => l.text).join('\n');
  } catch (err) {
    showToast(`${err}`);
  }
}

// --- QUARANTINE & HISTORY ---
async function refreshVaultAndHistory() {
  if (!invoke) return;
  try {
    const [qList, hList] = await Promise.all([
      invoke('list_quarantine_cmd'),
      invoke('get_scan_history_cmd')
    ]);

    document.getElementById('kpi-quarantine-val').textContent = String(qList.length);
    const qBadge = document.getElementById('quarantine-nav-badge');
    if (qList.length > 0) {
      qBadge.textContent = String(qList.length);
      qBadge.classList.remove('hidden');
    } else qBadge.classList.add('hidden');

    const qContainer = document.getElementById('quarantine-list');
    if (qList.length === 0) {
      qContainer.innerHTML = `<div class="reason-item" style="color:var(--muted);font-size:13px;">${t('quarantineEmpty')}</div>`;
    } else {
      qContainer.innerHTML = qList.map(item => `
        <article class="reason-item">
          <div class="reason-head">
            <div>
              <h5 class="reason-title" style="font-family:var(--font-mono);font-size:13px;">${escapeHtml(item.original_path)}</h5>
              <p class="reason-explain" style="margin-top:3px;">${escapeHtml(item.reason)} · ${escapeHtml(item.quarantined_at)}</p>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button type="button" class="btn btn-sm q-restore-btn" data-id="${escapeHtml(item.id)}">${t('restoreBtn')}</button>
              <button type="button" class="btn btn-danger btn-sm q-delete-btn" data-id="${escapeHtml(item.id)}">${t('deleteBtn')}</button>
            </div>
          </div>
        </article>
      `).join('');

      qContainer.querySelectorAll('.q-restore-btn').forEach(b => {
        b.addEventListener('click', async () => {
          try {
            await invoke('restore_quarantine_cmd', { id: b.dataset.id });
            showToast('✓ Dosya geri yüklendi.');
            refreshVaultAndHistory();
          } catch (e) { showToast(`${e}`); }
        });
      });
      qContainer.querySelectorAll('.q-delete-btn').forEach(b => {
        b.addEventListener('click', async () => {
          try {
            await invoke('delete_quarantine_cmd', { id: b.dataset.id });
            showToast('✓ Dosya kalıcı olarak silindi.');
            refreshVaultAndHistory();
          } catch (e) { showToast(`${e}`); }
        });
      });
    }

    cachedHistoryEntries = hList;
    const countBadge = document.getElementById('history-count-badge');
    const clearBtn = document.getElementById('clear-history-btn');
    if (countBadge) {
      countBadge.textContent = lang === 'tr' ? `${hList.length} kayıt` : `${hList.length} records`;
      countBadge.classList.toggle('hidden', hList.length === 0);
    }
    if (clearBtn) {
      clearBtn.classList.toggle('hidden', hList.length === 0);
    }

    const hBody = document.getElementById('history-tbody');
    if (hList.length === 0) {
      hBody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">${t('historyEmpty')}</td></tr>`;
    } else {
      hBody.innerHTML = hList.slice(0, 50).map(h => {
        const threats = Number(h.threats_found || 0);
        const warnings = Number(h.warnings_found || 0);
        const badges = [];
        if (threats > 0) {
          badges.push(`<span class="badge badge-danger">${threats} ${lang === 'tr' ? 'Tehdit' : 'Threats'}</span>`);
        }
        if (warnings > 0) {
          badges.push(`<span class="badge badge-warn">${warnings} ${lang === 'tr' ? 'Uyarı' : 'Advisories'}</span>`);
        }
        if (badges.length === 0) {
          badges.push(
            h.cancelled
              ? `<span class="badge badge-warn">${lang === 'tr' ? 'Durduruldu' : 'Stopped'}</span>`
              : `<span class="badge badge-safe">${lang === 'tr' ? 'Temiz' : 'Clean'}</span>`
          );
        }
        return `
          <tr class="history-row-clickable" data-hist-id="${escapeHtml(h.id)}">
            <td style="font-family:var(--font-mono);font-size:12px;color:var(--muted);">${escapeHtml(h.timestamp)}</td>
            <th scope="row">${escapeHtml(h.target)}</th>
            <td>${Number(h.items_scanned || 0).toLocaleString()}</td>
            <td><div style="display:flex;gap:6px;flex-wrap:wrap;">${badges.join('')}</div></td>
            <td>
              <div class="history-actions">
                <button type="button" class="btn btn-sm h-detail-btn" data-id="${escapeHtml(h.id)}">${t('detailsBtn')}</button>
                <button type="button" class="btn btn-danger btn-sm h-delete-btn" data-id="${escapeHtml(h.id)}" aria-label="${t('deleteHistoryBtn')}">${t('deleteHistoryBtn')}</button>
              </div>
            </td>
          </tr>
        `;
      }).join('');

      hBody.querySelectorAll('.h-detail-btn').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          const entry = cachedHistoryEntries.find(x => x.id === b.dataset.id);
          if (entry) openHistoryDetailModal(entry);
        });
      });

      hBody.querySelectorAll('.h-delete-btn').forEach(b => {
        b.addEventListener('click', async (e) => {
          e.stopPropagation();
          await deleteSingleHistoryEntry(b.dataset.id);
        });
      });

      hBody.querySelectorAll('tr.history-row-clickable').forEach(row => {
        row.addEventListener('click', () => {
          const entry = cachedHistoryEntries.find(x => x.id === row.dataset.histId);
          if (entry) openHistoryDetailModal(entry);
        });
      });
    }
  } catch (err) {
    showToast(`${err}`);
  }
}

let cachedHistoryEntries = [];
let activeHistoryDetailEntry = null;

function rescanFromHistoryEntry(entry) {
  if (!entry) return;
  const dlg = document.getElementById('history-detail-dialog');
  if (dlg?.open) dlg.close();
  const modeMap = {
    quick: 'quick',
    installed_apps: 'apps',
    aur_cache: 'cache',
    processes: 'processes',
    full: 'full',
    manual_path: 'manual'
  };
  const uiMode = modeMap[entry.mode] || 'quick';
  if (uiMode === 'manual') {
    const cleanedPath = (entry.manual_path || entry.target || '').replace(/\s*\(Durduruldu\)\s*$/, '').trim();
    const inp = document.getElementById('av-manual-input');
    if (inp && cleanedPath) inp.value = cleanedPath;
  }
  startAntivirusScan(uiMode);
}

async function deleteSingleHistoryEntry(id) {
  if (!invoke || !id) return;
  try {
    await invoke('delete_scan_history_entry_cmd', { id });
    showToast(lang === 'tr' ? '✓ Tarama geçmişi kaydı silindi.' : '✓ Scan history entry deleted.');
    const dlg = document.getElementById('history-detail-dialog');
    if (dlg?.open && activeHistoryDetailEntry?.id === id) {
      dlg.close();
      activeHistoryDetailEntry = null;
    }
    await refreshVaultAndHistory();
  } catch (err) {
    showToast(`${err}`);
  }
}

function openHistoryDetailModal(entry) {
  activeHistoryDetailEntry = entry;
  const tr = lang === 'tr';
  const dlg = document.getElementById('history-detail-dialog');
  if (!dlg) return;

  const threats = Number(entry.threats_found || 0);
  const warnings = Number(entry.warnings_found || 0);
  const hasThreats = threats > 0;
  const hasWarnings = warnings > 0;

  const pill = document.getElementById('history-detail-pill');
  if (pill) {
    pill.className = `badge ${hasThreats ? 'badge-danger' : ((hasWarnings || entry.cancelled) ? 'badge-warn' : 'badge-safe')}`;
    if (hasThreats) {
      pill.textContent = tr
        ? `${threats} TEHDİT${hasWarnings ? ` · ${warnings} UYARI` : ''}`
        : `${threats} THREAT(S)${hasWarnings ? ` · ${warnings} ADVISORY` : ''}`;
    } else if (hasWarnings) {
      pill.textContent = tr ? `0 TEHDİT · ${warnings} UYARI` : `0 THREATS · ${warnings} ADVISORY`;
    } else if (entry.cancelled) {
      pill.textContent = tr ? 'DURDURULDU' : 'STOPPED';
    } else {
      pill.textContent = tr ? 'TEMİZ' : 'CLEAN';
    }
  }

  const timeEl = document.getElementById('history-detail-time');
  if (timeEl) timeEl.textContent = `${entry.timestamp} · ${entry.mode}`;

  const titleEl = document.getElementById('history-detail-title');
  if (titleEl) titleEl.textContent = entry.target || t('historyDetailTitle');

  const durStr = entry.duration_ms >= 1000
    ? `${(entry.duration_ms / 1000).toFixed(1)} ${tr ? 'sn' : 's'}`
    : `${entry.duration_ms} ms`;

  const scannedDetail = (entry.files_scanned || entry.apps_checked)
    ? `${Number(entry.files_scanned || 0).toLocaleString()} / ${Number(entry.apps_checked || 0).toLocaleString()}`
    : Number(entry.items_scanned || 0).toLocaleString();
  const scannedLabel = (entry.files_scanned || entry.apps_checked)
    ? (tr ? 'Dosya / Uygulama' : 'Files / Apps')
    : (tr ? 'Taranan Öğe' : 'Items Scanned');

  const metaBox = document.getElementById('history-detail-meta');
  if (metaBox) {
    metaBox.innerHTML = `
      <div class="history-meta-tile">
        <span class="history-meta-label">${tr ? 'Risk Skoru' : 'Risk Score'}</span>
        <span class="history-meta-val" style="color:${hasThreats ? 'var(--error)' : (hasWarnings ? 'var(--warning)' : 'var(--success)')};">${entry.score}/100</span>
      </div>
      <div class="history-meta-tile">
        <span class="history-meta-label">${scannedLabel}</span>
        <span class="history-meta-val">${scannedDetail}</span>
      </div>
      <div class="history-meta-tile">
        <span class="history-meta-label">${tr ? 'Tehdit / Uyarı' : 'Threats / Advisories'}</span>
        <span class="history-meta-val" style="color:${hasThreats ? 'var(--error)' : (hasWarnings ? 'var(--warning)' : 'var(--success)')};">${threats} / ${warnings}</span>
      </div>
      <div class="history-meta-tile">
        <span class="history-meta-label">${tr ? 'Tarama Süresi' : 'Duration'}</span>
        <span class="history-meta-val">${durStr}</span>
      </div>
    `;
  }

  const locs = entry.scanned_locations || [];
  const locsWrap = document.getElementById('history-detail-locations-wrap');
  const locsBox = document.getElementById('history-detail-locations');
  if (locsWrap && locsBox) {
    if (locs.length > 0) {
      locsWrap.classList.remove('hidden');
      locsWrap.style.display = 'flex';
      locsBox.innerHTML = locs.map(l => `<span class="chip" style="cursor:default;font-family:var(--font-mono);font-size:11.5px;">${escapeHtml(l)}</span>`).join('');
    } else {
      locsWrap.classList.add('hidden');
      locsWrap.style.display = 'none';
      locsBox.innerHTML = '';
    }
  }

  const findingsBox = document.getElementById('history-detail-findings');
  if (findingsBox) {
    const findings = entry.findings || [];
    if (findings.length > 0) {
      renderPlainReasons(findingsBox, findings, true);
    } else if (hasThreats || hasWarnings) {
      findingsBox.innerHTML = `
        <div class="reason-item" style="font-size:13px;color:var(--fg-soft);display:flex;flex-direction:column;gap:10px;">
          <div>${tr
            ? 'Bu kayıt eski sürümden (v0.1.8 ve öncesi) kaldığı için tek tek uygulama/dosya ayrıntıları diske kaydedilmemişti. Aşağıdaki butonla aynı taramayı şimdi tekrarlayıp tüm detayları anında görebilirsiniz.'
            : 'This record was saved by an older version (v0.1.8 or earlier) before per-finding details were persisted. Click below to re-run this exact scan and view full details now.'}</div>
          <div>
            <button type="button" class="btn btn-primary btn-sm legacy-rescan-btn">${tr ? 'Bu Taramayı Şimdi Tekrarla' : 'Re-run This Scan Now'}</button>
          </div>
        </div>
      `;
      findingsBox.querySelector('.legacy-rescan-btn')?.addEventListener('click', () => rescanFromHistoryEntry(entry));
    } else {
      findingsBox.innerHTML = `
        <div class="reason-item" style="font-size:13px;color:var(--success);">
          ✓ ${tr ? 'Bu taramada herhangi bir zararlı yazılım veya güvenlik tehdidi tespit edilmedi.' : 'No malware or security threats were detected in this scan.'}
        </div>
      `;
    }
  }

  dlg.showModal();
}

document.getElementById('history-detail-close-btn')?.addEventListener('click', () => {
  document.getElementById('history-detail-dialog')?.close();
});

document.getElementById('history-detail-rescan-btn')?.addEventListener('click', () => {
  if (activeHistoryDetailEntry) rescanFromHistoryEntry(activeHistoryDetailEntry);
});

document.getElementById('history-detail-delete-btn')?.addEventListener('click', async () => {
  if (activeHistoryDetailEntry?.id) {
    await deleteSingleHistoryEntry(activeHistoryDetailEntry.id);
  }
});

document.getElementById('history-detail-copy-btn')?.addEventListener('click', async () => {
  if (!activeHistoryDetailEntry) return;
  const e = activeHistoryDetailEntry;
  const text = [
    `AurShield Tarama Geçmişi Raporu (${e.timestamp})`,
    `Hedef: ${e.target}`,
    `Mod: ${e.mode}`,
    `Sonuç: ${e.threats_found || 0} Tehdit, ${e.warnings_found || 0} Uyarı (Skor: ${e.score}/100)`,
    `Taranan: ${e.items_scanned} öğe (${e.duration_ms} ms)`,
    ...((e.scanned_locations || []).length ? [`Konumlar: ${e.scanned_locations.join(', ')}`] : []),
    ...((e.findings || []).map(f => `- [${f.rule_id}] ${f.title_tr} (${f.file || '-'})`))
  ].join('\n');
  try {
    await navigator.clipboard.writeText(text);
    showToast(lang === 'tr' ? '✓ Geçmiş raporu panoya kopyalandı.' : '✓ History report copied to clipboard.');
  } catch {}
});

document.getElementById('clear-history-btn')?.addEventListener('click', () => {
  const dlg = document.getElementById('clear-history-dialog');
  if (!dlg) return;
  dlg.returnValue = 'cancel';
  dlg.showModal();
});

document.getElementById('clear-history-dialog')?.addEventListener('close', async (e) => {
  if (e.target.returnValue !== 'confirm' || !invoke) return;
  try {
    const removed = await invoke('clear_scan_history_cmd');
    showToast(
      lang === 'tr'
        ? `✓ Tarama geçmişi tamamen temizlendi (${removed} kayıt silindi).`
        : `✓ Scan history cleared (${removed} records removed).`
    );
    await refreshVaultAndHistory();
  } catch (err) {
    showToast(`${err}`);
  }
});

// --- SETTINGS, WHITELIST & AUTO-SCAN PERSISTENCE ---
function renderWhitelistChips() {
  const pkgBox = document.getElementById('trusted-pkgs-list');
  const pathBox = document.getElementById('excluded-paths-list');
  if (pkgBox) {
    const pkgs = currentSettings.trusted_packages || [];
    pkgBox.innerHTML = pkgs.length === 0
      ? `<span style="font-size:12px;color:var(--muted);">${lang === 'tr' ? 'Henüz eklenmedi' : 'None yet'}</span>`
      : pkgs.map(p => `<button type="button" class="chip remove-trusted-pkg" data-pkg="${escapeHtml(p)}">${escapeHtml(p)} ✕</button>`).join('');
    pkgBox.querySelectorAll('.remove-trusted-pkg').forEach(b => {
      b.addEventListener('click', () => {
        currentSettings.trusted_packages = (currentSettings.trusted_packages || []).filter(x => x !== b.dataset.pkg);
        persistCurrentSettings();
      });
    });
  }
  if (pathBox) {
    const paths = currentSettings.excluded_paths || [];
    pathBox.innerHTML = paths.map(p => `<button type="button" class="chip remove-exclude-path" data-path="${escapeHtml(p)}">${escapeHtml(p)} ✕</button>`).join('');
    pathBox.querySelectorAll('.remove-exclude-path').forEach(b => {
      b.addEventListener('click', () => {
        currentSettings.excluded_paths = (currentSettings.excluded_paths || []).filter(x => x !== b.dataset.path);
        persistCurrentSettings();
      });
    });
  }
  const fileBox = document.getElementById('trusted-files-list');
  if (fileBox) {
    const files = currentSettings.trusted_files || [];
    fileBox.innerHTML = files.length === 0
      ? `<span style="font-size:12px;color:var(--muted);">${lang === 'tr' ? 'Henüz kilitlenen dosya yok — tarama sonuçlarındaki "Bu Dosyaya Güven (SHA-256)" butonuyla ekleyebilirsiniz.' : 'No pinned files yet — use "Trust File (SHA-256)" on any file finding.'}</span>`
      : files.map(e => {
          const base = (e.path || '').split('/').pop() || e.path;
          const shortSha = (e.sha256 || '').slice(0, 10);
          return `<button type="button" class="chip remove-trusted-file" data-path="${escapeHtml(e.path)}" title="${escapeHtml(`${e.path}\nSHA-256: ${e.sha256}`)}">${escapeHtml(base)} · ${escapeHtml(shortSha)}… ✕</button>`;
        }).join('');
    fileBox.querySelectorAll('.remove-trusted-file').forEach(b => {
      b.addEventListener('click', () => {
        currentSettings.trusted_files = (currentSettings.trusted_files || []).filter(x => x.path !== b.dataset.path);
        persistCurrentSettings(false);
        showToast(lang === 'tr' ? 'Dosya güven listesinden çıkarıldı.' : 'Removed file from trusted list.');
      });
    });
  }
}

function syncSettingsForm(s) {
  currentSettings = {
    trusted_packages: [],
    trusted_files: [],
    excluded_paths: ['/proc', '/sys', '/dev', '/run'],
    notifications_enabled: true,
    start_in_tray_on_boot: true,
    minimize_to_tray_on_close: true,
    auto_check_app_updates: true,
    ...s
  };
  const appUpdEl = document.getElementById('opt-auto-app-update');
  if (appUpdEl) appUpdEl.checked = currentSettings.auto_check_app_updates !== false;
  const trayBootEl = document.getElementById('opt-tray-autostart');
  if (trayBootEl) trayBootEl.checked = currentSettings.start_in_tray_on_boot !== false;
  const minTrayEl = document.getElementById('opt-minimize-tray');
  if (minTrayEl) minTrayEl.checked = currentSettings.minimize_to_tray_on_close !== false;
  const rtWatchEl = document.getElementById('opt-realtime-watch');
  if (rtWatchEl) rtWatchEl.checked = Boolean(currentSettings.realtime_watch_enabled);
  document.getElementById('opt-auto-bg').checked = Boolean(currentSettings.auto_scan_background);
  document.getElementById('opt-interval').value = String(currentSettings.auto_scan_interval_hours || 24);
  const autoUpdEl = document.getElementById('opt-auto-update-db');
  if (autoUpdEl) autoUpdEl.checked = currentSettings.auto_update_signatures !== false;
  const fpEl = document.getElementById('opt-fp-shield');
  if (fpEl) fpEl.checked = currentSettings.official_pkg_fp_shield !== false;
  document.getElementById('opt-notify').checked = Boolean(currentSettings.notifications_enabled);
  document.getElementById('opt-auto-install').checked = Boolean(currentSettings.auto_scan_on_install);
  document.getElementById('opt-typo').checked = Boolean(currentSettings.typosquatting_protection);
  document.getElementById('opt-yara').checked = Boolean(currentSettings.yara_enabled);
  const clamEl = document.getElementById('opt-clamav');
  if (clamEl) clamEl.checked = currentSettings.clamav_enabled !== false;
  const procEl = document.getElementById('opt-proc');
  if (procEl) procEl.checked = currentSettings.proc_scan_enabled !== false;
  const sbEl = document.getElementById('opt-sandbox');
  if (sbEl) sbEl.checked = Boolean(currentSettings.sandbox_builds);
  document.getElementById('opt-intel').checked = Boolean(currentSettings.threat_intel_enabled);
  document.getElementById('hook-threshold').value = currentSettings.block_threshold || 'high';

  const kpiAuto = document.getElementById('kpi-autoscan-val');
  const kpiAutoNote = document.getElementById('kpi-autoscan-note');
  if (currentSettings.auto_scan_background) {
    kpiAuto.textContent = lang === 'tr' ? 'Açık' : 'Active';
    kpiAuto.style.color = 'var(--success)';
    kpiAutoNote.textContent = lang === 'tr' ? `Her ${currentSettings.auto_scan_interval_hours} saatte bir` : `Every ${currentSettings.auto_scan_interval_hours}h`;
  } else {
    kpiAuto.textContent = lang === 'tr' ? 'Kapalı' : 'Off';
    kpiAuto.style.color = 'var(--muted)';
    kpiAutoNote.textContent = t('kpiAutoScanNote');
  }
  renderWhitelistChips();
}

async function persistCurrentSettings(showMessage = true) {
  if (!invoke) return;
  const updated = {
    ...currentSettings,
    auto_check_app_updates: document.getElementById('opt-auto-app-update')?.checked ?? true,
    start_in_tray_on_boot: document.getElementById('opt-tray-autostart')?.checked ?? true,
    minimize_to_tray_on_close: document.getElementById('opt-minimize-tray')?.checked ?? true,
    realtime_watch_enabled: document.getElementById('opt-realtime-watch')?.checked ?? false,
    auto_scan_background: document.getElementById('opt-auto-bg').checked,
    auto_scan_interval_hours: Number(document.getElementById('opt-interval').value),
    auto_update_signatures: document.getElementById('opt-auto-update-db')?.checked ?? true,
    official_pkg_fp_shield: document.getElementById('opt-fp-shield')?.checked ?? true,
    notifications_enabled: document.getElementById('opt-notify').checked,
    auto_scan_on_install: document.getElementById('opt-auto-install').checked,
    typosquatting_protection: document.getElementById('opt-typo').checked,
    yara_enabled: document.getElementById('opt-yara').checked,
    clamav_enabled: document.getElementById('opt-clamav')?.checked ?? true,
    proc_scan_enabled: document.getElementById('opt-proc')?.checked ?? true,
    sandbox_builds: document.getElementById('opt-sandbox')?.checked ?? false,
    threat_intel_enabled: document.getElementById('opt-intel').checked,
    block_threshold: document.getElementById('hook-threshold').value,
    language: lang
  };
  try {
    const autoStatus = await invoke('save_settings_cmd', { settings: updated });
    syncSettingsForm(updated);
    document.getElementById('autoscan-status-banner').textContent = autoStatus.message;
    await refreshHookPreview();
    if (lastScan) renderScanResult(lastScan);
    if (showMessage) showToast(`✓ ${autoStatus.message}`);
  } catch (err) {
    showToast(`${err}`);
  }
}

document.getElementById('save-settings-btn').addEventListener('click', () => persistCurrentSettings(true));

function formatRemaining(seconds) {
  const total = Math.max(0, Math.floor(seconds));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) {
    return lang === 'tr'
      ? `${h} sa ${String(m).padStart(2, '0')} dk`
      : `${h}h ${String(m).padStart(2, '0')}m`;
  }
  return `${m}:${String(s).padStart(2, '0')}`;
}

function pauseMessage(st) {
  if (!st || !st.active) return '';
  if (st.mode === 'timed' && typeof st.remaining_seconds === 'number') {
    return lang === 'tr'
      ? `Koruma duraklatıldı — kalan süre: ${formatRemaining(st.remaining_seconds)}`
      : `Protection paused — ${formatRemaining(st.remaining_seconds)} remaining`;
  }
  return lang === 'tr' ? (st.message_tr || '') : (st.message_en || '');
}

function renderPauseStatus() {
  const active = Boolean(pauseStatus?.active);
  const banner = document.getElementById('pause-banner');
  const bannerText = document.getElementById('pause-banner-text');
  const heroBanner = document.querySelector('.hero-shield-banner');
  const heroTitle = document.getElementById('hero-status-heading');
  const heroDesc = document.getElementById('hero-status-desc');
  const pauseBtn = document.getElementById('pause-protection-btn');
  const resumeBtn = document.getElementById('resume-protection-btn');
  if (active) {
    banner?.classList.remove('hidden');
    if (bannerText) bannerText.textContent = pauseMessage(pauseStatus);
    heroBanner?.classList.add('paused');
    if (heroTitle) heroTitle.textContent = t('pausedHeroTitle');
    if (heroDesc) heroDesc.textContent = `${pauseMessage(pauseStatus)} ${t('pausedHeroDesc')}`;
    pauseBtn?.classList.add('hidden');
    resumeBtn?.classList.remove('hidden');
  } else {
    banner?.classList.add('hidden');
    heroBanner?.classList.remove('paused');
    if (heroTitle) heroTitle.textContent = t('heroProtected');
    if (heroDesc) heroDesc.textContent = t('heroProtectedDesc');
    pauseBtn?.classList.remove('hidden');
    resumeBtn?.classList.add('hidden');
  }
  renderSidebarHookStatus();
}

async function refreshPauseStatus() {
  if (!invoke) return;
  try {
    pauseStatus = await invoke('get_pause_status_cmd');
    renderPauseStatus();
  } catch (_) {
    // Keep the current label when the backend command is unavailable
  }
}

function startPauseTicker() {
  if (pauseTicker) clearInterval(pauseTicker);
  pauseTicker = setInterval(() => {
    if (!pauseStatus?.active) return;
    if (pauseStatus.mode === 'timed' && typeof pauseStatus.until_epoch === 'number') {
      const remaining = pauseStatus.until_epoch - Math.floor(Date.now() / 1000);
      if (remaining <= 0) {
        refreshPauseStatus();
        return;
      }
      pauseStatus.remaining_seconds = remaining;
      renderPauseStatus();
    }
  }, 1000);
}

async function applyPauseChoice(mode, minutes) {
  if (!invoke) return;
  try {
    const payload = { mode };
    if (typeof minutes === 'number' && minutes > 0) payload.minutes = minutes;
    pauseStatus = await invoke('pause_protection_cmd', payload);
    renderPauseStatus();
    showToast(lang === 'tr' ? '⏸ Korumayı duraklattınız.' : '⏸ Protection paused.');
  } catch (err) {
    showToast(`${err}`);
  }
}

async function resumeProtection() {
  if (!invoke) return;
  try {
    pauseStatus = await invoke('resume_protection_cmd');
    renderPauseStatus();
    showToast(`✓ ${t('pauseResumedMsg')}`);
  } catch (err) {
    showToast(`${err}`);
  }
}

document.getElementById('pause-protection-btn')?.addEventListener('click', () => {
  document.getElementById('pause-dialog')?.showModal();
});
document.querySelectorAll('.pause-option').forEach(btn => {
  btn.addEventListener('click', async () => {
    const mode = btn.dataset.pauseMode;
    const minutes = btn.dataset.pauseMinutes ? Number(btn.dataset.pauseMinutes) : undefined;
    document.getElementById('pause-dialog')?.close();
    await applyPauseChoice(mode, minutes);
  });
});
document.getElementById('resume-protection-btn')?.addEventListener('click', resumeProtection);
document.getElementById('pause-banner-resume-btn')?.addEventListener('click', resumeProtection);

function renderAppUpdateInfo(info, notifyIfUpToDate = false) {
  if (!info) return;
  const banner = document.getElementById('app-update-banner');
  const bannerText = document.getElementById('app-update-banner-text');
  const statusDesc = document.getElementById('app-update-status-desc');
  const settingsApplyBtn = document.getElementById('apply-app-update-settings-btn');
  const homeStatusDesc = document.getElementById('home-update-status-desc');
  const homeApplyBtn = document.getElementById('home-apply-update-btn');
  const homeRestartBtn = document.getElementById('home-restart-btn');
  const homeVersionLabel = document.getElementById('home-version-label');
  const sourceLabel = info.aur_published ? 'AUR / GitHub' : 'GitHub Releases';
  if (homeVersionLabel && info.current_version) {
    homeVersionLabel.textContent = `AurShield v${info.current_version}`;
  }

  if (info.update_available) {
    pendingAppUpdate = info;
    const msg = lang === 'tr'
      ? `Yeni AurShield sürümü hazır: v${info.current_version} → v${info.latest_version} (${sourceLabel})`
      : `New AurShield release available: v${info.current_version} → v${info.latest_version} (${sourceLabel})`;
    if (bannerText) bannerText.textContent = msg;
    if (statusDesc) statusDesc.textContent = msg;
    if (homeStatusDesc) homeStatusDesc.textContent = msg;
    banner?.classList.remove('hidden');
    settingsApplyBtn?.classList.remove('hidden');
    homeApplyBtn?.classList.remove('hidden');
    homeRestartBtn?.classList.add('hidden');
    showToast(`⬆ ${msg}`);
  } else {
    pendingAppUpdate = null;
    banner?.classList.add('hidden');
    settingsApplyBtn?.classList.add('hidden');
    homeApplyBtn?.classList.add('hidden');
    const okMsg = lang === 'tr'
      ? `✓ AurShield güncel (v${info.current_version} · ${sourceLabel}).`
      : `✓ AurShield is up to date (v${info.current_version} · ${sourceLabel}).`;
    if (statusDesc) statusDesc.textContent = okMsg;
    if (homeStatusDesc) homeStatusDesc.textContent = okMsg;
    if (notifyIfUpToDate) showToast(okMsg);
  }
}

async function runManualAppUpdateCheck() {
  if (!invoke) return;
  const btn = document.getElementById('check-app-update-btn');
  const homeBtn = document.getElementById('home-check-update-btn');
  if (btn) btn.disabled = true;
  if (homeBtn) homeBtn.disabled = true;
  showToast(lang === 'tr' ? 'GitHub & AUR güncellemeleri kontrol ediliyor...' : 'Checking GitHub & AUR for updates...');
  try {
    const info = await invoke('check_app_update_cmd', { force: true });
    renderAppUpdateInfo(info, true);
  } catch (err) {
    showToast(`${err}`);
  } finally {
    if (btn) btn.disabled = false;
    if (homeBtn) homeBtn.disabled = false;
  }
}

async function triggerApplyAppUpdate() {
  if (!invoke || !pendingAppUpdate) return;
  const b1 = document.getElementById('app-update-apply-btn');
  const b2 = document.getElementById('apply-app-update-settings-btn');
  const b3 = document.getElementById('home-apply-update-btn');
  const r1 = document.getElementById('app-update-restart-btn');
  const r2 = document.getElementById('restart-app-settings-btn');
  const r3 = document.getElementById('home-restart-btn');
  const bannerText = document.getElementById('app-update-banner-text');
  const statusDesc = document.getElementById('app-update-status-desc');
  const homeStatusDesc = document.getElementById('home-update-status-desc');
  if (b1) b1.disabled = true;
  if (b2) b2.disabled = true;
  if (b3) b3.disabled = true;
  const startMsg = lang === 'tr'
    ? `AurShield v${pendingAppUpdate.latest_version} indiriliyor ve SHA-256 doğrulanıyor...`
    : `Downloading and verifying AurShield v${pendingAppUpdate.latest_version}...`;
  if (bannerText) bannerText.textContent = startMsg;
  if (statusDesc) statusDesc.textContent = startMsg;
  if (homeStatusDesc) homeStatusDesc.textContent = startMsg;
  showToast(startMsg);
  try {
    const msg = await invoke('apply_app_update_cmd', { info: pendingAppUpdate });
    if (bannerText) bannerText.textContent = `✓ ${msg}`;
    if (statusDesc) statusDesc.textContent = `✓ ${msg}`;
    if (homeStatusDesc) homeStatusDesc.textContent = `✓ ${msg}`;
    showToast(`✓ ${msg}`);
    if (msg.includes('yeniden başlat') || msg.includes('SHA-256')) {
      b1?.classList.add('hidden');
      b2?.classList.add('hidden');
      b3?.classList.add('hidden');
      r1?.classList.remove('hidden');
      r2?.classList.remove('hidden');
      r3?.classList.remove('hidden');
      const badge = document.getElementById('app-update-badge');
      if (badge) badge.textContent = lang === 'tr' ? 'KURULDU' : 'INSTALLED';
    }
  } catch (err) {
    const errText = `${err}`;
    if (bannerText) bannerText.textContent = `✕ ${errText}`;
    if (statusDesc) statusDesc.textContent = `✕ ${errText}`;
    if (homeStatusDesc) homeStatusDesc.textContent = `✕ ${errText}`;
    showToast(errText);
  } finally {
    if (b1) b1.disabled = false;
    if (b2) b2.disabled = false;
    if (b3) b3.disabled = false;
  }
}

async function triggerRestartApp() {
  if (!invoke) return;
  try {
    await invoke('restart_app_cmd');
  } catch (err) {
    showToast(`${err}`);
  }
}

document.getElementById('check-app-update-btn')?.addEventListener('click', runManualAppUpdateCheck);
document.getElementById('home-check-update-btn')?.addEventListener('click', runManualAppUpdateCheck);
document.getElementById('app-update-apply-btn')?.addEventListener('click', triggerApplyAppUpdate);
document.getElementById('apply-app-update-settings-btn')?.addEventListener('click', triggerApplyAppUpdate);
document.getElementById('home-apply-update-btn')?.addEventListener('click', triggerApplyAppUpdate);
document.getElementById('app-update-restart-btn')?.addEventListener('click', triggerRestartApp);
document.getElementById('restart-app-settings-btn')?.addEventListener('click', triggerRestartApp);
document.getElementById('home-restart-btn')?.addEventListener('click', triggerRestartApp);
document.getElementById('app-update-dismiss-btn')?.addEventListener('click', () => {
  document.getElementById('app-update-banner')?.classList.add('hidden');
});

function openHookSettingsFromCard() {
  switchView('settings');
  const hookBtn = document.getElementById('pkexec-install-hook-btn');
  if (hookBtn) {
    hookBtn.scrollIntoView({ behavior: 'smooth', block: 'center' });
    hookBtn.focus();
  }
}

document.getElementById('kpi-hook-card')?.addEventListener('click', openHookSettingsFromCard);
document.getElementById('kpi-hook-card')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openHookSettingsFromCard(); }
});
document.getElementById('sidebar-status-card')?.addEventListener('click', openHookSettingsFromCard);
document.getElementById('sidebar-status-card')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openHookSettingsFromCard(); }
});

document.getElementById('add-trusted-pkg-btn')?.addEventListener('click', () => {
  const inp = document.getElementById('whitelist-pkg-input');
  const val = inp.value.trim();
  if (!val) return;
  if (!(currentSettings.trusted_packages || []).includes(val)) {
    currentSettings.trusted_packages = [...(currentSettings.trusted_packages || []), val];
    inp.value = '';
    persistCurrentSettings(false);
    showToast(`✓ '${val}' güvenilenlere eklendi.`);
  }
});

document.getElementById('add-exclude-path-btn')?.addEventListener('click', () => {
  const inp = document.getElementById('exclude-path-input');
  const val = inp.value.trim();
  if (!val) return;
  if (!(currentSettings.excluded_paths || []).includes(val)) {
    currentSettings.excluded_paths = [...(currentSettings.excluded_paths || []), val];
    inp.value = '';
    persistCurrentSettings(false);
    showToast(`✓ '${val}' taramadan hariç tutuldu.`);
  }
});

document.getElementById('trust-pkg-btn')?.addEventListener('click', () => {
  if (!lastScan?.report?.target) return;
  const pkg = lastScan.report.target;
  const list = currentSettings.trusted_packages || [];
  if (list.some(p => p.toLowerCase() === pkg.toLowerCase())) {
    currentSettings.trusted_packages = list.filter(p => p.toLowerCase() !== pkg.toLowerCase());
    showToast(`'${pkg}' güvenilenlerden çıkarıldı.`);
  } else {
    currentSettings.trusted_packages = [...list, pkg];
    showToast(`✓ '${pkg}' güvenilen uygulamalara eklendi.`);
  }
  persistCurrentSettings(false);
});

document.getElementById('test-notify-btn')?.addEventListener('click', async () => {
  if (!invoke) return;
  const ok = await invoke('test_notification_cmd');
  showToast(ok ? '✓ Masaüstü bildirimi gönderildi.' : 'notify-send bulunamadı (libnotify gerekli).');
});

document.getElementById('pkexec-install-hook-btn')?.addEventListener('click', async () => {
  if (!invoke) return;
  const threshold = document.getElementById('hook-threshold').value;
  try {
    const msg = await invoke('install_hook_pkexec_cmd', { failOn: threshold });
    showToast(`✓ ${msg}`);
    await init();
  } catch (err) {
    showToast(`${err}`);
  }
});

document.getElementById('pkexec-remove-hook-btn')?.addEventListener('click', async () => {
  if (!invoke) return;
  try {
    const msg = await invoke('uninstall_hook_pkexec_cmd');
    showToast(`✓ ${msg}`);
    await init();
  } catch (err) {
    showToast(`${err}`);
  }
});

function renderSidebarHookStatus() {
  const dot = document.getElementById('sidebar-dot');
  const titleEl = document.getElementById('sidebar-status-title');
  const kpiHook = document.getElementById('kpi-hook-val');
  const kpiNote = document.getElementById('kpi-hook-note');
  if (!dot || !titleEl || !kpiHook) return;
  if (pauseStatus?.active) {
    dot.classList.add('warn');
    titleEl.textContent = t('pausedTitle');
    kpiHook.textContent = lang === 'tr' ? 'Duraklatıldı' : 'Paused';
    kpiHook.style.color = 'var(--warning)';
    if (kpiNote) {
      kpiNote.textContent = lang === 'tr' ? 'Koruma duraklatıldı' : 'Protection paused';
      kpiNote.style.color = 'var(--warning)';
    }
    return;
  }
  if (lastHookInstalled) {
    dot.classList.remove('warn');
    titleEl.textContent = t('protectedTitle');
    kpiHook.textContent = lang === 'tr' ? 'Açık' : 'Active';
    kpiHook.style.color = 'var(--success)';
    if (kpiNote) {
      kpiNote.textContent = t('kpiProtectionNote');
      kpiNote.style.color = 'var(--muted)';
    }
  } else {
    dot.classList.add('warn');
    titleEl.textContent = t('unprotectedTitle');
    kpiHook.textContent = lang === 'tr' ? 'Kurulmadı' : 'Inactive';
    kpiHook.style.color = 'var(--warning)';
    if (kpiNote) {
      kpiNote.textContent = lang === 'tr' ? 'Etkinleştirmek için tıklayın →' : 'Click to enable →';
      kpiNote.style.color = 'var(--primary)';
    }
  }
}

// Translations & Event Bindings
function applyTranslations() {
  document.documentElement.lang = lang;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.dataset.i18n;
    if (I18N[lang][k]) el.textContent = I18N[lang][k];
  });
  document.getElementById('lang-btn').textContent = lang === 'tr' ? 'TR / EN' : 'EN / TR';
  renderSidebarHookStatus();
  if (lastScan) renderScanResult(lastScan);
  if (lastAvReport) renderAvReport(lastAvReport);
  if (lastCustomReport) renderPlainReasons(document.getElementById('custom-findings'), lastCustomReport.findings, false);
  renderPauseStatus();
}

document.getElementById('lang-btn').addEventListener('click', () => {
  lang = lang === 'tr' ? 'en' : 'tr';
  applyTranslations();
});

document.getElementById('home-search-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = document.getElementById('home-search-input').value.trim();
  if (q) runAurScan(q);
});
document.getElementById('scan-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = document.getElementById('pkg-input').value.trim();
  if (q) runAurScan(q);
});
document.querySelectorAll('.quick-pkg').forEach(btn => btn.addEventListener('click', () => runAurScan(btn.dataset.pkg)));

const riskDialog = document.getElementById('risk-confirm-dialog');
document.getElementById('launch-install-btn').addEventListener('click', () => {
  if (!lastScan) return;
  const v = lastScan.report.verdict;
  if (v === 'high' || v === 'critical') riskDialog.showModal();
  else invoke?.('launch_safe_install_cmd', { package: lastScan.report.target, helper: null }).then(m => showToast(`✓ ${m}`)).catch(e => showToast(`${e}`));
});
riskDialog.addEventListener('close', () => {
  const val = riskDialog.returnValue;
  riskDialog.returnValue = '';
  if (val === 'proceed' && lastScan) {
    invoke?.('launch_safe_install_cmd', { package: lastScan.report.target, helper: null }).then(m => showToast(`✓ ${m}`)).catch(e => showToast(`${e}`));
  }
});

document.getElementById('inspect-diff-btn').addEventListener('click', () => {
  if (lastScan?.report?.target) runDiffScan(lastScan.report.target);
});

document.getElementById('inspect-source-btn').addEventListener('click', () => {
  if (!lastScan) return;
  const dialog = document.getElementById('source-dialog');
  const box = document.getElementById('source-lines');
  const flagged = new Set(lastScan.report.findings.filter(f => f.line).map(f => `${f.file}:${f.line}`));
  let html = '';
  for (const [fname, content] of Object.entries(lastScan.files)) {
    html += `<div style="padding:6px 4px;font-weight:700;color:var(--primary);">${escapeHtml(fname)}</div>`;
    content.split('\n').forEach((line, i) => {
      const ln = i + 1;
      html += `<div class="src-line ${flagged.has(`${fname}:${ln}`) ? 'flagged' : ''}"><span class="src-ln">${ln}</span><span>${escapeHtml(line)}</span></div>`;
    });
  }
  document.getElementById('source-dialog-title').textContent = `${lastScan.report.target} — ${lang === 'tr' ? 'Kurulum Kaynağı' : 'Install Source'}`;
  box.innerHTML = html;
  dialog.showModal();
});

document.getElementById('refresh-updates-btn').addEventListener('click', async () => {
  if (!invoke) return;
  const tbody = document.getElementById('updates-tbody');
  tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">${t('scanning')}</td></tr>`;
  try {
    const items = await invoke('list_pending_updates_cmd', { helper: null });
    const risky = items.filter(x => x.report && (x.report.verdict === 'high' || x.report.verdict === 'critical')).length;
    const navBadge = document.getElementById('updates-nav-badge');
    if (risky > 0) { navBadge.textContent = String(risky); navBadge.classList.remove('hidden'); }
    else navBadge.classList.add('hidden');

    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="color:var(--success);">✓ ${lang === 'tr' ? 'Tüm uygulamalarınız güncel.' : 'All apps are up to date.'}</td></tr>`;
      return;
    }
    tbody.innerHTML = items.map(item => {
      const trust = item.report ? Math.max(0, 100 - item.report.score) : '—';
      const vi = item.report ? verdictInfo(item.report.verdict, item.name) : { pill: 'Hata', pillClass: 'badge-warn' };
      return `<tr><th scope="row">${escapeHtml(item.name)}</th><td style="color:var(--muted);font-family:var(--font-mono);font-size:12px;">${escapeHtml(item.from_version)} → ${escapeHtml(item.to_version)}</td><td><span class="badge ${vi.pillClass}">${vi.pill}</span></td><td style="font-weight:700;">${trust}/100</td><td><button type="button" class="btn btn-sm update-diff-btn" data-pkg="${escapeHtml(item.name)}">${lang === 'tr' ? 'İncele' : 'Inspect'}</button></td></tr>`;
    }).join('');
    document.querySelectorAll('.update-diff-btn').forEach(b => b.addEventListener('click', () => runDiffScan(b.dataset.pkg)));
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">${escapeHtml(err)}</td></tr>`;
  }
});

document.getElementById('refresh-vault-btn').addEventListener('click', refreshVaultAndHistory);

document.getElementById('hash-pick-file-btn')?.addEventListener('click', () => pickPathIntoInput('hash-file-input', false));

document.getElementById('hash-check-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  if (!invoke) return;
  const filePath = document.getElementById('hash-file-input').value.trim();
  if (!filePath) return;
  const box = document.getElementById('hash-result-box');
  box.classList.remove('hidden');
  box.innerHTML = `<span style="color:var(--muted);">${t('scanning')}</span>`;
  try {
    const s = await invoke('check_file_hash_cmd', { filePath });
    const danger = s.findings && s.findings.length > 0;
    box.innerHTML = `<div class="reason-head"><h5 class="reason-title" style="color:${danger ? 'var(--error)' : 'var(--success)'};">${danger ? '⚠ Tehlikeli dosya eşleşmesi!' : '✓ Bilinen zararlı kaydı bulunamadı'}</h5><div style="display:flex;align-items:center;gap:8px;"><span class="badge ${danger ? 'badge-danger' : 'badge-safe'}">${danger ? 'TEHLİKELİ' : 'TEMİZ'}</span><button type="button" class="btn-icon-close hash-close-btn" aria-label="Kapat" title="Kapat">✕</button></div></div><p class="reason-explain">MalwareBazaar: <strong>${escapeHtml(s.malwarebazaar_status)}</strong> · VirusTotal: <strong>${escapeHtml(s.virustotal_status)}</strong></p><details class="tech-drawer"><summary>SHA-256</summary><pre class="code-box">${escapeHtml(s.sha256)}</pre></details>`;
    box.querySelector('.hash-close-btn')?.addEventListener('click', () => {
      box.classList.add('hidden');
      box.innerHTML = '';
    });
  } catch (err) {
    box.innerHTML = `<div class="reason-head"><span style="color:var(--error);">${escapeHtml(err)}</span><button type="button" class="btn-icon-close hash-close-btn" aria-label="Kapat" title="Kapat">✕</button></div>`;
    box.querySelector('.hash-close-btn')?.addEventListener('click', () => {
      box.classList.add('hidden');
      box.innerHTML = '';
    });
  }
});

document.getElementById('custom-scan-btn').addEventListener('click', async () => {
  if (!invoke) return;
  const filename = document.getElementById('custom-filename').value;
  const content = document.getElementById('custom-code').value;
  try {
    const report = await invoke('scan_custom_text_cmd', { filename, content });
    lastCustomReport = report;
    const vi = verdictInfo(report.verdict, filename);
    const pill = document.getElementById('custom-pill');
    pill.textContent = `${Math.max(0, 100 - report.score)}/100 · ${vi.pill}`;
    pill.className = `badge ${vi.pillClass}`;
    pill.classList.remove('hidden');
    document.getElementById('custom-close-btn')?.classList.remove('hidden');
    renderPlainReasons(document.getElementById('custom-findings'), report.findings, false);
  } catch (err) { showToast(`${err}`); }
});

document.getElementById('custom-close-btn')?.addEventListener('click', () => {
  lastCustomReport = null;
  document.getElementById('custom-pill')?.classList.add('hidden');
  document.getElementById('custom-close-btn')?.classList.add('hidden');
  const box = document.getElementById('custom-findings');
  if (box) box.innerHTML = '';
});

async function refreshHookPreview() {
  const threshold = document.getElementById('hook-threshold').value;
  if (invoke) {
    const text = await invoke('generate_hook_cmd', { failOn: threshold });
    document.getElementById('hook-preview').textContent = text;
  }
  document.getElementById('hook-install-cmd').textContent =
    `sudo mkdir -p /etc/pacman.d/hooks && aurshield hook generate | sed 's/--fail-on high/--fail-on ${threshold}/' | sudo tee /etc/pacman.d/hooks/00-aurshield.hook`;
}

document.getElementById('hook-threshold').addEventListener('change', refreshHookPreview);
document.getElementById('copy-hook-btn').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(document.getElementById('hook-preview').textContent); showToast('✓ Kopyalandı'); } catch {}
});

async function init() {
  applyTranslations();
  if (!invoke) return;
  try {
    const [status, savedSettings, autoStatus, initialPause] = await Promise.all([
      invoke('get_system_status_cmd'),
      invoke('get_settings_cmd'),
      invoke('get_autoscan_status_cmd'),
      invoke('get_pause_status_cmd').catch(() => null)
    ]);
    if (savedSettings.language === 'en' || savedSettings.language === 'tr') {
      lang = savedSettings.language;
      applyTranslations();
    }
    syncSettingsForm(savedSettings);
    document.getElementById('autoscan-status-banner').textContent = autoStatus.message;
    if (initialPause) {
      pauseStatus = initialPause;
    }
    renderPauseStatus();
    startPauseTicker();

    const helper = status.detected_helper || 'paru';
    document.getElementById('kpi-distro-val').textContent = status.distro;
    document.getElementById('kpi-helper-note').textContent = `${helper} hazır`;
    document.getElementById('sidebar-status-sub').textContent = `${status.distro} · ${helper}`;

    const chipBox = document.getElementById('detected-stores-chips');
    if (chipBox) {
      const storeBadges = (status.detected_stores || []).map(
        s => `<span class="badge badge-safe">✓ ${escapeHtml(s)}</span>`
      );
      const repoBadges = (status.third_party_repos || []).map(r =>
        `<span class="badge ${r.signature_disabled ? 'badge-warn' : 'badge-info'}">${r.signature_disabled ? '! ' : ''}[${escapeHtml(r.name)}]</span>`
      );
      const engineBadges = [];
      const sig = status.sig_db_status;
      if (sig) {
        const totalIocs = (sig.hash_count || 0) + (sig.bad_ip_count || 0) + (sig.bad_domain_count || 0);
        const label = totalIocs <= 1 && !bgDbSyncDone && savedSettings.auto_update_signatures !== false
          ? (lang === 'tr' ? 'İmza DB (Güncelleniyor...)' : 'Sig DB (Updating...)')
          : `${lang === 'tr' ? 'İmza DB' : 'Sig DB'} (${totalIocs.toLocaleString()})`;
        engineBadges.push(`<span class="badge badge-safe">✓ ${label}</span>`);
      }
      if (status.yara_rule_count) {
        engineBadges.push(`<span class="badge badge-info">YARA (${status.yara_rule_count})</span>`);
      }
      if (status.clamav_status?.database_ready) {
        engineBadges.push(`<span class="badge badge-safe">✓ ClamAV 8M+</span>`);
      }
      if (status.watch_status?.active) {
        engineBadges.push(`<span class="badge badge-safe">✓ ${lang === 'tr' ? 'Gerçek Zamanlı Koruma' : 'Real-Time Watch'}</span>`);
      } else if (status.watch_status?.service_installed) {
        engineBadges.push(`<span class="badge badge-info">${lang === 'tr' ? 'Gerçek Zamanlı (Kurulu)' : 'Real-Time (Installed)'}</span>`);
      }
      if (status.sandbox_backend || status.bwrap_available) {
        const sbLabel = status.bwrap_available
          ? '✓ Sandbox (bwrap)'
          : (lang === 'tr' ? '✓ Dahili Sandbox' : '✓ Built-in Sandbox');
        engineBadges.push(`<span class="badge badge-safe">${sbLabel}</span>`);
      }
      chipBox.innerHTML = [...storeBadges, ...repoBadges, ...engineBadges].join('');
    }
    const watchDesc = document.getElementById('watch-status-desc');
    if (watchDesc && status.watch_status) {
      const ws = status.watch_status;
      const rtToggle = document.getElementById('opt-realtime-watch');
      if (rtToggle && ws.enabled && !rtToggle.checked) {
        rtToggle.checked = true;
        currentSettings.realtime_watch_enabled = true;
      }
      const pathPreview = (ws.paths || []).slice(0, 4).join(', ');
      watchDesc.textContent = ws.active
        ? (lang === 'tr'
          ? `Aktif (inotify): ${pathPreview}${(ws.paths || []).length > 4 ? ' …' : ''} anlık izleniyor.`
          : `Active (inotify): watching ${pathPreview}${(ws.paths || []).length > 4 ? ' …' : ''}.`)
        : `${t('setRealtimeWatchDesc')} (${ws.message})`;
    }
    const clamDesc = document.getElementById('clamav-status-desc');
    if (clamDesc && status.sig_db_status) {
      const s = status.sig_db_status;
      const builtInMsg = lang === 'tr'
        ? `Yerleşik İmza DB: ${s.hash_count.toLocaleString()} SHA-256, ${s.bad_ip_count.toLocaleString()} C2 IP, ${s.bad_domain_count.toLocaleString()} zararlı alan adı${s.last_updated ? ` (Güncelleme: ${s.last_updated})` : ' (Arka planda güncelleniyor...)'}.`
        : `Built-in Sig DB: ${s.hash_count.toLocaleString()} SHA-256, ${s.bad_ip_count.toLocaleString()} C2 IPs, ${s.bad_domain_count.toLocaleString()} bad domains${s.last_updated ? ` (Updated: ${s.last_updated})` : ''}.`;
      const clamExtra = status.clamav_status?.installed
        ? ` · ClamAV: ${status.clamav_status.message}`
        : (lang === 'tr' ? ' · Ek yazılım gerekmez (ClamAV isteğe bağlı).' : ' · Zero extra packages required (ClamAV optional).');
      clamDesc.textContent = builtInMsg + clamExtra;
    }
    const sbDesc = document.getElementById('sandbox-status-desc');
    if (sbDesc && status.sandbox_backend) {
      sbDesc.textContent = lang === 'tr'
        ? `Aktif motor: ${status.sandbox_backend} — AUR paketlerini ağsız ve ~/.ssh gizli şekilde derler (ek paket gerekmez).`
        : `Active engine: ${status.sandbox_backend} — builds AUR packages offline with isolated $HOME (no extra package required).`;
    }

    if (status.home_dir) {
      const quickChips = document.getElementById('manual-quick-chips');
      const h = status.home_dir.replace(/\/+$/, '');
      const dlDir = (status.downloads_dir || `${h}/Downloads`).replace(/\/+$/, '');
      const manualInput = document.getElementById('av-manual-input');
      if (manualInput) {
        manualInput.placeholder = `${dlDir} ${lang === 'tr' ? 'veya' : 'or'} /tmp`;
      }
      if (quickChips) {
        const items = [
          { label: lang === 'tr' ? 'İndirilenler' : 'Downloads', path: dlDir },
          ...(status.apps_dir ? [{ label: status.apps_dir.split('/').pop() || 'Applications', path: status.apps_dir }] : []),
          { label: 'HOME', path: h },
          { label: '/tmp', path: '/tmp' },
          { label: '/usr/local/bin', path: '/usr/local/bin' },
          { label: '/etc/cron.d', path: '/etc/cron.d' }
        ];
        quickChips.innerHTML = `<span data-i18n="quickFolders">${t('quickFolders')}</span>` +
          items.map(i => `<button type="button" class="chip manual-shortcut" data-path="${escapeHtml(i.path)}">${escapeHtml(i.label)}</button>`).join('');
        bindManualShortcuts();
      }
    }

    lastHookInstalled = Boolean(status.hook_installed);
    renderSidebarHookStatus();
    await refreshHookPreview();
    await refreshVaultAndHistory();
  } catch (err) {
    showToast(`${err}`);
  }
}

let bgDbSyncDone = false;

window.__TAURI__?.event?.listen?.('sig-db-updated', () => {
  bgDbSyncDone = true;
  init();
});

window.__TAURI__?.event?.listen?.('app-update-checked', (ev) => {
  if (ev?.payload) renderAppUpdateInfo(ev.payload, true);
});

window.__TAURI__?.event?.listen?.('tray-start-quick-scan', () => {
  startAntivirusScan('quick');
});

window.__TAURI__?.event?.listen?.('pause-status-changed', (ev) => {
  if (ev?.payload) {
    pauseStatus = ev.payload;
    renderPauseStatus();
  } else {
    refreshPauseStatus();
  }
});

window.__TAURI__?.event?.listen?.('av-scan-progress', (ev) => {
  if (ev?.payload) updateLiveScanProgress(ev.payload);
});

window.__TAURI__?.event?.listen?.('app-update-progress', (ev) => {
  const p = ev?.payload;
  if (!p || !p.message) return;
  const label = `${p.message} (${p.percent || 0}%)`;
  const bannerText = document.getElementById('app-update-banner-text');
  const statusDesc = document.getElementById('app-update-status-desc');
  if (bannerText) bannerText.textContent = label;
  if (statusDesc) statusDesc.textContent = label;
});

async function loadAppVersion() {
  try {
    const version = await invoke('get_app_version');
    const el = document.getElementById('app-version');
    if (el && version) {
      el.textContent = `AurShield v${version} (Beta)`;
    }
    const homeVersion = document.getElementById('home-version-label');
    if (homeVersion && version) {
      homeVersion.textContent = `AurShield v${version}`;
    }
  } catch (_) {
    // Keep the neutral fallback label when running outside the Tauri shell
  }
}

loadAppVersion();
init();
