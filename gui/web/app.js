const invoke = window.__TAURI__?.core?.invoke;

let lang = 'tr';
let lastScan = null;
let lastCustomReport = null;

const I18N = {
  tr: {
    tagline: 'Güvenlik Kalkanı',
    navHome: 'Genel Bakış',
    navScan: 'Uygulama Tara',
    navUpdates: 'Güncelleme Kalkanı',
    navFiles: 'Dosya Kontrolü',
    navSettings: 'Koruma Ayarları',
    protectedTitle: 'Koruma Aktif',
    unprotectedTitle: 'Kısmi Koruma',
    homeTitle: 'Güvenlik Özeti',
    homeSubtitle: "AUR'dan uygulama yüklerken ve güncellerken zararlı yazılımlara karşı tek tıkla koruma.",
    heroProtected: 'Bilgisayarınız Kurulum Kalkanı ile Korunuyor',
    heroProtectedDesc: 'Herhangi bir AUR uygulamasını kurmadan önce aşağıdan adını yazarak güvenli olup olmadığını 2 saniyede öğrenebilirsiniz.',
    ctaScanApp: 'Uygulama Tara',
    ctaCheckUpdates: 'Güncellemeleri Denetle',
    checkNow: 'Güvenli mi?',
    kpiProtection: 'Otomatik Kurulum Kalkanı',
    kpiProtectionNote: 'Zararlı kurulumları başlamadan durdurur',
    kpiRules: 'Aktif Tehdit Kuralı',
    kpiRulesNote: 'Bilgi hırsızı, arka kapı, sahte uygulama & YARA',
    kpiEnv: 'Sistem Ortamı',
    scanTitle: 'Uygulama Güvenlik Kontrolü',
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
    updatesTitle: 'Güncelleme Kalkanı',
    updatesSubtitle: 'Bekleyen uygulama güncellemelerinde şüpheli kaynak değişikliği veya sonradan eklenen zararlı kod olup olmadığını denetler.',
    scanUpdatesBtn: 'Güncellemeleri Denetle',
    colApp: 'Uygulama',
    colVersion: 'Sürüm',
    colSafety: 'Güvenlik Durumu',
    colTrust: 'Güven Puanı',
    colAction: 'Detay',
    updatesHint: 'Bilgisayarınızdaki bekleyen AUR güncellemelerini kontrol etmek için "Güncellemeleri Denetle" butonuna tıklayın.',
    diffExplain: 'Önceki sürüm ile yeni sürüm arasındaki güvenlik farkları:',
    showRawDiff: 'Gelişmiş: Satır satır teknik farkı (diff) göster',
    filesTitle: 'İndirilen Dosya Kontrolü',
    filesSubtitle: 'İnternetten indirdiğiniz bir uygulama paketini veya dosyayı küresel zararlı yazılım veritabanlarında (MalwareBazaar / VirusTotal) sorgulayın.',
    hashCheckTitle: 'Dosya Virüs & İtibar Sorgusu',
    hashCheckDesc: 'Dosya internete yüklenmez — yalnızca dijital parmak izi (SHA-256) kontrol edilir.',
    checkFileBtn: 'Dosyayı Kontrol Et',
    advancedScriptSummary: 'Gelişmiş: Manuel kurulum betiği (PKGBUILD / .install) test et',
    runScriptCheck: 'Betiği Tara',
    settingsTitle: 'Koruma Ayarları',
    settingsSubtitle: "AurShield'in kurulum ve güncellemeler sırasında sizi nasıl koruyacağını özelleştirin.",
    setAutoBlock: 'Tehlikeli Uygulamaları Otomatik Engelle',
    setAutoBlockDesc: 'Yüksek veya kritik risk tespit edildiğinde kurulum başlamadan önce onayınızı ister.',
    setTypo: 'Sahte / Taklit Uygulama Koruması',
    setTypoDesc: 'Popüler programların adını taklit eden zararlı paketleri uyarır.',
    setStrictness: 'Koruma Hassasiyeti',
    setStrictnessDesc: 'Hangi risk düzeyinde otomatik uyarı ve engelleme devreye girsin?',
    advancedHookSummary: 'Gelişmiş: Pacman sistem kancası (ALPM Hook) ve özel YARA kuralları',
    copyBtn: 'Kopyala',
    flaggedLinesNote: 'Riskli bulunan satırlar kırmızı ile işaretlenir.',
    riskConfirmTitle: 'Bu Uygulamayı Kurmanız Önerilmez',
    riskConfirmBody: 'AurShield bu uygulamada bilgisayarınıza veya hesaplarınıza zarar verebilecek ciddi tehditler tespit etti. Yine de devam etmek istediğinize emin misiniz?',
    cancelSafe: 'Vazgeç ve Güvende Kal',
    proceedRisky: 'Riski Bilerek Kur',
    techEvidence: 'Teknik kanıtı ve kod satırını gör',
    cleanSummary: 'Bu uygulamada zararlı yazılım, gizli veri sızdırma veya şüpheli bir kurulum adımı bulunmadı. Güvenle kurabilirsiniz.'
  },
  en: {
    tagline: 'Security Shield',
    navHome: 'Overview',
    navScan: 'Scan App',
    navUpdates: 'Update Shield',
    navFiles: 'File Check',
    navSettings: 'Protection',
    protectedTitle: 'Protection Active',
    unprotectedTitle: 'Partial Protection',
    homeTitle: 'Security Overview',
    homeSubtitle: 'One-click protection against malicious AUR apps and compromised updates.',
    heroProtected: 'Your PC is Protected by AurShield',
    heroProtectedDesc: 'Before installing any AUR app, type its name below to check if it is safe in seconds.',
    ctaScanApp: 'Scan an App',
    ctaCheckUpdates: 'Check Updates',
    checkNow: 'Is it safe?',
    kpiProtection: 'Install Shield',
    kpiProtectionNote: 'Blocks dangerous installs before they start',
    kpiRules: 'Active Threat Rules',
    kpiRulesNote: 'Infostealers, backdoors, lookalikes & YARA',
    kpiEnv: 'System',
    scanTitle: 'App Safety Check',
    scanSubtitle: 'Check if an application is trustworthy in plain language before installing it.',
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
    filesTitle: 'Downloaded File Check',
    filesSubtitle: 'Verify any downloaded package or binary against MalwareBazaar & VirusTotal threat feeds.',
    hashCheckTitle: 'File Reputation Lookup',
    hashCheckDesc: 'Files are never uploaded — only their SHA-256 fingerprint is checked.',
    checkFileBtn: 'Check File',
    advancedScriptSummary: 'Advanced: Manually test a PKGBUILD / .install script',
    runScriptCheck: 'Scan Script',
    settingsTitle: 'Protection Settings',
    settingsSubtitle: 'Customize how AurShield protects your installs and updates.',
    setAutoBlock: 'Automatically Block Dangerous Apps',
    setAutoBlockDesc: 'Asks for explicit confirmation before allowing high or critical risk apps.',
    setTypo: 'Fake / Lookalike App Protection',
    setTypoDesc: 'Warns you when a package mimics the name of a popular app.',
    setStrictness: 'Protection Sensitivity',
    setStrictnessDesc: 'Choose which risk level triggers automatic blocking.',
    advancedHookSummary: 'Advanced: Pacman ALPM Hook & custom YARA rules',
    copyBtn: 'Copy',
    flaggedLinesNote: 'Risky lines are highlighted in red.',
    riskConfirmTitle: 'Installing This App Is Not Recommended',
    riskConfirmBody: 'AurShield detected serious threats that could harm your PC or steal personal data. Are you sure you want to continue?',
    cancelSafe: 'Cancel & Stay Safe',
    proceedRisky: 'Install at Own Risk',
    techEvidence: 'View technical evidence & code',
    cleanSummary: 'No malware, hidden data theft, or suspicious install steps were found. Safe to install.'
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
  el._timer = setTimeout(() => el.classList.add('hidden'), 3200);
}

// Navigation Controller
const navButtons = Array.from(document.querySelectorAll('.nav-btn'));
const viewSections = Array.from(document.querySelectorAll('.view-section'));

function switchView(viewName) {
  navButtons.forEach(btn => {
    const active = btn.dataset.view === viewName;
    if (active) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });
  viewSections.forEach(sec => {
    sec.hidden = sec.id !== `view-${viewName}`;
  });
}

navButtons.forEach(btn => {
  btn.addEventListener('click', () => switchView(btn.dataset.view));
});

document.querySelectorAll('[data-jump]').forEach(btn => {
  btn.addEventListener('click', () => switchView(btn.dataset.jump));
});

// Human-friendly Verdict Mapper (Converts internal risk score 0..100 to intuitive Trust Score 100..0)
function verdictInfo(verdict, targetName) {
  const tr = lang === 'tr';
  if (verdict === 'critical') {
    return {
      cardClass: 'state-danger',
      pillClass: 'badge-danger',
      stroke: 'var(--error)',
      pill: tr ? 'TEHLİKELİ — KURMAYIN' : 'DANGEROUS — DO NOT INSTALL',
      headline: tr ? `'${targetName}' ciddi güvenlik tehdidi içeriyor` : `'${targetName}' contains serious security threats`,
      sub: tr ? 'Bu uygulama bilgisayarınızdan veri çalabilir veya izniniz olmadan gizli komut çalıştırabilir.' : 'This app may steal personal data or run hidden malicious commands.'
    };
  }
  if (verdict === 'high') {
    return {
      cardClass: 'state-danger',
      pillClass: 'badge-danger',
      stroke: 'var(--error)',
      pill: tr ? 'YÜKSEK RİSK — ÖNERİLMEZ' : 'HIGH RISK — NOT RECOMMENDED',
      headline: tr ? `'${targetName}' güvenli görünmüyor` : `'${targetName}' looks unsafe`,
      sub: tr ? 'Şüpheli davranışlar veya sahte uygulama belirtileri bulundu. Emin değilseniz kurmayın.' : 'Suspicious behavior or lookalike signals were found. Do not install unless verified.'
    };
  }
  if (verdict === 'medium') {
    return {
      cardClass: 'state-warn',
      pillClass: 'badge-warn',
      stroke: 'var(--warning)',
      pill: tr ? 'DİKKATLİ OLUN' : 'PROCEED WITH CAUTION',
      headline: tr ? `'${targetName}' için bazı uyarılar var` : `'${targetName}' has a few warnings`,
      sub: tr ? 'Doğrudan virüs bulunmadı ancak dosya doğrulaması veya topluluk güveni zayıf.' : 'No direct malware found, but verification or community trust is limited.'
    };
  }
  return {
    cardClass: 'state-safe',
    pillClass: 'badge-safe',
    stroke: 'var(--success)',
    pill: tr ? 'GÜVENLE KURABİLİRSİNİZ' : 'SAFE TO INSTALL',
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

function renderPlainReasons(container, findings) {
  if (!findings || findings.length === 0) {
    container.innerHTML = `
      <div class="reason-item" style="border-color:color-mix(in srgb, var(--success) 35%, var(--border));">
        <div class="reason-head">
          <h5 class="reason-title" style="color:var(--success);">✓ ${lang === 'tr' ? 'Her şey yolunda görünüyor' : 'Everything looks good'}</h5>
        </div>
        <p class="reason-explain">${t('cleanSummary')}</p>
      </div>`;
    return;
  }

  container.innerHTML = findings.map(f => {
    const sb = sevBadge(f.severity);
    const title = lang === 'tr' ? f.title_tr : f.title_en;
    const explain = lang === 'tr' ? f.explanation_tr : f.explanation_en;
    const loc = f.file ? (f.line ? `${f.file}:${f.line}` : f.file) : 'AUR';
    const hasTech = Boolean(f.snippet || f.file);

    return `
      <article class="reason-item">
        <div class="reason-head">
          <h5 class="reason-title">${escapeHtml(title)}</h5>
          <span class="badge ${sb.cls}">${sb.txt}</span>
        </div>
        <p class="reason-explain">${escapeHtml(explain)}</p>
        ${hasTech ? `
          <details class="tech-drawer">
            <summary>${t('techEvidence')} (${escapeHtml(f.rule_id)} · ${escapeHtml(loc)})</summary>
            ${f.snippet ? `<pre class="code-box">${escapeHtml(f.snippet)}</pre>` : `<div style="font-size:12px;color:var(--muted);margin-top:6px;">${escapeHtml(loc)}</div>`}
          </details>
        ` : ''}
      </article>
    `;
  }).join('');
}

function updateTrustPillars(report) {
  const tr = lang === 'tr';
  const ids = new Set((report.findings || []).map(f => f.rule_id));
  const cats = new Set((report.findings || []).map(f => f.category));

  const setPillar = (id, stateClass, text) => {
    const el = document.getElementById(id);
    el.className = `pillar-state ${stateClass}`;
    el.textContent = text;
  };

  // 1. Source
  if (ids.has('AS006') || ids.has('AS402')) {
    setPillar('pillar-source', 'bad', tr ? '✕ Şüpheli adres' : '✕ Suspicious host');
  } else if (ids.has('AS201') || ids.has('AS202')) {
    setPillar('pillar-source', 'warn', tr ? '! Doğrulanmamış' : '! Unfamiliar host');
  } else {
    setPillar('pillar-source', 'ok', tr ? '✓ Güvenilir kaynak' : '✓ Trusted source');
  }

  // 2. Behavior
  const badBehavior = ['download_and_execute', 'obfuscation', 'reverse_shell', 'credential_theft', 'privilege_escalation', 'trojan_source', 'network_in_hook', 'persistence']
    .some(c => cats.has(c));
  if (badBehavior) {
    setPillar('pillar-behavior', 'bad', tr ? '✕ Tehdit bulundu' : '✕ Threat detected');
  } else {
    setPillar('pillar-behavior', 'ok', tr ? '✓ Temiz' : '✓ Clean');
  }

  // 3. Community
  const lowCommunityTrust = report.aur_info && (!report.aur_info.Maintainer || report.aur_info.NumVotes < 5);
  if (cats.has('typosquatting')) {
    setPillar('pillar-community', 'bad', tr ? '✕ Taklit isim!' : '✕ Lookalike name!');
  } else if (ids.has('AS301') || ids.has('AS302') || ids.has('AS304') || lowCommunityTrust) {
    setPillar('pillar-community', 'warn', tr ? '! Yeni / Sahipsiz' : '! New / Orphaned');
  } else {
    setPillar('pillar-community', 'ok', tr ? '✓ Topluluk onaylı' : '✓ Established');
  }

  // 4. Integrity
  if (ids.has('AS203') || ids.has('AS205') || ids.has('AS501')) {
    setPillar('pillar-integrity', 'bad', tr ? '✕ Doğrulama yok' : '✕ Unverified');
  } else if (ids.has('AS204')) {
    setPillar('pillar-integrity', 'warn', tr ? '! Eski doğrulama' : '! Weak hash');
  } else {
    setPillar('pillar-integrity', 'ok', tr ? '✓ Doğrulandı' : '✓ Verified');
  }
}

function renderScanResult(data) {
  lastScan = data;
  const { report } = data;
  const trustScore = Math.max(0, 100 - report.score);
  const vi = verdictInfo(report.verdict, report.target);

  const card = document.getElementById('verdict-card');
  card.className = `verdict-card ${vi.cardClass}`;

  const circumference = 2 * Math.PI * 42;
  const arc = document.getElementById('trust-arc');
  // Show full colored ring for clarity (green 100 trust, red when dangerous)
  const ratio = report.verdict === 'critical' || report.verdict === 'high' ? 1 : Math.max(0.15, trustScore / 100);
  arc.style.strokeDashoffset = (circumference * (1 - ratio)).toFixed(2);
  arc.style.stroke = vi.stroke;

  document.getElementById('trust-score-num').textContent = trustScore;
  const pill = document.getElementById('verdict-pill');
  pill.textContent = vi.pill;
  pill.className = `badge ${vi.pillClass}`;

  document.getElementById('verdict-headline').textContent = vi.headline;
  document.getElementById('verdict-sub').textContent = vi.sub;

  const metaEl = document.getElementById('verdict-meta');
  if (report.aur_info) {
    const maintainer = report.aur_info.Maintainer || (lang === 'tr' ? 'Bakımcısı yok' : 'No maintainer');
    metaEl.innerHTML = `
      <span>${lang === 'tr' ? 'Sürüm' : 'Version'}: <strong>${escapeHtml(report.aur_info.Version)}</strong></span>
      <span>·</span>
      <span>${lang === 'tr' ? 'Geliştirici/Bakımcı' : 'Maintainer'}: <strong>${escapeHtml(maintainer)}</strong></span>
      <span>·</span>
      <span>${lang === 'tr' ? 'Kullanıcı oyu' : 'Votes'}: <strong>${report.aur_info.NumVotes}</strong></span>
    `;
  } else {
    metaEl.textContent = '';
  }

  updateTrustPillars(report);

  document.getElementById('inspect-source-btn').disabled = Object.keys(data.files || {}).length === 0;
  document.getElementById('inspect-diff-btn').disabled = !report.aur_info;

  const installBtn = document.getElementById('launch-install-btn');
  installBtn.disabled = !report.aur_info;
  if (report.verdict === 'critical' || report.verdict === 'high') {
    installBtn.className = 'btn btn-danger';
    installBtn.textContent = t('blockedInstallBtn');
  } else {
    installBtn.className = 'btn btn-primary';
    installBtn.textContent = t('safeInstallBtn');
  }

  renderPlainReasons(document.getElementById('findings-list'), report.findings);
}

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
    renderPlainReasons(document.getElementById('diff-findings'), res.report.findings);
    document.getElementById('diff-output').textContent = res.diff_lines.map(l => l.text).join('\n');
  } catch (err) {
    showToast(`${err}`);
  }
}

async function doTerminalInstall(pkgName) {
  if (!invoke) return;
  try {
    const msg = await invoke('launch_safe_install_cmd', { package: pkgName, helper: null });
    showToast(`✓ ${msg}`);
  } catch (err) {
    showToast(`${err}`);
  }
}

function applyTranslations() {
  document.documentElement.lang = lang;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.dataset.i18n;
    if (I18N[lang][k]) el.textContent = I18N[lang][k];
  });
  document.getElementById('lang-btn').textContent = lang === 'tr' ? 'TR / EN' : 'EN / TR';
  if (lastScan) renderScanResult(lastScan);
  if (lastCustomReport) renderPlainReasons(document.getElementById('custom-findings'), lastCustomReport.findings);
}

// Wire Events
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

document.querySelectorAll('.quick-pkg').forEach(btn => {
  btn.addEventListener('click', () => runAurScan(btn.dataset.pkg));
});

const riskDialog = document.getElementById('risk-confirm-dialog');
document.getElementById('launch-install-btn').addEventListener('click', () => {
  if (!lastScan) return;
  const v = lastScan.report.verdict;
  if (v === 'high' || v === 'critical') riskDialog.showModal();
  else doTerminalInstall(lastScan.report.target);
});

riskDialog.addEventListener('close', () => {
  const val = riskDialog.returnValue;
  riskDialog.returnValue = '';
  if (val === 'proceed' && lastScan) doTerminalInstall(lastScan.report.target);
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
      const isFlagged = flagged.has(`${fname}:${ln}`);
      html += `<div class="src-line ${isFlagged ? 'flagged' : ''}"><span class="src-ln">${ln}</span><span>${escapeHtml(line)}</span></div>`;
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
    const riskyCount = items.filter(x => x.report && (x.report.verdict === 'high' || x.report.verdict === 'critical')).length;
    const navBadge = document.getElementById('updates-nav-badge');
    if (riskyCount > 0) {
      navBadge.textContent = String(riskyCount);
      navBadge.classList.remove('hidden');
    } else {
      navBadge.classList.add('hidden');
    }

    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="color:var(--success);">✓ ${lang === 'tr' ? 'Tüm uygulamalarınız güncel.' : 'All apps are up to date.'}</td></tr>`;
      return;
    }

    tbody.innerHTML = items.map(item => {
      const trust = item.report ? Math.max(0, 100 - item.report.score) : '—';
      const vi = item.report ? verdictInfo(item.report.verdict, item.name) : { pill: 'Hata', pillClass: 'badge-warn' };
      return `
        <tr>
          <th scope="row">${escapeHtml(item.name)}</th>
          <td style="color:var(--muted);font-family:var(--font-mono);font-size:12px;">${escapeHtml(item.from_version)} → ${escapeHtml(item.to_version)}</td>
          <td><span class="badge ${vi.pillClass}">${vi.pill}</span></td>
          <td style="font-weight:700;">${trust}/100</td>
          <td><button type="button" class="btn btn-sm update-diff-btn" data-pkg="${escapeHtml(item.name)}">${lang === 'tr' ? 'İncele' : 'Inspect'}</button></td>
        </tr>
      `;
    }).join('');

    document.querySelectorAll('.update-diff-btn').forEach(b => {
      b.addEventListener('click', () => runDiffScan(b.dataset.pkg));
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">${escapeHtml(err)}</td></tr>`;
  }
});

document.getElementById('hash-check-btn').addEventListener('click', async () => {
  if (!invoke) return;
  const filePath = document.getElementById('hash-file-input').value.trim();
  if (!filePath) return;
  const box = document.getElementById('hash-result-box');
  box.classList.remove('hidden');
  box.innerHTML = `<span style="color:var(--muted);">${t('scanning')}</span>`;
  try {
    const s = await invoke('check_file_hash_cmd', { filePath });
    const danger = s.findings && s.findings.length > 0;
    box.innerHTML = `
      <div class="reason-head">
        <h5 class="reason-title" style="color:${danger ? 'var(--error)' : 'var(--success)'};">
          ${danger ? (lang === 'tr' ? '⚠ Bu dosya zararlı olarak raporlanmış!' : '⚠ Flagged as malware!') : (lang === 'tr' ? '✓ Bilinen bir zararlı yazılım kaydı bulunamadı' : '✓ No known malware record found')}
        </h5>
        <span class="badge ${danger ? 'badge-danger' : 'badge-safe'}">${danger ? 'TEHLİKELİ' : 'TEMİZ'}</span>
      </div>
      <p class="reason-explain">MalwareBazaar: <strong>${escapeHtml(s.malwarebazaar_status)}</strong> · VirusTotal: <strong>${escapeHtml(s.virustotal_status)}</strong></p>
      <details class="tech-drawer">
        <summary>SHA-256</summary>
        <pre class="code-box">${escapeHtml(s.sha256)}</pre>
      </details>
    `;
  } catch (err) {
    box.innerHTML = `<span style="color:var(--error);">${escapeHtml(err)}</span>`;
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
    renderPlainReasons(document.getElementById('custom-findings'), report.findings);
  } catch (err) {
    showToast(`${err}`);
  }
});

async function refreshHookPreview() {
  const threshold = document.getElementById('hook-threshold').value;
  if (invoke) {
    const text = await invoke('generate_hook_cmd', { failOn: threshold });
    document.getElementById('hook-preview').textContent = text;
  }
  document.getElementById('hook-install-cmd').textContent =
    `aurshield hook generate | sed 's/--fail-on high/--fail-on ${threshold}/' | sudo tee /etc/pacman.d/hooks/00-aurshield.hook`;
}

document.getElementById('hook-threshold').addEventListener('change', refreshHookPreview);
document.getElementById('copy-hook-btn').addEventListener('click', async () => {
  const txt = document.getElementById('hook-preview').textContent;
  try {
    await navigator.clipboard.writeText(txt);
    showToast('✓ Kopyalandı');
  } catch {
    showToast('Kopyalanamadı');
  }
});

async function init() {
  applyTranslations();
  if (!invoke) return;
  try {
    const status = await invoke('get_system_status_cmd');
    const helper = status.detected_helper || 'paru';
    document.getElementById('kpi-distro-val').textContent = status.distro;
    document.getElementById('kpi-helper-note').textContent = `${helper} entegrasyonu hazır`;
    document.getElementById('sidebar-status-sub').textContent = `${status.distro} · ${helper}`;

    const dot = document.getElementById('sidebar-dot');
    const kpiHook = document.getElementById('kpi-hook-val');
    if (status.hook_installed) {
      dot.classList.remove('warn');
      document.getElementById('sidebar-status-title').textContent = t('protectedTitle');
      kpiHook.textContent = lang === 'tr' ? 'Açık' : 'Active';
      kpiHook.style.color = 'var(--success)';
    } else {
      dot.classList.add('warn');
      document.getElementById('sidebar-status-title').textContent = t('unprotectedTitle');
      kpiHook.textContent = lang === 'tr' ? 'Kurulmadı' : 'Inactive';
      kpiHook.style.color = 'var(--warning)';
    }
    await refreshHookPreview();
  } catch (err) {
    showToast(`${err}`);
  }
}

init();
