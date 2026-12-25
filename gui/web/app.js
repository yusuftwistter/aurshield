const invoke = window.__TAURI__?.core?.invoke;

let lang = 'tr';
let lastScan = null;
let lastCustomReport = null;

const I18N = {
  tr: {
    scanBtn: 'Kurmadan Önce Tara',
    scanning: 'Taranıyor...',
    quickLabel: 'Hızlı canlı AUR testi:',
    tabScanner: 'Paket Tarayıcı',
    tabUpdates: 'Güncellemeler & Diff',
    tabCustom: 'PKGBUILD & Hash Analizi',
    tabProtection: 'Sistem Koruması & Hook',
    readyDesc: 'Bir AUR paketi adı yazıp "Kurmadan Önce Tara" butonuna tıklayın.',
    waitingDesc: 'Tarama bekleniyor...',
    viewSource: 'PKGBUILD Kaynağını Gör',
    viewDiff: 'Son Güncelleme Diff',
    metaVersion: 'Sürüm',
    metaMaintainer: 'Bakımcı',
    metaVotes: 'Oy / Popülerlik',
    metaFiles: 'Taranan Dosyalar',
    copyCmd: 'Komutu Kopyala',
    installTerminal: 'Terminalde Güvenle Kur',
    findingsTitle: 'Güvenlik Bulguları',
    noScanYet: 'Henüz tarama yapılmadı.',
    updatesTitle: 'Bekleyen AUR Güncellemeleri & Git Diff',
    updatesDesc: 'Sistemdeki paru/yay üzerinden bekleyen AUR güncellemelerini ve son commit farklarını tarar.',
    refreshUpdates: 'Güncellemeleri Tara (paru -Qua)',
    colPkg: 'Paket',
    colVer: 'Sürüm',
    colVerdict: 'Karar',
    colScore: 'Skor',
    colAction: 'İşlem',
    updatesEmpty: 'Bekleyen güncellemeleri listelemek için "Güncellemeleri Tara" butonuna basın.',
    customTitle: 'Rust + YARA Motoru ile PKGBUILD / .install Testi',
    customDesc: 'Yapıştırdığınız betik doğrudan gerçek Rust statik analiz + YARA kural motorundan geçer.',
    runCustomBtn: 'Rust + YARA ile Analiz Et',
    fileType: 'Dosya tipi',
    analysisResult: 'Analiz Sonucu',
    hashTitle: 'MalwareBazaar & VirusTotal SHA-256 Dosya Sorgusu',
    hashDesc: 'Yerel bir .pkg.tar.zst veya ikili dosyanın SHA-256 özetini hesaplayıp tehdit istihbaratı veritabanlarında sorgular.',
    hashBtn: 'SHA-256 Sorgula',
    hookTitle: 'Pacman PreTransaction Hook Yapılandırması',
    hookThreshold: 'Otomatik Engelleme Eşiği',
    copyBtn: 'Kopyala',
    riskConfirmTitle: 'Yüksek Riskli Paket Uyarısı',
    riskConfirmBody: 'Bu pakette ciddi güvenlik bulguları tespit edildi. Yine de terminalde kurulumu başlatmak istiyor musunuz?',
    cancelSafe: 'İptal Et (Güvende Kal)',
    proceedRisky: 'Riski Bilerek Devam Et',
    cleanMsg: '✓ Şüpheli bir bulgu tespit edilmedi.'
  },
  en: {
    scanBtn: 'Scan Before Install',
    scanning: 'Scanning...',
    quickLabel: 'Quick live AUR test:',
    tabScanner: 'Package Scanner',
    tabUpdates: 'Updates & Diff',
    tabCustom: 'PKGBUILD & Hash Lab',
    tabProtection: 'System Protection & Hook',
    readyDesc: 'Enter an AUR package name and click "Scan Before Install".',
    waitingDesc: 'Waiting for scan...',
    viewSource: 'Inspect PKGBUILD Source',
    viewDiff: 'Latest Update Diff',
    metaVersion: 'Version',
    metaMaintainer: 'Maintainer',
    metaVotes: 'Votes / Popularity',
    metaFiles: 'Scanned Files',
    copyCmd: 'Copy Command',
    installTerminal: 'Safe Install in Terminal',
    findingsTitle: 'Security Findings',
    noScanYet: 'No scan performed yet.',
    updatesTitle: 'Pending AUR Updates & Git Diff',
    updatesDesc: 'Scans pending paru/yay AUR updates and analyzes recent git commit diffs.',
    refreshUpdates: 'Scan Updates (paru -Qua)',
    colPkg: 'Package',
    colVer: 'Version',
    colVerdict: 'Verdict',
    colScore: 'Score',
    colAction: 'Action',
    updatesEmpty: 'Click "Scan Updates" to inspect pending AUR upgrades.',
    customTitle: 'Rust + YARA PKGBUILD / .install Analyzer',
    customDesc: 'Pasted scripts are analyzed directly by the Rust static analyzer + YARA rule engine.',
    runCustomBtn: 'Analyze with Rust + YARA',
    fileType: 'File type',
    analysisResult: 'Analysis Result',
    hashTitle: 'MalwareBazaar & VirusTotal SHA-256 File Lookup',
    hashDesc: 'Computes SHA-256 of any local .pkg.tar.zst or binary and queries threat intelligence feeds.',
    hashBtn: 'Lookup SHA-256',
    hookTitle: 'Pacman PreTransaction Hook Configuration',
    hookThreshold: 'Auto-Block Threshold',
    copyBtn: 'Copy',
    riskConfirmTitle: 'High Risk Package Warning',
    riskConfirmBody: 'Serious security findings were detected in this package. Launch terminal install anyway?',
    cancelSafe: 'Cancel (Stay Safe)',
    proceedRisky: 'Proceed at Own Risk',
    cleanMsg: '✓ No suspicious findings detected.'
  }
};

function t(key) {
  return I18N[lang][key] || key;
}

function applyTranslations() {
  document.documentElement.lang = lang;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.dataset.i18n;
    if (I18N[lang][k]) el.textContent = I18N[lang][k];
  });
  document.getElementById('lang-toggle-btn').textContent = lang === 'tr' ? 'TR → EN' : 'EN → TR';
  if (lastScan) renderScanResult(lastScan);
  if (lastCustomReport) renderCustomReport(lastCustomReport);
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add('hidden'), 3400);
}

function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function verdictMeta(verdict) {
  const tr = lang === 'tr';
  switch (verdict) {
    case 'critical':
      return {
        label: tr ? 'KRİTİK TEHLİKE — KURMAYIN' : 'CRITICAL DANGER — DO NOT INSTALL',
        cls: 'tint-error',
        stroke: 'var(--error)',
        advice: tr ? 'Doğrudan zararlı yazılım davranışları tespit edildi. Kurulum önerilmez.' : 'Direct malicious behavior detected. Installation is strongly discouraged.'
      };
    case 'high':
      return {
        label: tr ? 'YÜKSEK RİSK — ÖNERİLMEZ' : 'HIGH RISK — NOT RECOMMENDED',
        cls: 'tint-error',
        stroke: 'var(--error)',
        advice: tr ? 'Güçlü şüpheli davranışlar bulundu. Kaynağı incelemeden kurmayın.' : 'Strong suspicious indicators found. Audit source files before installing.'
      };
    case 'medium':
      return {
        label: tr ? 'ORTA RİSK — İNCELEYİN' : 'MEDIUM RISK — REVIEW',
        cls: 'tint-warning',
        stroke: 'var(--warning)',
        advice: tr ? 'Dikkat edilmesi gereken bütünlük veya itibar uyarıları mevcut.' : 'Integrity or reputation warnings require review.'
      };
    case 'low':
      return {
        label: tr ? 'DÜŞÜK RİSK' : 'LOW RISK',
        cls: 'tint-info',
        stroke: 'var(--info)',
        advice: tr ? 'Küçük hijyen uyarıları bulundu, genel olarak düşük riskli.' : 'Minor hygiene notices found; overall low risk.'
      };
    default:
      return {
        label: tr ? 'GÜVENLİ' : 'SAFE',
        cls: 'tint-success',
        stroke: 'var(--success)',
        advice: tr ? 'Bilinen zararlı kalıp veya ciddi itibar sorunu tespit edilmedi.' : 'No known malicious patterns or reputation issues detected.'
      };
  }
}

function sevMeta(sev) {
  const tr = lang === 'tr';
  switch (sev) {
    case 'critical': return { label: tr ? 'KRİTİK' : 'CRITICAL', cls: 'tint-error' };
    case 'high': return { label: tr ? 'YÜKSEK' : 'HIGH', cls: 'tint-error' };
    case 'medium': return { label: tr ? 'ORTA' : 'MEDIUM', cls: 'tint-warning' };
    case 'low': return { label: tr ? 'DÜŞÜK' : 'LOW', cls: 'tint-info' };
    default: return { label: tr ? 'BİLGİ' : 'INFO', cls: 'tint-primary' };
  }
}

function renderFindingsInto(container, findings) {
  if (!findings || findings.length === 0) {
    container.innerHTML = `<div class="sub-card tint-success" style="font-size:12px;">${t('cleanMsg')}</div>`;
    return;
  }
  container.innerHTML = findings.map(f => {
    const s = sevMeta(f.severity);
    const title = lang === 'tr' ? f.title_tr : f.title_en;
    const explanation = lang === 'tr' ? f.explanation_tr : f.explanation_en;
    const loc = f.file ? (f.line ? `${f.file}:${f.line}` : f.file) : 'AUR Metadata';
    return `
      <article class="finding-card">
        <div class="finding-top">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="pill ${s.cls}">${s.label}</span>
            <span class="mono muted" style="font-size:12px;">[${escapeHtml(f.rule_id)}]</span>
            <span class="finding-title">${escapeHtml(title)}</span>
          </div>
          <span class="mono muted" style="font-size:12px;">${escapeHtml(loc)}</span>
        </div>
        <p class="muted" style="margin:0;font-size:12px;">${escapeHtml(explanation)}</p>
        ${f.snippet ? `<pre class="code-block">${escapeHtml(f.snippet)}</pre>` : ''}
      </article>
    `;
  }).join('');
}

function renderScanResult(data) {
  lastScan = data;
  const { report } = data;
  const vm = verdictMeta(report.verdict);

  const circumference = 2 * Math.PI * 50;
  const arc = document.getElementById('risk-arc');
  arc.style.strokeDashoffset = (circumference * (1 - report.score / 100)).toFixed(2);
  arc.style.stroke = vm.stroke;

  document.getElementById('risk-score').textContent = report.score;
  const pill = document.getElementById('verdict-pill');
  pill.textContent = vm.label;
  pill.className = `pill ${vm.cls}`;
  document.getElementById('verdict-desc').textContent = vm.advice;

  document.getElementById('pkg-title').textContent = report.target;
  document.getElementById('pkg-desc').textContent = report.aur_info?.Description || (lang === 'tr' ? 'Yerel paket taraması' : 'Local package scan');
  document.getElementById('meta-version').textContent = report.aur_info?.Version || '—';
  document.getElementById('meta-maintainer').textContent = report.aur_info
    ? (report.aur_info.Maintainer || 'NONE (Orphan)')
    : 'Local';
  document.getElementById('meta-votes').textContent = report.aur_info
    ? `${report.aur_info.NumVotes} (${report.aur_info.Popularity.toFixed(2)})`
    : '—';
  document.getElementById('meta-files').textContent = (report.scanned_files || []).join(', ') || '—';

  document.getElementById('cli-hint').textContent = `$ aurshield install ${report.target}`;
  document.getElementById('inspect-source-btn').disabled = Object.keys(data.files || {}).length === 0;
  document.getElementById('inspect-diff-btn').disabled = !report.aur_info;
  document.getElementById('copy-install-btn').disabled = false;

  const launchBtn = document.getElementById('launch-install-btn');
  launchBtn.disabled = !report.aur_info;
  if (report.verdict === 'critical' || report.verdict === 'high') {
    launchBtn.className = 'btn btn-sm tint-error';
    launchBtn.textContent = lang === 'tr' ? 'Riskli — Kurulum Engellendi' : 'Risky — Install Blocked';
  } else {
    launchBtn.className = 'btn btn-primary btn-sm';
    launchBtn.textContent = t('installTerminal');
  }

  document.getElementById('findings-count').textContent = report.findings.length;
  renderFindingsInto(document.getElementById('findings-list'), report.findings);
}

function renderCustomReport(report) {
  lastCustomReport = report;
  const vm = verdictMeta(report.verdict);
  const pill = document.getElementById('custom-pill');
  pill.textContent = `${report.score}/100 · ${vm.label}`;
  pill.className = `pill ${vm.cls}`;
  renderFindingsInto(document.getElementById('custom-findings'), report.findings);
}

async function runAurScan(pkgName) {
  if (!invoke) return;
  const btn = document.getElementById('scan-btn');
  btn.disabled = true;
  btn.textContent = t('scanning');
  try {
    const res = await invoke('scan_aur_package_cmd', { package: pkgName });
    renderScanResult(res);
    showToast(`${pkgName}: ${res.report.score}/100`);
  } catch (err) {
    showToast(`Error: ${err}`);
  } finally {
    btn.disabled = false;
    btn.textContent = t('scanBtn');
  }
}

async function runDiffScan(pkgName) {
  if (!invoke) return;
  showToast(`Diff: ${pkgName}...`);
  try {
    const res = await invoke('scan_aur_diff_cmd', { package: pkgName });
    activateTab(document.getElementById('tab-updates'));
    const card = document.getElementById('diff-card');
    card.classList.remove('hidden');
    document.getElementById('diff-title').textContent = `${pkgName} (${res.old_commit} → ${res.new_commit})`;
    const vm = verdictMeta(res.report.verdict);
    const vEl = document.getElementById('diff-verdict');
    vEl.textContent = `${res.report.score}/100 · ${vm.label}`;
    vEl.className = `pill ${vm.cls}`;
    renderFindingsInto(document.getElementById('diff-findings'), res.report.findings);
    document.getElementById('diff-output').textContent = res.diff_lines.map(l => l.text).join('\n');
  } catch (err) {
    showToast(`Diff error: ${err}`);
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

// Accessible tabs
const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

function activateTab(tab, moveFocus = false) {
  const targetId = tab.id.replace('tab-', 'panel-');
  tabs.forEach(t => {
    const selected = t === tab;
    t.setAttribute('aria-selected', String(selected));
    t.tabIndex = selected ? 0 : -1;
  });
  panels.forEach(p => {
    if (p.id === targetId) p.hidden = false;
    else p.setAttribute('hidden', 'until-found');
  });
  if (moveFocus) tab.focus();
}

tabs.forEach((tab, idx) => {
  tab.addEventListener('click', () => activateTab(tab));
  tab.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight') { e.preventDefault(); activateTab(tabs[(idx + 1) % tabs.length], true); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); activateTab(tabs[(idx - 1 + tabs.length) % tabs.length], true); }
  });
});

// Language toggle
document.getElementById('lang-toggle-btn').addEventListener('click', () => {
  lang = lang === 'tr' ? 'en' : 'tr';
  applyTranslations();
});

// Scan form & quick buttons
document.getElementById('scan-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const val = document.getElementById('pkg-input').value.trim();
  if (val) runAurScan(val);
});

document.querySelectorAll('.quick-pkg').forEach(btn => {
  btn.addEventListener('click', () => {
    document.getElementById('pkg-input').value = btn.dataset.pkg;
    activateTab(document.getElementById('tab-scanner'));
    runAurScan(btn.dataset.pkg);
  });
});

document.getElementById('inspect-source-btn').addEventListener('click', () => {
  if (!lastScan) return;
  const dialog = document.getElementById('source-dialog');
  const box = document.getElementById('source-lines');
  const flaggedLines = new Set(lastScan.report.findings.filter(f => f.line).map(f => `${f.file}:${f.line}`));

  let html = '';
  for (const [fname, content] of Object.entries(lastScan.files)) {
    html += `<div style="padding:6px 4px;font-weight:700;color:var(--primary);">=== ${escapeHtml(fname)} ===</div>`;
    content.split('\n').forEach((line, i) => {
      const ln = i + 1;
      const danger = flaggedLines.has(`${fname}:${ln}`);
      html += `<div class="source-line ${danger ? 'tint-error' : ''}"><span class="source-ln">${ln}</span><span>${escapeHtml(line)}</span></div>`;
    });
  }
  document.getElementById('source-dialog-title').textContent = `${lastScan.report.target} — Source`;
  box.innerHTML = html;
  dialog.showModal();
});

document.getElementById('inspect-diff-btn').addEventListener('click', () => {
  if (lastScan?.report?.target) runDiffScan(lastScan.report.target);
});

document.getElementById('copy-install-btn').addEventListener('click', async () => {
  if (!lastScan) return;
  const cmd = `aurshield install ${lastScan.report.target}`;
  try {
    await navigator.clipboard.writeText(cmd);
    showToast(`✓ ${cmd}`);
  } catch {
    showToast(cmd);
  }
});

const riskDialog = document.getElementById('risk-confirm-dialog');
document.getElementById('launch-install-btn').addEventListener('click', () => {
  if (!lastScan) return;
  const v = lastScan.report.verdict;
  if (v === 'high' || v === 'critical') {
    riskDialog.showModal();
  } else {
    doTerminalInstall(lastScan.report.target);
  }
});

riskDialog.addEventListener('close', () => {
  const val = riskDialog.returnValue;
  riskDialog.returnValue = '';
  if (val === 'proceed' && lastScan) {
    doTerminalInstall(lastScan.report.target);
  }
});

document.getElementById('refresh-updates-btn').addEventListener('click', async () => {
  if (!invoke) return;
  const tbody = document.getElementById('updates-tbody');
  tbody.innerHTML = `<tr><td colspan="5" class="muted">${t('scanning')}</td></tr>`;
  try {
    const items = await invoke('list_pending_updates_cmd', { helper: null });
    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">✓ 0 pending AUR updates.</td></tr>`;
      return;
    }
    tbody.innerHTML = items.map(item => {
      const score = item.report ? item.report.score : '—';
      const vm = item.report ? verdictMeta(item.report.verdict) : { label: 'Error', cls: 'tint-warning' };
      return `
        <tr>
          <th scope="row">${escapeHtml(item.name)}</th>
          <td class="mono muted">${escapeHtml(item.from_version)} → ${escapeHtml(item.to_version)}</td>
          <td><span class="pill ${vm.cls}">${vm.label}</span></td>
          <td class="mono">${score}/100</td>
          <td><button type="button" class="btn btn-sm update-diff-btn" data-pkg="${escapeHtml(item.name)}">Diff</button></td>
        </tr>
      `;
    }).join('');
    document.querySelectorAll('.update-diff-btn').forEach(b => {
      b.addEventListener('click', () => runDiffScan(b.dataset.pkg));
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">${escapeHtml(err)}</td></tr>`;
  }
});

document.getElementById('custom-scan-btn').addEventListener('click', async () => {
  if (!invoke) return;
  const filename = document.getElementById('custom-filename').value;
  const content = document.getElementById('custom-code').value;
  try {
    const report = await invoke('scan_custom_text_cmd', { filename, content });
    renderCustomReport(report);
  } catch (err) {
    showToast(`Error: ${err}`);
  }
});

document.getElementById('hash-check-btn').addEventListener('click', async () => {
  if (!invoke) return;
  const filePath = document.getElementById('hash-file-input').value.trim();
  if (!filePath) return;
  const out = document.getElementById('hash-output');
  out.classList.remove('hidden');
  out.textContent = t('scanning');
  try {
    const summary = await invoke('check_file_hash_cmd', { filePath });
    out.textContent = [
      `SHA-256:        ${summary.sha256}`,
      `MalwareBazaar:  ${summary.malwarebazaar_status}`,
      `VirusTotal:     ${summary.virustotal_status}`
    ].join('\n');
  } catch (err) {
    out.textContent = `Error: ${err}`;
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
    showToast('✓ Copied');
  } catch {
    showToast('Copy failed');
  }
});

async function init() {
  applyTranslations();
  if (!invoke) return;
  try {
    const status = await invoke('get_system_status_cmd');
    document.getElementById('distro-label').textContent = `${status.distro} · AUR Security Shield`;
    const pill = document.getElementById('status-pill');
    const helperTxt = status.detected_helper || 'paru/yay N/A';
    if (status.hook_installed) {
      pill.className = 'pill tint-success';
      pill.innerHTML = `<span class="dot"></span>Hook Active · ${escapeHtml(helperTxt)}`;
    } else {
      pill.className = 'pill tint-warning';
      pill.innerHTML = `<span class="dot"></span>Hook Not Installed · ${escapeHtml(helperTxt)}`;
    }
    await refreshHookPreview();
  } catch (err) {
    showToast(`Status error: ${err}`);
  }
}

init();
