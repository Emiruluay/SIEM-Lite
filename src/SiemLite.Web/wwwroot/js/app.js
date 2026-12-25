let trendChart = null;
let eventTypesChart = null;
let severityChart = null;
let activeTab = 'overview';
let refreshTimer = null;

const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 82; // 515.22

document.addEventListener('DOMContentLoaded', () => {
  initNavigation();
  initButtons();
  loadDashboard();
  syncAutopilotIndicator();
  startAutoRefresh();
});

function initNavigation() {
  document.querySelectorAll('.nav-pill').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
}

window.switchTab = function (tab) {
  activeTab = tab;
  document.querySelectorAll('.nav-pill').forEach(b => {
    b.classList.toggle('active', b.dataset.tab === tab);
  });
  document.querySelectorAll('.tab-section').forEach(s => s.classList.remove('active'));
  const target = document.getElementById(`tab-${tab}`);
  if (target) target.classList.add('active');

  if (tab === 'overview') loadDashboard();
  if (tab === 'alerts') loadAlerts();
  if (tab === 'logs') loadLogs();
  if (tab === 'soar') loadSoarTab();
  if (tab === 'rules') loadRules();
};

function initButtons() {
  // 1-TIK TARA VE ANALİZ ET (Topla + SQL Korelasyon tek butonda!)
  document.getElementById('btnOneClickScan').addEventListener('click', async () => {
    const btn = document.getElementById('btnOneClickScan');
    btn.disabled = true;
    try {
      const col = await fetchJson('/api/collect', { method: 'POST' });
      const ana = await fetchJson('/api/analyze', { method: 'POST' });
      showToast(
        `Tarama tamamlandı: ${col.totalCollected} yeni kayıt işlendi, ${ana.totalTriggered} alarm tetiklendi.`,
        'success'
      );
      await refreshActiveTab();
    } catch (e) {
      showToast(`Tarama hatası: ${e.message}`, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('btnBlockAllThreats').addEventListener('click', blockAllAttackingIps);
  document.getElementById('btnAutopilotToggle').addEventListener('click', toggleAutopilotMode);
  document.getElementById('btnQuickSim').addEventListener('click', () => runQuickScenario('bruteforce'));
  document.getElementById('btnQuickWatcher').addEventListener('click', dropWatcherDemoFile);

  document.getElementById('btnRefreshAlerts').addEventListener('click', loadAlerts);
  document.getElementById('alertStatusFilter').addEventListener('change', loadAlerts);
  document.getElementById('btnSearchLogs').addEventListener('click', loadLogs);

  document.getElementById('btnExportLogsCsv').addEventListener('click', () => {
    const qs = buildLogFilterParams().toString();
    window.location.href = `/api/reports/logs.csv?${qs}`;
  });

  document.getElementById('simForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      sourceIp: document.getElementById('simIp').value.trim() || null,
      targetUser: document.getElementById('simUser').value.trim() || 'Administrator',
      attemptCount: parseInt(document.getElementById('simCount').value, 10) || 7,
      includePasswordSpray: document.getElementById('simSpray').checked,
      includeSuccessfulLoginAfter: document.getElementById('simSuccess').checked
    };
    await executeSimulation(payload);
  });

  document.getElementById('soarSettingsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      discordWebhookUrl: document.getElementById('soarDiscord').value.trim() || null,
      telegramBotToken: document.getElementById('soarTgToken').value.trim() || null,
      telegramChatId: document.getElementById('soarTgChat').value.trim() || null,
      abuseIpDbApiKey: document.getElementById('soarAbuseKey').value.trim() || null,
      virusTotalApiKey: document.getElementById('soarVtKey').value.trim() || null,
      watchFolderPath: document.getElementById('soarWatchDir').value.trim() || null,
      defaultBanDurationMinutes: parseInt(document.getElementById('soarBanDuration').value, 10) || 0,
      autoNotifyCriticalAndHigh: document.getElementById('soarAutoNotify').checked,
      autoBlockFirewallEnabled: document.getElementById('soarAutoBlock').checked,
      firewallSimulationMode: document.getElementById('soarFirewallSim').checked
    };
    try {
      const res = await fetchJson('/api/soar/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      showToast(res.message || 'SOAR ayarları kaydedildi.', 'success');
    } catch (err) {
      showToast(`Ayarlar kaydedilemedi: ${err.message}`, 'error');
    }
  });

  document.getElementById('btnTestNotify').addEventListener('click', async () => {
    try {
      const res = await fetchJson('/api/soar/test-notify', { method: 'POST' });
      showToast(res.message, (res.discordSent || res.telegramSent) ? 'success' : 'error');
      await loadSoarActions();
    } catch (err) {
      showToast(`Test bildirimi hatası: ${err.message}`, 'error');
    }
  });

  document.getElementById('btnDropWatcherDemo').addEventListener('click', dropWatcherDemoFile);

  document.getElementById('btnLookupManualIp').addEventListener('click', async () => {
    const ip = document.getElementById('manualIpInput').value.trim();
    if (!ip) { showToast('Lütfen bir IP adresi girin.', 'error'); return; }
    const box = document.getElementById('inlineIntelBox');
    box.classList.remove('hidden');
    box.innerHTML = 'Sorgulanıyor (GeoIP / AbuseIPDB / VirusTotal)...';
    try {
      const data = await fetchJson(`/api/threat-intel/${encodeURIComponent(ip)}`);
      box.innerHTML = renderIntelMarkup(data);
      await loadSoarActions();
    } catch (e) {
      box.innerHTML = `<span style="color:#ff6b81;">Hata: ${escapeHtml(e.message)}</span>`;
    }
  });

  document.getElementById('btnBlockManualIp').addEventListener('click', async () => {
    const ip = document.getElementById('manualIpInput').value.trim();
    if (!ip) { showToast('Engellenecek IP adresini girin.', 'error'); return; }
    const durRaw = document.getElementById('manualBanDuration').value;
    const durationMinutes = durRaw === '' ? null : parseInt(durRaw, 10);
    await blockIpAddress(ip, 'SOAR panelinden manuel güvenlik engeli', durationMinutes);
  });

  document.getElementById('btnAddWhitelist').addEventListener('click', async () => {
    const ipOrCidr = document.getElementById('wlIpInput').value.trim();
    const label = document.getElementById('wlLabelInput').value.trim();
    if (!ipOrCidr) { showToast('Lütfen bir IP veya CIDR (örn. 192.168.1.0/24) girin.', 'error'); return; }
    try {
      const res = await fetchJson('/api/firewall/whitelist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ipOrCidr, label })
      });
      document.getElementById('wlIpInput').value = '';
      document.getElementById('wlLabelInput').value = '';
      showToast(res.message, 'success');
      await loadSoarTab();
    } catch (e) {
      showToast(`Beyaz liste hatası: ${e.message}`, 'error');
    }
  });

  document.getElementById('autoRefreshToggle').addEventListener('change', (e) => {
    if (e.target.checked) startAutoRefresh();
    else stopAutoRefresh();
  });
}

function startAutoRefresh() {
  stopAutoRefresh();
  refreshTimer = setInterval(() => {
    if (document.getElementById('autoRefreshToggle').checked) {
      refreshActiveTab();
    }
  }, 8000);
}

function stopAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

async function refreshActiveTab() {
  if (activeTab === 'overview') await loadDashboard();
  else if (activeTab === 'alerts') await loadAlerts();
  else if (activeTab === 'logs') await loadLogs();
  else if (activeTab === 'soar') await loadSoarTab();
}

window.runQuickScenario = async function (type) {
  const payloads = {
    bruteforce: { attemptCount: 7, includeSuccessfulLoginAfter: false },
    compromise: { attemptCount: 6, includeSuccessfulLoginAfter: true },
    spray: { attemptCount: 6, includePasswordSpray: true },
    afterhours: { targetUser: 'Administrator', simulateAfterHoursAccess: true },
    portscan: { sourceIp: '45.155.205.99', simulatePortScan: true }
  };
  await executeSimulation(payloads[type] || payloads.bruteforce);
};

async function executeSimulation(payload) {
  try {
    const res = await fetchJson('/api/simulate/bruteforce', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    showToast(
      `Saldırı testi çalıştı (${res.sourceIp} — ${res.insertedEvents} olay). SQL kural motoru ${res.detectionResult.totalTriggered} tehdit alarmı yakaladı!`,
      'success'
    );
    await refreshActiveTab();
  } catch (err) {
    showToast(`Simülasyon başarısız: ${err.message}`, 'error');
  }
}

window.dropWatcherDemoFile = async function () {
  try {
    const res = await fetchJson('/api/filewatcher/demo', { method: 'POST' });
    showToast(
      `FileSystemWatcher yakaladı: "${res.fileName}" (${res.ingestedLines} satır anlık SQL'e yazılıp analiz edildi).`,
      'success'
    );
    await refreshActiveTab();
  } catch (err) {
    showToast(`FileWatcher testi başarısız: ${err.message}`, 'error');
  }
};

async function loadDashboard() {
  try {
    const data = await fetchJson('/api/dashboard');
    const s = data.summary;

    document.getElementById('hostNameLabel').textContent = (data.machineName || 'LOCALHOST').toUpperCase();
    if (data.databaseProvider) {
      document.getElementById('dbProviderSub').textContent = data.databaseProvider.toUpperCase();
    }
    document.getElementById('realtimeBadge').textContent = data.realtimeWatcherActive ? 'CANLI' : 'AKTİF';
    document.getElementById('lastSyncLabel').textContent = `Senkron: ${formatTime(data.serverTimeUtc)}`;
    document.getElementById('watchFolderChip').textContent = data.watchFolderPath || 'WatchLogs';

    updateRiskRadar(s, data.recentAlerts || []);
    updateMissionNarrative(s, data.recentAlerts || [], data.realtimeWatcherActive);

    document.getElementById('kpiTotalLogs').textContent = formatNumber(s.totalLogs);
    document.getElementById('kpiLast24Logs').textContent = `Son 24 saat: ${formatNumber(s.logsLast24Hours)} kayıt`;
    document.getElementById('kpiFailedLogins').textContent = formatNumber(s.failedLoginsLast24Hours);
    document.getElementById('kpiOpenAlerts').textContent = formatNumber(s.openAlerts);
    document.getElementById('kpiAlertBreakdown').textContent = `Kritik: ${s.criticalOpenAlerts} • Yüksek: ${s.highOpenAlerts}`;
    document.getElementById('kpiSuspiciousIps').textContent = formatNumber(s.suspiciousUniqueIps24Hours);
    document.getElementById('kpiBlockedIps').textContent = `Firewall Engelli: ${s.blockedIpCount || 0}`;
    document.getElementById('navAlertBadge').textContent = s.openAlerts;

    renderCollectorStates(data.collectorStates || []);
    renderOverviewAlertCards(data.recentAlerts || []);
    renderSuspiciousIps(data.topSuspiciousIps || []);
    renderTrendChart(data.hourlyTrend || []);
    renderEventTypesChart(data.topEventTypes || []);
    renderSeverityChart(data.severityDistribution || []);
  } catch (err) {
    showToast(`Komuta merkezi verisi alınamadı: ${err.message}`, 'error');
  }
}

function updateRiskRadar(s, alerts) {
  const card = document.getElementById('kpiRiskCard');
  const arc = document.getElementById('riskGaugeArc');
  const pill = document.getElementById('riskStatusPill');
  const scoreEl = document.getElementById('kpiRiskScore');
  const levelEl = document.getElementById('kpiRiskLevel');
  const explainEl = document.getElementById('riskExplainText');

  const score = Math.max(0, Math.min(100, s.riskScore || 0));
  const offset = GAUGE_CIRCUMFERENCE * (1 - score / 100);
  arc.style.strokeDasharray = `${GAUGE_CIRCUMFERENCE}`;
  arc.style.strokeDashoffset = `${offset}`;

  scoreEl.textContent = score;
  levelEl.textContent = `${(s.riskLevel || 'Düşük').toUpperCase()} RİSK`;
  pill.textContent = `${(s.riskLevel || 'Düşük').toUpperCase()} SEVİYE`;

  card.classList.remove('risk-low', 'risk-high', 'risk-critical');
  if (score >= 75) card.classList.add('risk-critical');
  else if (score >= 45) card.classList.add('risk-high');
  else card.classList.add('risk-low');

  if (s.openAlerts > 0) {
    explainEl.textContent = `${s.criticalOpenAlerts} kritik ve ${s.highOpenAlerts} yüksek açık alarm + son 24 saatte ${s.failedLoginsLast24Hours} hatalı giriş riski yükseltiyor. Alarmları çözüp saldırgan IP'yi engelleyerek skoru düşürebilirsiniz.`;
  } else {
    explainEl.textContent = `Şu an açık tehdit alarmı yok. Son 24 saatte ${formatNumber(s.logsLast24Hours)} olay tarandı ve tüm korelasyon kuralları normal seviyede.`;
  }
}

function updateMissionNarrative(s, alerts, isRealtime) {
  const strip = document.getElementById('missionStrip');
  const tag = document.getElementById('missionTag');
  const text = document.getElementById('missionNarrative');

  strip.classList.remove('state-warn', 'state-critical');

  const openAlerts = alerts.filter(a => a.status === 'Open' || a.status === 'Investigating');
  if (s.criticalOpenAlerts > 0 || s.riskScore >= 75) {
    strip.classList.add('state-critical');
    tag.textContent = 'KRİTİK TEHDİT TESPİT EDİLDİ';
    const top = openAlerts[0];
    text.textContent = top
      ? `DİKKAT: ${s.openAlerts} açık alarm var! En acil olay: "${top.title}". Aşağıdaki tehdit kartından tek tıkla saldırgan IP'nin kimliğini sorgulayabilir veya Windows Güvenlik Duvarı'nda engelleyebilirsiniz.`
      : `DİKKAT: Sistemde ${s.criticalOpenAlerts} kritik güvenlik alarmı tespit edildi. Tehditler sekmesinden anında müdahale edebilirsiniz.`;
  } else if (s.openAlerts > 0 || s.riskScore >= 30) {
    strip.classList.add('state-warn');
    tag.textContent = 'ŞÜPHELİ AKTİVİTE İZLENİYOR';
    text.textContent = `SQL korelasyon motoru ${s.openAlerts} adet açık güvenlik alarmı yakaladı (${s.failedLoginsLast24Hours} başarısız giriş denemesi). Aşağıdan şüpheli IP'leri inceleyip tek tıkla engelleyebilirsiniz.`;
  } else {
    tag.textContent = isRealtime ? 'CANLI KORUMA AKTİF' : 'SİSTEM SAKİN & İZLENİYOR';
    text.textContent = `Sisteminiz şu an güvenli görünüyor (${formatNumber(s.totalLogs)} olay kayıtlı). C# sensörleri Windows günlüklerini ve WatchLogs klasörünü canlı dinliyor; nasıl yakaladığını görmek için "1-Tık Saldırı Testi"ne basabilirsiniz.`;
  }
}

function renderCollectorStates(states) {
  const banner = document.getElementById('collectorBanner');
  const grid = document.getElementById('collectorStatesGrid');

  const secWarn = states.find(x => x.logChannel === 'Security' && x.lastStatus && x.lastStatus.includes('Yetki'));
  if (secWarn) {
    banner.textContent = `Yönetici İzni Bilgisi: ${secWarn.lastStatus} (System, Application ve FileWatcher aktif olarak çalışıyor; 1-Tık Saldırı Testi ile tüm SQL analizini anında deneyebilirsiniz.)`;
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }

  if (states.length === 0) {
    grid.innerHTML = '<div class="empty-state">Sensörler ilk senkronizasyonu tamamlıyor...</div>';
    return;
  }

  const channelRoles = {
    Security: 'Oturum açma (4625/4624), yetki atama ve hesap kilitleme olaylarını dinler.',
    System: 'Windows servis kurulumu, sistem hataları ve çekirdek olaylarını izler.',
    Application: 'Uygulama çökmeleri ve kritik yazılım uyarılarını toplar.',
    FileWatcher: 'WatchLogs klasörüne düşen harici firewall/auth dosyalarını anlık yakalar.'
  };

  grid.innerHTML = states.map(st => {
    const isWarn = st.lastStatus && st.lastStatus.includes('Yetki');
    return `
      <div class="sensor-card">
        <div class="sensor-head">
          <span class="sensor-led"><span class="led ${isWarn ? 'warn' : ''}"></span>${escapeHtml(st.logChannel.toUpperCase())}</span>
          <span style="color:var(--lime);">${formatNumber(st.eventsCollected)}</span>
        </div>
        <div class="sensor-desc">${escapeHtml(channelRoles[st.logChannel] || st.lastStatus || '')}</div>
        <div class="mono muted" style="margin-top:5px;font-size:10px;">${escapeHtml(st.lastStatus || '-')}</div>
      </div>
    `;
  }).join('');
}

function renderOverviewAlertCards(alerts) {
  const container = document.getElementById('overviewAlertCards');
  if (alerts.length === 0) {
    container.innerHTML = '<div class="empty-state">Henüz açık tehdit yok. Yukarıdan <strong>1-Tık Saldırı Testi</strong> ile korelasyon motorunu anında deneyebilirsiniz.</div>';
    return;
  }

  container.innerHTML = alerts.slice(0, 5).map(a => `
    <div class="incident-card sev-border-${a.severity}">
      <div class="inc-top">
        <div>
          <div class="inc-title">${escapeHtml(a.title)}</div>
          <div class="inc-desc">${escapeHtml(a.description)}</div>
        </div>
        <span class="badge sev-${a.severity}">${a.severity.toUpperCase()}</span>
      </div>
      <div class="inc-foot">
        <div class="inc-meta">
          <span>IP: ${escapeHtml(a.sourceIp || '-')}</span>
          <span>Olay: ${a.eventCount}</span>
          <span>Durum: ${escapeHtml(a.status)}</span>
        </div>
        <div class="action-group">
          ${isActionableIp(a.sourceIp) ? `
            <button class="btn btn-violet btn-sm" onclick="openIntelModal('${escapeAttr(a.sourceIp)}')">İstihbarat</button>
            <button class="btn btn-crimson btn-sm" onclick="blockIpAddress('${escapeAttr(a.sourceIp)}', '${escapeAttr(a.ruleCode)}')">Engelle</button>
          ` : ''}
          ${a.status !== 'Resolved' ? `<button class="btn btn-ghost btn-sm" onclick="changeAlertStatus(${a.alertId}, 'Resolved')">Çözüldü</button>` : ''}
        </div>
      </div>
    </div>
  `).join('');
}

function renderSuspiciousIps(ips) {
  const tbody = document.getElementById('suspiciousIpsBody');
  if (ips.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">Son 24 saatte şüpheli IP tespit edilmedi.</td></tr>';
    return;
  }

  tbody.innerHTML = ips.map(ip => `
    <tr>
      <td class="mono">
        <strong>${escapeHtml(ip.sourceIp)}</strong>
        ${ip.isBlocked ? '<span class="badge st-Open" style="margin-left:6px;">ENGELLİ</span>' : ''}
      </td>
      <td class="mono" style="color:#ff6b81;">${ip.failedAttempts}</td>
      <td class="mono" style="color:${ip.successfulLogins > 0 ? '#ffaa00' : '#8b95a7'};">${ip.successfulLogins}</td>
      <td>
        <div class="action-group">
          <button class="btn btn-violet btn-sm" onclick="openIntelModal('${escapeAttr(ip.sourceIp)}')">İstihbarat</button>
          ${ip.isBlocked
            ? `<button class="btn btn-ghost btn-sm" onclick="unblockIpAddress('${escapeAttr(ip.sourceIp)}')">Kaldır</button>`
            : `<button class="btn btn-crimson btn-sm" onclick="blockIpAddress('${escapeAttr(ip.sourceIp)}', 'Şüpheli IP (${ip.failedAttempts} hatalı deneme)')">Engelle</button>`
          }
        </div>
      </td>
    </tr>
  `).join('');
}

function renderTrendChart(points) {
  if (typeof Chart === 'undefined') return;
  const ctx = document.getElementById('trendChart');
  const labels = points.map(p => {
    const d = new Date(p.hourBucketUtc + (p.hourBucketUtc.endsWith('Z') ? '' : 'Z'));
    return d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
  });
  if (trendChart) trendChart.destroy();
  trendChart = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [
        {
          label: 'Toplam Olay',
          data: points.map(p => p.totalEvents),
          borderColor: '#b4ff39',
          backgroundColor: 'rgba(180, 255, 57, 0.1)',
          borderWidth: 2,
          fill: true,
          tension: 0.35
        },
        {
          label: 'Hatalı Giriş (4625)',
          data: points.map(p => p.failedLogins),
          borderColor: '#ff3355',
          backgroundColor: 'rgba(255, 51, 85, 0.16)',
          borderWidth: 2,
          fill: true,
          tension: 0.35
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: '#cbd5e1', font: { family: 'JetBrains Mono, monospace', size: 11 } } } },
      scales: {
        x: { ticks: { color: '#8b95a7' }, grid: { color: 'rgba(255,255,255,0.04)' } },
        y: { beginAtZero: true, ticks: { color: '#8b95a7' }, grid: { color: 'rgba(255,255,255,0.04)' } }
      }
    }
  });
}

function renderEventTypesChart(items) {
  if (typeof Chart === 'undefined') return;
  const ctx = document.getElementById('eventTypesChart');
  if (eventTypesChart) eventTypesChart.destroy();
  eventTypesChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: items.map(i => i.eventLabel),
      datasets: [{
        label: 'Olay Sayısı (24s)',
        data: items.map(i => i.eventCount),
        backgroundColor: items.map(i =>
          i.severity === 'Critical' ? '#ff3355' :
          i.severity === 'High' ? '#ffaa00' :
          i.severity === 'Medium' ? '#9d6cff' : '#b4ff39'),
        borderRadius: 4
      }]
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { beginAtZero: true, ticks: { color: '#8b95a7' }, grid: { color: 'rgba(255,255,255,0.04)' } },
        y: { ticks: { color: '#dbe3f0', font: { size: 11 } }, grid: { display: false } }
      }
    }
  });
}

function renderSeverityChart(items) {
  if (typeof Chart === 'undefined') return;
  const ctx = document.getElementById('severityChart');
  const order = ['Critical', 'High', 'Medium', 'Low'];
  const colorMap = { Critical: '#ff3355', High: '#ffaa00', Medium: '#9d6cff', Low: '#3a4254' };
  const map = new Map(items.map(i => [i.severity, i.eventCount]));
  const labels = order.filter(k => (map.get(k) || 0) > 0);
  const values = labels.map(k => map.get(k));
  const colors = labels.map(k => colorMap[k]);

  if (severityChart) severityChart.destroy();
  severityChart = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: labels.length ? labels : ['Veri Yok'],
      datasets: [{ data: values.length ? values : [1], backgroundColor: colors.length ? colors : ['#232834'], borderWidth: 0 }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '66%',
      plugins: { legend: { position: 'bottom', labels: { color: '#cbd5e1', font: { size: 11 } } } }
    }
  });
}

async function loadAlerts() {
  const status = document.getElementById('alertStatusFilter').value;
  const qs = status ? `?status=${encodeURIComponent(status)}` : '';
  const alerts = await fetchJson(`/api/alerts${qs}`);
  const tbody = document.getElementById('alertsTableBody');

  if (alerts.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty">Bu filtreye uygun güvenlik alarmı yok.</td></tr>';
    return;
  }

  tbody.innerHTML = alerts.map(a => `
    <tr>
      <td class="mono">#${a.alertId}</td>
      <td><span class="badge sev-${a.severity}">${a.severity.toUpperCase()}</span></td>
      <td>
        <strong>${escapeHtml(a.title)}</strong>
        <div style="font-size:11.5px;color:#8b95a7;margin-top:3px;">${escapeHtml(a.description)}</div>
      </td>
      <td class="mono">
        <div>${escapeHtml(a.sourceIp || '-')}</div>
        <div class="muted">${escapeHtml(a.targetUser || '-')}</div>
      </td>
      <td class="mono">${a.eventCount}</td>
      <td class="mono">${formatDateTime(a.lastSeenUtc)}</td>
      <td><span class="badge st-${a.status}">${a.status}</span></td>
      <td>
        <div class="action-group">
          ${isActionableIp(a.sourceIp) ? `
            <button class="btn btn-violet btn-sm" onclick="openIntelModal('${escapeAttr(a.sourceIp)}')">İstihbarat</button>
            <button class="btn btn-crimson btn-sm" onclick="blockIpAddress('${escapeAttr(a.sourceIp)}', 'Alarm #${a.alertId} (${escapeAttr(a.ruleCode)})')">Engelle</button>
          ` : ''}
          ${a.status !== 'Investigating' ? `<button class="btn btn-ghost btn-sm" onclick="changeAlertStatus(${a.alertId}, 'Investigating')">İncele</button>` : ''}
          ${a.status !== 'Resolved' ? `<button class="btn btn-lime btn-sm" onclick="changeAlertStatus(${a.alertId}, 'Resolved')">Çözüldü</button>` : ''}
          ${a.status !== 'FalsePositive' ? `<button class="btn btn-ghost btn-sm" onclick="changeAlertStatus(${a.alertId}, 'FalsePositive')">FP</button>` : ''}
        </div>
      </td>
    </tr>
  `).join('');
}

window.changeAlertStatus = async function (alertId, status) {
  try {
    await fetchJson(`/api/alerts/${alertId}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status })
    });
    showToast(`Alarm #${alertId} -> "${status}" olarak güncellendi.`, 'success');
    await refreshActiveTab();
  } catch (e) {
    showToast(`Durum güncellenemedi: ${e.message}`, 'error');
  }
};

function buildLogFilterParams() {
  const params = new URLSearchParams();
  const channel = document.getElementById('logChannelFilter').value;
  const severity = document.getElementById('logSeverityFilter').value;
  const eventId = document.getElementById('logEventIdFilter').value;
  const search = document.getElementById('logSearchFilter').value.trim();
  if (channel) params.set('channel', channel);
  if (severity) params.set('severity', severity);
  if (eventId) params.set('eventId', eventId);
  if (search) params.set('search', search);
  params.set('top', '150');
  return params;
}

async function loadLogs() {
  const logs = await fetchJson(`/api/logs?${buildLogFilterParams().toString()}`);
  const tbody = document.getElementById('logsTableBody');

  if (logs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">Kriterlere uygun kayıt bulunamadı.</td></tr>';
    return;
  }

  tbody.innerHTML = logs.map(l => `
    <tr>
      <td class="mono">${formatDateTime(l.eventTimeUtc)}</td>
      <td class="mono">${escapeHtml(l.logChannel)}</td>
      <td class="mono"><strong>${l.eventId}</strong></td>
      <td><span class="badge sev-${l.severity}">${l.severity.toUpperCase()}</span></td>
      <td class="mono">${escapeHtml(l.targetUser || '-')}</td>
      <td class="mono">
        ${escapeHtml(l.sourceIp || '-')}${l.targetPort ? `:${l.targetPort}` : ''}
        ${isActionableIp(l.sourceIp) ? `<button class="btn btn-violet btn-sm" style="margin-left:6px;padding:2px 6px;" onclick="openIntelModal('${escapeAttr(l.sourceIp)}')">IP</button>` : ''}
      </td>
      <td>
        ${escapeHtml(l.messageSummary || '-')}
        ${l.isSimulated ? '<span class="sim-tag">TEST</span>' : ''}
      </td>
    </tr>
  `).join('');
}

async function loadSoarTab() {
  try {
    const s = await fetchJson('/api/soar/settings');
    document.getElementById('soarDiscord').value = s.discordWebhookUrl || '';
    document.getElementById('soarTgToken').value = s.telegramBotToken || '';
    document.getElementById('soarTgChat').value = s.telegramChatId || '';
    document.getElementById('soarAbuseKey').value = s.abuseIpDbApiKey || '';
    document.getElementById('soarVtKey').value = s.virusTotalApiKey || '';
    document.getElementById('soarWatchDir').value = s.watchFolderPath || '';
    document.getElementById('soarBanDuration').value = String(s.defaultBanDurationMinutes ?? 30);
    document.getElementById('soarAutoNotify').checked = !!s.autoNotifyCriticalAndHigh;
    document.getElementById('soarAutoBlock').checked = !!s.autoBlockFirewallEnabled;
    document.getElementById('soarFirewallSim').checked = !!s.firewallSimulationMode;
  } catch (e) {
    showToast(`SOAR ayarları yüklenemedi: ${e.message}`, 'error');
  }

  await Promise.all([loadBlockedIps(), loadWhitelist(), loadSoarActions()]);
}

async function loadWhitelist() {
  const list = await fetchJson('/api/firewall/whitelist');
  const tbody = document.getElementById('whitelistBody');
  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">Beyaz liste boş.</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(w => `
    <tr>
      <td class="mono"><strong>${escapeHtml(w.ipOrCidr)}</strong></td>
      <td>${escapeHtml(w.label)}</td>
      <td class="mono muted">${formatDateTime(w.addedAtUtc)}</td>
      <td>
        ${w.ipOrCidr === '127.0.0.1'
          ? '<span class="mono-badge">SİSTEM</span>'
          : `<button class="btn btn-ghost btn-sm" onclick="removeWhitelist(${w.whitelistId})">Sil</button>`}
      </td>
    </tr>
  `).join('');
}

window.removeWhitelist = async function (id) {
  try {
    const res = await fetchJson(`/api/firewall/whitelist/${id}`, { method: 'DELETE' });
    showToast(res.message, 'success');
    await loadWhitelist();
  } catch (e) {
    showToast(`Silinemedi: ${e.message}`, 'error');
  }
};

function formatRemainingBan(b) {
  if (!b.isActive) return '-';
  if (!b.expiresAtUtc) return '<span class="mono-badge">Kalıcı</span>';
  const exp = new Date(b.expiresAtUtc.endsWith('Z') ? b.expiresAtUtc : b.expiresAtUtc + 'Z');
  const diffMin = Math.max(0, Math.ceil((exp.getTime() - Date.now()) / 60000));
  return diffMin > 0
    ? `<span class="badge st-Investigating">${diffMin} dk kaldı</span>`
    : '<span class="badge st-Resolved">Açılıyor...</span>';
}

async function loadBlockedIps() {
  const list = await fetchJson('/api/firewall/blocked');
  const tbody = document.getElementById('blockedIpsBody');
  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">Henüz engellenmiş IP yok.</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(b => `
    <tr>
      <td class="mono">
        <strong>${escapeHtml(b.ipAddress)}</strong>
        <div class="muted" style="font-size:10.5px;">${escapeHtml(b.reason)}</div>
      </td>
      <td><span class="mono-badge">${b.mode === 'RealFirewall' ? 'Gerçek Firewall' : 'Simülasyon'}</span></td>
      <td class="mono">${formatRemainingBan(b)}</td>
      <td><span class="badge ${b.isActive ? 'st-Open' : 'st-Resolved'}">${b.isActive ? 'ENGELLİ' : 'KALDIRILDI'}</span></td>
      <td>
        ${b.isActive ? `<button class="btn btn-ghost btn-sm" onclick="unblockIpAddress('${escapeAttr(b.ipAddress)}')">Engeli Kaldır</button>` : '-'}
      </td>
    </tr>
  `).join('');
}

async function loadSoarActions() {
  const logs = await fetchJson('/api/soar/actions?top=40');
  const tbody = document.getElementById('soarActionsBody');
  if (logs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">Henüz SOAR aksiyonu kaydedilmedi.</td></tr>';
    return;
  }
  tbody.innerHTML = logs.map(a => `
    <tr>
      <td class="mono">${formatDateTime(a.executedAtUtc)}</td>
      <td><span class="mono-badge">${escapeHtml(a.actionType)}</span></td>
      <td class="mono">${escapeHtml(a.target)}</td>
      <td><span class="badge ${a.result === 'Success' ? 'st-Resolved' : a.result === 'Simulated' ? 'st-Investigating' : 'st-Open'}">${escapeHtml(a.result)}</span></td>
      <td>${escapeHtml(a.details)}</td>
    </tr>
  `).join('');
}

window.blockIpAddress = async function (ip, reason, durationMinutes = null) {
  try {
    const body = { ipAddress: ip, reason };
    if (durationMinutes !== null && durationMinutes !== undefined) {
      body.durationMinutes = durationMinutes;
    }
    const res = await fetchJson('/api/firewall/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    showToast(res.message, 'success');
    await refreshActiveTab();
  } catch (e) {
    showToast(`IP engelleme hatası: ${e.message}`, 'error');
  }
};

window.unblockIpAddress = async function (ip) {
  try {
    const res = await fetchJson('/api/firewall/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ipAddress: ip })
    });
    showToast(res.message, 'success');
    await refreshActiveTab();
  } catch (e) {
    showToast(`Engel kaldırılamadı: ${e.message}`, 'error');
  }
};

window.blockAllAttackingIps = async function () {
  try {
    const res = await fetchJson('/api/firewall/block-all-threats', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    showToast(res.message, res.blockedCount > 0 ? 'success' : 'info');
    await refreshActiveTab();
  } catch (e) {
    showToast(`Toplu engelleme hatası: ${e.message}`, 'error');
  }
};

window.unblockAllActiveIps = async function () {
  try {
    const res = await fetchJson('/api/firewall/unblock-all', { method: 'POST' });
    showToast(res.message, res.unblockedCount > 0 ? 'success' : 'info');
    await refreshActiveTab();
  } catch (e) {
    showToast(`Toplu kaldırma hatası: ${e.message}`, 'error');
  }
};

async function syncAutopilotIndicator() {
  try {
    const s = await fetchJson('/api/soar/settings');
    renderAutopilotButton(!!s.autoBlockFirewallEnabled);
  } catch { }
}

function renderAutopilotButton(isOn) {
  const btn = document.getElementById('btnAutopilotToggle');
  const lbl = document.getElementById('autopilotLabel');
  if (!btn || !lbl) return;
  btn.classList.toggle('autopilot-on', isOn);
  lbl.textContent = isOn ? 'Otopilot: AÇIK' : 'Otopilot: KAPALI';
}

async function toggleAutopilotMode() {
  try {
    const s = await fetchJson('/api/soar/settings');
    s.autoBlockFirewallEnabled = !s.autoBlockFirewallEnabled;
    await fetchJson('/api/soar/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(s)
    });
    renderAutopilotButton(s.autoBlockFirewallEnabled);
    showToast(
      s.autoBlockFirewallEnabled
        ? 'Otopilot Kalkan AÇILDI: Yeni gelen tüm saldırgan IP\'ler artık otomatik engellenecek!'
        : 'Otopilot Kalkan KAPATILDI: Manuel veya tek-tık toplu engelleme modundasınız.',
      'success'
    );
    if (activeTab === 'soar') await loadSoarTab();
  } catch (e) {
    showToast(`Otopilot değiştirilemedi: ${e.message}`, 'error');
  }
}

window.openIntelModal = async function (ip) {
  const modal = document.getElementById('intelModal');
  const body = document.getElementById('intelModalBody');
  modal.classList.remove('hidden');
  body.innerHTML = `<div class="empty-state"><strong>${escapeHtml(ip)}</strong> sorgulanıyor (GeoIP / AbuseIPDB / VirusTotal)...</div>`;
  try {
    const data = await fetchJson(`/api/threat-intel/${encodeURIComponent(ip)}`);
    body.innerHTML = renderIntelMarkup(data);
  } catch (e) {
    body.innerHTML = `<div class="empty-state" style="color:#ff6b81;">Sorgu hatası: ${escapeHtml(e.message)}</div>`;
  }
};

window.closeIntelModal = function () {
  document.getElementById('intelModal').classList.add('hidden');
};

function renderIntelMarkup(d) {
  const sevClass = d.riskVerdict.includes('Kritik') ? 'sev-Critical'
    : d.riskVerdict.includes('Yüksek') || d.riskVerdict.includes('Şüpheli') ? 'sev-High'
    : 'sev-Medium';

  return `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px;">
      <div class="mono" style="font-size:17px;font-weight:700;color:#fff;">${escapeHtml(d.ipAddress)}</div>
      <span class="badge ${sevClass}">${escapeHtml(d.riskVerdict)}</span>
    </div>
    <div style="font-size:12.5px;color:#cbd5e1;">${escapeHtml(d.summary)}</div>
    <div class="intel-grid">
      <div class="intel-kv"><div class="k">ÜLKE / ŞEHİR</div><div class="v">${escapeHtml(d.country || '-')} ${d.city ? ' / ' + escapeHtml(d.city) : ''}</div></div>
      <div class="intel-kv"><div class="k">ISP / SAĞLAYICI</div><div class="v">${escapeHtml(d.isp || '-')}</div></div>
      <div class="intel-kv"><div class="k">ABUSEIPDB SKORU</div><div class="v">${d.abuseConfidenceScore != null ? '%' + d.abuseConfidenceScore + ' (' + (d.abuseTotalReports || 0) + ' rapor)' : 'API anahtarı yok'}</div></div>
      <div class="intel-kv"><div class="k">VIRUSTOTAL</div><div class="v">${d.virusTotalMalicious != null ? d.virusTotalMalicious + ' zararlı / ' + (d.virusTotalSuspicious || 0) + ' şüpheli' : 'API anahtarı yok'}</div></div>
      <div class="intel-kv"><div class="k">PROXY / VPN / TOR</div><div class="v">${d.isProxyOrVpn ? 'Tespit Edildi' : 'Hayır'}</div></div>
      <div class="intel-kv"><div class="k">VERİ MERKEZİ / HOSTING</div><div class="v">${d.isHosting ? 'Evet' : 'Hayır'}</div></div>
    </div>
    <div class="action-group" style="justify-content:flex-end;">
      ${!d.isPrivateNetwork ? `<button class="btn btn-crimson btn-sm" onclick="blockIpAddress('${escapeAttr(d.ipAddress)}', 'Threat Intel (${escapeAttr(d.riskVerdict)})'); closeIntelModal();">Bu IP'yi Firewall'da Engelle</button>` : ''}
    </div>
  `;
}

async function loadRules() {
  const rules = await fetchJson('/api/rules');
  const container = document.getElementById('rulesContainer');

  container.innerHTML = rules.map(r => `
    <div class="rule-card">
      <div class="rule-head">
        <div>
          <strong>${escapeHtml(r.ruleName)}</strong>
          <span class="mono-badge" style="margin-left:8px;">${escapeHtml(r.ruleCode)} • Event ${r.targetEventId}</span>
        </div>
        <label class="check-line">
          <input type="checkbox" id="rule-en-${r.ruleId}" ${r.isEnabled ? 'checked' : ''} />
          <span>Aktif</span>
        </label>
      </div>
      <div class="rule-desc">${escapeHtml(r.description || '')}</div>
      <div class="rule-controls">
        <label>Eşik (Adet)
          <input type="number" id="rule-th-${r.ruleId}" value="${r.thresholdCount}" min="1" max="500" />
        </label>
        <label>Pencere (dk)
          <input type="number" id="rule-win-${r.ruleId}" value="${r.windowMinutes}" min="1" max="1440" />
        </label>
        <label>Seviye
          <select id="rule-sev-${r.ruleId}">
            <option value="Medium" ${r.severity === 'Medium' ? 'selected' : ''}>Medium</option>
            <option value="High" ${r.severity === 'High' ? 'selected' : ''}>High</option>
            <option value="Critical" ${r.severity === 'Critical' ? 'selected' : ''}>Critical</option>
          </select>
        </label>
        <button class="btn btn-lime btn-sm" onclick="saveRule(${r.ruleId}, ${r.cooldownMinutes})">Kaydet</button>
      </div>
    </div>
  `).join('');
}

window.saveRule = async function (ruleId, cooldownMinutes) {
  const payload = {
    thresholdCount: parseInt(document.getElementById(`rule-th-${ruleId}`).value, 10),
    windowMinutes: parseInt(document.getElementById(`rule-win-${ruleId}`).value, 10),
    cooldownMinutes,
    severity: document.getElementById(`rule-sev-${ruleId}`).value,
    isEnabled: document.getElementById(`rule-en-${ruleId}`).checked
  };
  try {
    await fetchJson(`/api/rules/${ruleId}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    showToast('SQL tespit kuralı kaydedildi.', 'success');
  } catch (e) {
    showToast(`Kural kaydedilemedi: ${e.message}`, 'error');
  }
};

function isActionableIp(ip) {
  return ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip !== '127.0.0.1';
}

async function fetchJson(url, options) {
  const resp = await fetch(url, options);
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const data = await resp.json();
      if (data.message) msg = data.message;
    } catch {
      const txt = await resp.text();
      if (txt) msg = txt;
    }
    throw new Error(msg);
  }
  return await resp.json();
}

function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4600);
}

function formatNumber(n) {
  return new Intl.NumberFormat('tr-TR').format(n || 0);
}

function formatTime(utcStr) {
  if (!utcStr) return '-';
  const d = new Date(utcStr.endsWith('Z') ? utcStr : utcStr + 'Z');
  return d.toLocaleTimeString('tr-TR');
}

function formatDateTime(utcStr) {
  if (!utcStr) return '-';
  const d = new Date(utcStr.endsWith('Z') ? utcStr : utcStr + 'Z');
  return d.toLocaleString('tr-TR');
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function escapeAttr(str) {
  return escapeHtml(str).replace(/'/g, '&#39;');
}
