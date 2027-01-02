// On-demand web services: reverse proxy (Nginx), domain certificates, Docker.
const APPS_TIMER = {enabled: '已开启', disabled: '未开启', error: '运行异常'};
const APPS_ZONE = {open: '已放行', closed: '未放行', restricted: '来源受限', unknown: '未知'};
const appsState = {
  sites: null, certsTab: 'domain', sitesNumber: 0, sitesTimer: null,
  docker: null, dockerTab: 'containers', dockerNumber: 0, dockerTimer: null,
  jobsSeen: {}, logsContainer: '', logJob: '', logTimer: null,
  terminalSession: '', terminalSince: 0, terminalTimer: null,
  terminalPolling: false, terminalPollAgain: false, terminalSending: false,
};

function appActiveJob(jobs) {
  return (jobs || []).find(job => job.status === 'queued' || job.status === 'running') || null;
}
function appJobText(job) {
  if (!job) return '';
  const states = {queued: '排队中', running: '执行中', success: '已完成', failed: '失败'};
  return `${job.label || '任务'}：${states[job.status] || job.status}${job.message ? ' · ' + job.message : ''}`;
}
function appRemaining(seconds) {
  seconds = Number(seconds) || 0;
  if (seconds <= 0) return '已到期';
  const days = Math.floor(seconds / 86400), hours = Math.floor((seconds % 86400) / 3600);
  if (days) return `${days} 天 ${hours} 小时`;
  if (hours) return `${hours} 小时`;
  return '不足 1 小时';
}
function appAnnounceJobs(scope, jobs) {
  for (const job of jobs || []) {
    const previous = appsState.jobsSeen[job.id];
    if ((previous === 'queued' || previous === 'running') &&
        (job.status === 'success' || job.status === 'failed')) {
      const visible = (scope === 'sites' && !$('sites-panel').hidden) ||
                      (scope === 'docker' && !$('docker-panel').hidden);
      if (visible) {
        if (job.status === 'success') showToast(job.message || '任务完成', false);
        else showToastErr(job.message || '任务失败');
      }
    }
    appsState.jobsSeen[job.id] = job.status;
  }
}

function appsRenderJobProgress(progressId, logBtnId, jobs) {
  const box = document.getElementById(progressId);
  const logBtn = document.getElementById(logBtnId);
  const active = appActiveJob(jobs);
  const latest = (jobs || [])[0] || null;
  const job = active || latest;
  if (!box) return;
  if (!job) {
    box.hidden = true;
    if (logBtn) logBtn.hidden = true;
    return;
  }
  const pct = Math.max(0, Math.min(100, Number(job.progress) ||
    (job.status === 'success' ? 100 : 0)));
  box.hidden = false;
  box.dataset.status = job.status;
  box.setAttribute('aria-valuenow', String(pct));
  const bar = box.querySelector('.apps-progress-bar');
  const text = box.querySelector('.apps-progress-text');
  if (bar) bar.style.width = pct + '%';
  const stateLabels = {queued: '排队中', running: '执行中', success: '已完成', failed: '失败'};
  if (text) text.textContent = `${job.label || '任务'} · ${stateLabels[job.status] || job.status} · ${pct}%` +
    (job.message ? ' · ' + job.message : '');
  if (logBtn) {
    logBtn.hidden = false;
    logBtn.disabled = false;
    logBtn.dataset.jobId = job.id;
    logBtn.onclick = () => openComponentLog(job.id, (job.label || '组件') + ' 终端日志');
  }
}

async function refreshComponentLog() {
  if (!appsState.logJob) return;
  const modal = $('component-log-modal');
  if (!modal || !modal.classList.contains('open')) return;
  clearTimeout(appsState.logTimer);
  try {
    const data = await adminRequest('components/job/log', {id: appsState.logJob});
    const job = data.job || {};
    const states = {queued: '排队中', running: '执行中', success: '已完成', failed: '失败'};
    setT('component-log-meta', `${job.label || '任务'} · ${states[job.status] || job.status || ''} · ${Number(job.progress) || 0}%` +
      (job.message ? ' · ' + job.message : ''));
    const box = $('component-log-text');
    box.textContent = data.log || (job.message || '暂无日志');
    box.scrollTop = box.scrollHeight;
    if (job.status === 'queued' || job.status === 'running') {
      appsState.logTimer = setTimeout(refreshComponentLog, 1500);
    }
  } catch (e) {
    setT('component-log-meta', '读取失败：' + e.message);
  }
}

function openComponentLog(jobId, title) {
  appsState.logJob = jobId;
  setT('component-log-title', title || '终端日志');
  setT('component-log-meta', '正在读取日志…');
  setT('component-log-text', '');
  $('component-log-modal').classList.add('open');
  refreshComponentLog();
}
function appOpenFiles(path) {
  if (!path) return;
  try { sessionStorage.setItem('huilang.filesTarget', path); } catch (_) { /* ignore */ }
  location.hash = '#files';
}
function appOpenJobLog(data, fallbackLabel, targetName) {
  const job = data && data.job;
  if (!job || !job.id) return false;
  const label = job.label || fallbackLabel || '后台任务';
  openComponentLog(job.id, label + (targetName ? ' · ' + targetName : '') + ' · 终端日志');
  return true;
}

// ---------- Reverse proxy and domain certificates ----------

async function loadSites() {
  clearTimeout(appsState.sitesTimer);
  const number = ++appsState.sitesNumber;
  try {
    const data = await adminRequest('sites/status');
    if (number !== appsState.sitesNumber) return;
    appsState.sites = data;
    appAnnounceJobs('sites', data.jobs);
    renderSitesPage();
    renderCertsPage();
  } catch (e) {
    if (number !== appsState.sitesNumber) return;
    appsState.sites = null;
    setT('nginx-state', '读取失败');
    $('nginx-state').className = 'tag status-pause';
    setT('nginx-info', e.message);
    setT('nginx-job', '');
    $('nginx-job').classList.add('apps-bad');
    setT('sites-note', e.message);
    $('sites-note').classList.add('ops-warning');
    $('sites-metrics').hidden = true;
    $('sites-list').replaceChildren(element('div', '读取失败：' + e.message, 'empty-state'));
    $('certs-list').replaceChildren(element('div', '读取失败：' + e.message, 'empty-state'));
    setT('cert-note', e.message);
    $('cert-note').classList.add('ops-warning');
    $('nginx-install').hidden = true;
    $('nginx-uninstall').hidden = true;
    $('sites-add').hidden = true;
    appsRenderJobProgress('nginx-progress', 'nginx-log-btn', []);
  }
  const jobs = (appsState.sites && appsState.sites.jobs) || [];
  const active = appActiveJob(jobs.filter(job => ['install_nginx', 'uninstall_nginx',
    'domain_cert_issue', 'domain_cert_renew'].includes(job.kind)));
  appsState.sitesTimer = setTimeout(() => {
    if ((!$('sites-panel').hidden || !$('certs-panel').hidden) && !document.hidden) loadSites();
  }, active ? 2500 : 30000);
}

function appCertStatus(record, jobs) {
  const busy = (jobs || []).some(job =>
    (job.kind === 'domain_cert_issue' || job.kind === 'domain_cert_renew') &&
    job.target === record.id && (job.status === 'queued' || job.status === 'running'));
  if (busy) return {text: '处理中', tone: 'active', busy: true};
  if (record.files_ready && record.valid) {
    return {text: record.remaining < 7 * 86400 ? '即将到期' : '有效',
            tone: record.remaining < 7 * 86400 ? 'warn' : 'ok', busy: false};
  }
  if (record.files_ready) return {text: '已过期', tone: 'danger', busy: false};
  if ((record.last_result || '').includes('失败')) return {text: '签发失败', tone: 'danger', busy: false};
  return {text: '待签发', tone: 'warn', busy: false};
}

function renderSitesPage() {
  const data = appsState.sites;
  if (!data) return;
  const ng = data.nginx || {};
  const jobs = data.jobs || [];
  const nginxJobs = jobs.filter(job => job.kind === 'install_nginx' || job.kind === 'uninstall_nginx');
  const active = appActiveJob(nginxJobs);
  const latest = nginxJobs[0] || null;
  const running = ng.installed && ng.managed && ng.active;
  setT('nginx-state', !ng.installed ? '未安装' : !ng.active ? '已安装 · 未运行'
    : !ng.managed ? '已安装 · 未接入托管' : '运行中');
  $('nginx-state').className = 'tag ' + (running ? 'status-run' : 'status-pause');
  setT('nginx-info', ng.installed
    ? `版本 ${ng.version || '未知'} · 服务${ng.active ? '运行中' : '未运行'} · ${ng.managed ? '已接入 HuiLang 托管配置' : '尚未接入托管配置'}`
    : 'Nginx 默认不安装；需要反向代理时再点击右侧「安装 Nginx」。');
  const install = $('nginx-install');
  install.hidden = running;
  install.textContent = !ng.installed ? '安装 Nginx' : '接入并启动 Nginx';
  install.disabled = !!active;
  const uninstall = $('nginx-uninstall');
  uninstall.hidden = !ng.installed;
  uninstall.disabled = !!active;
  setT('nginx-job', active ? appJobText(active) : (latest ? appJobText(latest) : ''));
  $('nginx-job').classList.toggle('apps-bad', !active && latest && latest.status === 'failed');
  appsRenderJobProgress('nginx-progress', 'nginx-log-btn', nginxJobs);

  const fw = data.firewall || {};
  const ports = fw.ports || {};
  const portText = port => APPS_ZONE[ports[port]] || '未知';
  let firewallText = '';
  if (fw.state === 'active') firewallText = `UFW 已启用 · 80/tcp：${portText('80')} · 443/tcp：${portText('443')}`;
  else if (fw.state === 'inactive') firewallText = 'UFW 未启用，请在云安全组或系统防火墙放行 80 / 443';
  else if (fw.state === 'missing') firewallText = '未安装 UFW，未修改防火墙';
  else firewallText = fw.warning || 'UFW 状态未知';
  setT('sites-firewall', firewallText);
  $('sites-open-ports').hidden = !(ng.installed && fw.state === 'active');

  const sites = data.sites || [];
  const certs = data.certs || [];
  opsMetrics('sites-metrics', [
    ['站点', sites.length], ['已启用', sites.filter(site => site.enabled).length],
    ['证书', certs.length], ['有效证书', certs.filter(record => record.valid).length],
  ]);
  $('sites-add').hidden = !(ng.installed && ng.managed);

  const notes = [];
  if (data.sites_error) notes.push(data.sites_error);
  if (data.certs_error) notes.push(data.certs_error);
  setT('sites-note', notes.join(' '));
  $('sites-note').classList.toggle('ops-warning', notes.length > 0);

  const certById = new Map(certs.map(record => [record.id, record]));
  const siteRows = sites.map(site => {
    const name = element('strong', site.name);
    let https;
    if (site.ssl) {
      const record = certById.get(site.cert_id);
      const ready = !!record && record.files_ready && record.valid;
      const certJob = jobs.find(job => (job.kind === 'domain_cert_issue' || job.kind === 'domain_cert_renew')
        && job.target === site.cert_id && (job.status === 'queued' || job.status === 'running'));
      https = element('div');
      if (site.auto_cert && !ready) {
        https.append(opsBadge(certJob ? '自动申请中' : 'HTTPS 待签发', certJob ? 'active' : 'warn'));
        https.append(element('small', certJob ? '签发成功后自动启用 HTTPS'
          : (record ? (record.last_result || '等待证书就绪') : '证书记录不存在'),
          'apps-sub' + (record ? '' : ' apps-bad')));
      } else {
        https.append(opsBadge('HTTPS', 'ok'));
        https.append(element('small', record ? '证书到期 ' + (record.expires || '未知') : '证书记录不存在',
          'apps-sub' + (record ? '' : ' apps-bad')));
      }
    } else {
      https = element('span', '仅 HTTP', 'apps-sub');
    }
    const actions = [
      actionButton('编辑', () => openSiteModal(site)),
      actionButton(site.enabled ? '停用' : '启用', btn => appSiteToggle(btn, site),
        site.enabled ? 'warn' : 'resume'),
      actionButton('删除', btn => appSiteDelete(btn, site), 'danger'),
    ];
    return [name, element('div', site.domains.join('\n'), 'apps-domains'),
      element('code', site.upstream), https,
      site.enabled ? opsBadge('已启用', 'ok') : opsBadge('已停用', 'warn'), actions];
  });
  opsTable('sites-list', ['站点', '域名', '上游', 'HTTPS', '状态', '操作'], siteRows,
    ng.installed && ng.managed ? '暂无站点，点击右上角「添加站点」创建反向代理。' : 'Nginx 安装并接入托管配置后可添加站点。');
}

function renderCertsPage() {
  const data = appsState.sites;
  if (!data) return;
  const jobs = data.jobs || [];
  const certJobs = jobs.filter(job => job.kind === 'domain_cert_issue' || job.kind === 'domain_cert_renew');
  const active = appActiveJob(certJobs);
  const certs = data.certs || [];
  const notes = [];
  if (data.certs_error) notes.push(data.certs_error);
  setT('cert-note', `自动续期定时器：${APPS_TIMER[data.timer] || '未知'} · ACME 客户端：${data.acme ? '已在服务器上' : '首次申请时自动获取'}` +
    (active ? ' · ' + appJobText(active) : '') + (notes.length ? ' · ' + notes.join(' ') : ''));
  $('cert-note').classList.toggle('ops-warning', notes.length > 0);
  const certRows = certs.map(record => {
    const status = appCertStatus(record, certJobs);
    const statusCell = element('div');
    statusCell.append(opsBadge(status.text, status.tone));
    const expiry = element('div');
    expiry.append(element('span', record.expires || '—'));
    if (record.files_ready) expiry.append(element('small',
      (record.valid ? '剩余 ' : '') + appRemaining(record.remaining), 'apps-sub'));
    const result = element('span', record.last_result || '—');
    if ((record.last_result || '').includes('失败')) result.className = 'apps-bad';
    const renew = actionButton(record.files_ready ? '续期' : '重试', btn => appCertRenew(btn, record));
    renew.disabled = status.busy;
    return [element('div', record.domains.join('\n'), 'apps-domains'), statusCell, expiry, result,
      [renew, actionButton('删除', btn => appCertDelete(btn, record), 'danger')]];
  });
  opsTable('certs-list', ['域名', '状态', '到期时间', '最近结果', '操作'], certRows,
    '暂无域名证书，点击「申请域名证书」创建。');
  syncCertsTab(!$('certs-panel').hidden);
}

function syncCertsTab(loadIp = true) {
  if (!['domain', 'ip'].includes(appsState.certsTab)) appsState.certsTab = 'domain';
  selectTab('certs-tabs', appsState.certsTab);
  $('certs-domain-view').hidden = appsState.certsTab !== 'domain';
  $('certs-ip-view').hidden = appsState.certsTab !== 'ip';
  if (appsState.certsTab === 'ip' && loadIp && typeof loadCertificate === 'function') loadCertificate();
}

function syncSiteCertField() {
  const on = $('site-ssl').checked;
  const auto = on && $('site-auto-cert').checked;
  $('site-auto-row').hidden = !on;
  $('site-auto-cert').disabled = !on;
  $('site-cert-row').hidden = !on || auto;
  $('site-cert').disabled = !on || auto;
  $('site-cert').required = on && !auto;
  const certs = (appsState.sites && appsState.sites.certs) || [];
  let hint = '';
  if (on && auto) {
    hint = '保存后按站点域名自动申请证书：已有可用证书会直接复用，签发成功后自动启用 HTTPS。也可以关闭此选项手动选择已有证书。';
  } else if (on && !certs.length) {
    hint = '尚无域名证书，请先到「域名证书」标签页申请，或勾选「自动申请证书」。';
  }
  setT('site-hint', hint);
}
function fillSiteCertSelect(selectedId) {
  const select = $('site-cert');
  select.replaceChildren(new Option('请选择证书', ''));
  for (const record of (appsState.sites && appsState.sites.certs) || []) {
    const usable = record.files_ready && record.valid;
    const label = `${record.domains.join(', ')}（到期 ${record.expires || '未知'}）` + (usable ? '' : ' · 不可用');
    select.append(new Option(label, record.id, false, record.id === selectedId));
  }
}
function openSiteModal(site) {
  const form = $('site-form');
  form.reset();
  const editing = !!site;
  setT('site-modal-title', editing ? '编辑站点' : '添加站点');
  $('site-id').value = editing ? site.id : '';
  $('site-name').value = editing ? site.name : '';
  $('site-domains').value = editing ? site.domains.join('\n') : '';
  $('site-upstream').value = editing ? site.upstream : 'http://127.0.0.1:';
  $('site-websocket').checked = editing ? site.websocket : true;
  $('site-enabled').checked = editing ? site.enabled : true;
  $('site-ssl').checked = editing ? site.ssl : false;
  $('site-auto-cert').checked = editing ? !!site.auto_cert : true;
  fillSiteCertSelect(editing ? site.cert_id : '');
  syncSiteCertField();
  $('site-modal').classList.add('open');
  $('site-name').focus();
}
function openCertModal() {
  $('cert-form').reset();
  const data = appsState.sites || {};
  const ng = data.nginx || {};
  const domains = data.domains || [];
  let hint = 'HTTP-01 验证需要域名解析到本机公网 IP，且公网可访问 TCP 80。';
  if (ng.active) hint += ' Nginx 正在运行：请先将域名添加到已启用的反向代理站点（使用共享 webroot 验证）。';
  else hint += ' Nginx 未运行：将使用 standalone 验证（需要本机 TCP 80 空闲）。';
  if (domains.length) hint += ` 当前已启用的站点域名：${domains.join('、')}。`;
  setT('cert-hint', hint);
  $('cert-modal').classList.add('open');
  $('cert-domains').focus();
}

async function appSiteToggle(btn, site) {
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('sites/toggle', {id: site.id, enabled: !site.enabled});
    showToast(data.msg || '已更新', false);
  } catch (e) {
    showToastErr(e.message);
    btn.disabled = false;
  }
  await loadSites();
}
async function appSiteDelete(btn, site) {
  if (btn.disabled) return;
  if (!confirm(`删除站点「${site.name}」？将立即停止该站点的反向代理，证书会保留。`)) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('sites/delete', {id: site.id});
    showToast(data.msg || '站点已删除', false);
  } catch (e) {
    showToastErr(e.message);
    btn.disabled = false;
  }
  await loadSites();
}
async function appCertRenew(btn, record) {
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('certs/renew', {id: record.id});
    showToast(data.msg || '续期任务已开始，可在页面查看进度', false);
  } catch (e) {
    showToastErr(e.message);
    btn.disabled = false;
  }
  await loadSites();
}
async function appCertDelete(btn, record) {
  if (btn.disabled) return;
  if (!confirm(`删除域名证书 ${record.domains.join('、')}？\n正在使用该证书的反向代理站点需先修改或删除。`)) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('certs/delete', {id: record.id});
    showToast(data.msg || '域名证书已删除', false);
  } catch (e) {
    showToastErr(e.message);
    btn.disabled = false;
  }
  await loadSites();
}

$('sites-refresh').onclick = () => loadSites();
$('certs-refresh').onclick = () => { loadSites(); };
$('certs-tabs').onclick = event => {
  const button = event.target.closest('[data-tab]');
  if (!button) return;
  appsState.certsTab = button.dataset.tab;
  syncCertsTab(true);
};
$('nginx-install').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm('现在使用系统软件源安装并启动 Nginx，并接入 HuiLang 托管配置？')) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('components/install', {component: 'nginx'});
    showToast(data.msg || '安装任务已开始，请稍候…', false);
  } catch (e) {
    showToastErr(e.message);
  }
  await loadSites();
};
$('nginx-uninstall').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm('卸载 Nginx 将停止并卸载 Nginx 软件包，移除 HuiLang 托管配置；站点与证书记录会保留，重新安装后继续使用。确认卸载？')) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('components/uninstall', {component: 'nginx'});
    showToast(data.msg || '卸载任务已开始，请稍候…', false);
  } catch (e) {
    showToastErr(e.message);
  }
  await loadSites();
};
$('sites-open-ports').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm('在 UFW 中放行 TCP 80 和 443（所有来源）？已有来源限制的规则不会被改写。')) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('sites/open-ports', {});
    showToast(data.msg || '已处理', false);
  } catch (e) {
    showToastErr(e.message);
  }
  btn.disabled = false;
  await loadSites();
};
$('sites-add').onclick = () => openSiteModal(null);
$('cert-add').onclick = () => openCertModal();
$('site-ssl').onchange = syncSiteCertField;
$('site-auto-cert').onchange = syncSiteCertField;
$('site-form').onsubmit = async event => {
  event.preventDefault();
  const btn = $('site-save');
  if (btn.disabled) return;
  const sslOn = $('site-ssl').checked;
  const autoCert = sslOn && $('site-auto-cert').checked;
  const payload = {
    name: $('site-name').value,
    domains: $('site-domains').value,
    upstream: $('site-upstream').value,
    websocket: $('site-websocket').checked,
    enabled: $('site-enabled').checked,
    ssl: sslOn,
    auto_cert: autoCert,
    cert_id: sslOn && !autoCert ? $('site-cert').value : '',
  };
  const id = $('site-id').value;
  if (id) payload.id = id;
  btn.disabled = true;
  try {
    const data = await adminRequest('sites/save', payload);
    closeOpenModal();
    showToast(data.msg || '站点已保存', false);
  } catch (e) {
    showToastErr(e.message);
  }
  btn.disabled = false;
  await loadSites();
};
$('cert-form').onsubmit = async event => {
  event.preventDefault();
  const btn = $('cert-save');
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('certs/request', {domains: $('cert-domains').value});
    closeOpenModal();
    showToast(data.msg || '证书申请任务已开始', false);
    appsState.certsTab = 'domain';
  } catch (e) {
    showToastErr(e.message);
  }
  btn.disabled = false;
  await loadSites();
};

// ---------- Docker ----------

async function loadDocker() {
  clearTimeout(appsState.dockerTimer);
  const number = ++appsState.dockerNumber;
  try {
    const data = await adminRequest('docker/status');
    if (number !== appsState.dockerNumber) return;
    appsState.docker = data;
    appAnnounceJobs('docker', data.jobs);
    renderDockerPage();
  } catch (e) {
    if (number !== appsState.dockerNumber) return;
    appsState.docker = null;
    setT('docker-state', '读取失败');
    $('docker-state').className = 'tag status-pause';
    setT('docker-info', e.message);
    setT('docker-note', e.message);
    $('docker-note').classList.add('ops-warning');
    $('docker-metrics').hidden = true;
    $('docker-container-list').replaceChildren(element('div', '读取失败：' + e.message, 'empty-state'));
    $('docker-image-list').replaceChildren();
    $('compose-projects').replaceChildren();
    $('docker-install').hidden = true;
    $('docker-uninstall').hidden = true;
    $('docker-service-start').hidden = $('docker-service-restart').hidden = true;
    $('docker-run-open').hidden = true;
    appsRenderJobProgress('docker-progress', 'docker-log-btn', []);
  }
  const active = appActiveJob(appsState.docker && appsState.docker.jobs);
  appsState.dockerTimer = setTimeout(() => {
    if (!$('docker-panel').hidden && !document.hidden) loadDocker();
  }, active ? 2500 : 30000);
}

function renderDockerPage() {
  const data = appsState.docker;
  if (!data) return;
  const dk = data.docker || {};
  const jobs = data.jobs || [];
  const cardJobs = jobs.filter(job => job.kind === 'install_docker' || job.kind === 'uninstall_docker');
  const active = appActiveJob(jobs);
  const latest = jobs[0] || null;
  const running = dk.installed && dk.active;
  setT('docker-state', !dk.installed ? '未安装' : dk.active ? '运行中' : '已安装 · 未运行');
  $('docker-state').className = 'tag ' + (running ? 'status-run' : 'status-pause');
  setT('docker-info', !dk.installed
    ? 'Docker 默认不安装；需要时再点击右侧「安装 Docker」。'
    : `版本 ${dk.version || '未知'} · 服务${dk.active ? '运行中' : '未运行'} · Compose：${dk.compose ? (dk.compose_version || '可用') : '未安装'}`);
  const install = $('docker-install');
  install.hidden = dk.installed && dk.active && dk.compose;
  install.textContent = !dk.installed ? '安装 Docker' : (!dk.compose ? '安装 Compose 组件' : '启动并修复 Docker');
  install.disabled = !!active;
  const uninstall = $('docker-uninstall');
  uninstall.hidden = !dk.installed;
  uninstall.disabled = !!active;
  $('docker-service-start').hidden = !(dk.installed && !dk.active);
  $('docker-service-restart').hidden = !(dk.installed && dk.active);
  $('docker-service-start').disabled = $('docker-service-restart').disabled = !!active;
  setT('docker-job', active ? appJobText(active) : (latest ? appJobText(latest) : ''));
  $('docker-job').classList.toggle('apps-bad', !active && latest && latest.status === 'failed');
  appsRenderJobProgress('docker-progress', 'docker-log-btn', cardJobs);
  const errors = data.errors || [];
  setT('docker-note', errors.join('；'));
  $('docker-note').classList.toggle('ops-warning', errors.length > 0);

  const containers = data.containers || [];
  opsMetrics('docker-metrics', [
    ['Docker', !dk.installed ? '未安装' : dk.active ? '运行中' : '未运行', running ? 'ok' : 'warn'],
    ['Compose', dk.compose ? '可用' : '未安装', dk.compose ? 'ok' : 'warn'],
    ['容器', containers.length], ['运行中', containers.filter(c => c.state === 'running').length],
  ]);

  selectTab('docker-tabs', appsState.dockerTab);
  $('docker-containers').hidden = appsState.dockerTab !== 'containers';
  $('docker-images').hidden = appsState.dockerTab !== 'images';
  $('docker-compose').hidden = appsState.dockerTab !== 'compose';
  $('docker-run-open').hidden = !running;

  const stateLabels = {running: ['运行中', 'ok'], exited: ['已停止', 'warn'], created: ['已创建', 'warn'],
    paused: ['已暂停', 'warn'], restarting: ['重启中', 'active'], dead: ['异常', 'danger']};
  const containerRows = containers.map(container => {
    const name = element('div', container.name);
    name.append(element('small', container.id, 'apps-sub'));
    const stateCell = element('div');
    const badge = stateLabels[container.state] || [container.state || '未知', 'warn'];
    stateCell.append(opsBadge(badge[0], badge[1]));
    if (container.status) stateCell.append(element('small', container.status, 'apps-sub'));
    const actions = [];
    if (container.state === 'running') {
      actions.push(actionButton('停止', btn => appContainerAction(btn, 'stop', container), 'warn'));
      actions.push(actionButton('重启', btn => appContainerAction(btn, 'restart', container)));
    } else {
      actions.push(actionButton('启动', btn => appContainerAction(btn, 'start', container), 'resume'));
    }
    actions.push(actionButton('日志', () => appOpenLogs(container)));
    if (container.state === 'running') {
      actions.push(actionButton('终端', () => appOpenTerminal(container)));
    }
    if (container.state !== 'running') {
      actions.push(actionButton('删除', btn => appContainerRemove(btn, container), 'danger'));
    }
    return [name, element('code', container.image), stateCell, container.ports || '—',
      container.project || '—', actions];
  });
  opsTable('docker-container-list', ['名称', '镜像', '状态', '端口', '项目', '操作'], containerRows,
    running ? '暂无容器，点击「创建容器」或使用 Compose 编排。' : (dk.installed ? 'Docker 服务未运行。' : '安装 Docker 后可创建容器。'));

  opsTable('docker-image-list', ['镜像', '大小', '创建时间'],
    (data.images || []).map(image => [element('code', image.image), image.size, image.created]),
    '暂无本地镜像');

  const byProject = new Map();
  for (const container of containers) {
    if (container.project) byProject.set(container.project, (byProject.get(container.project) || 0) + 1);
  }
  const projectRows = (data.projects || []).map(project => [
    element('strong', project.name), element('span', project.updated || '—'),
    `${byProject.get(project.name) || 0} 个容器`,
    [
      actionButton('部署/更新', btn => appComposeAction(btn, 'up', project.name)),
      actionButton('编辑', () => appComposeLoad(project.name)),
      actionButton('文件管理', () => appOpenFiles(project.path)),
      actionButton('停止并移除', btn => appComposeAction(btn, 'down', project.name), 'danger'),
    ]]);
  opsTable('compose-projects', ['项目', '文件更新时间', '容器', '操作'], projectRows, '暂无已保存的 Compose 项目');
}

async function appContainerAction(btn, action, container) {
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('docker/container', {action, id: container.id});
    showToast(data.msg || '已执行', false);
  } catch (e) {
    showToastErr(e.message);
    btn.disabled = false;
  }
  await loadDocker();
}
async function appContainerRemove(btn, container) {
  if (btn.disabled) return;
  if (!confirm(`删除容器「${container.name}」？容器内未挂载的数据会丢失。`)) return;
  await appContainerAction(btn, 'remove', container);
}
function openDockerRunModal() {
  $('docker-run-form').reset();
  $('docker-run-modal').classList.add('open');
  $('docker-run-image').focus();
}
async function appOpenLogs(container) {
  appsState.logsContainer = container.id;
  setT('docker-logs-title', '容器日志 · ' + container.name);
  setT('docker-logs-text', '读取中…');
  $('docker-logs-modal').classList.add('open');
  await appRefreshLogs();
}
async function appRefreshLogs() {
  if (!appsState.logsContainer) return;
  const btn = $('docker-logs-refresh');
  btn.disabled = true;
  try {
    const data = await adminRequest('docker/logs', {id: appsState.logsContainer, tail: 300});
    setT('docker-logs-text', data.text || '（暂无日志）');
  } catch (e) {
    setT('docker-logs-text', '读取失败：' + e.message);
  }
  btn.disabled = false;
}
async function appComposeLoad(name) {
  try {
    const data = await adminRequest('docker/compose/read', {name});
    $('compose-name').value = data.name;
    $('compose-content').value = data.content || '';
    $('compose-content').scrollTop = 0;
    $('compose-content').setSelectionRange(0, 0);
    appsState.dockerTab = 'compose';
    renderDockerPage();
    $('docker-compose').scrollIntoView({behavior: 'smooth', block: 'start'});
    $('compose-name').focus({preventScroll: true});
  } catch (e) {
    showToastErr(e.message);
  }
}
async function appComposeAction(btn, action, name) {
  if (btn.disabled) return;
  if (action === 'down' && !confirm(`停止并移除 Compose 项目「${name}」的容器和网络？数据卷不会删除。`)) return;
  btn.disabled = true;
  try {
    const payload = action === 'up' ? {action: 'up', name} : {action: 'down', name};
    const data = await adminRequest('docker/compose', payload);
    showToast(data.msg || '已提交任务', false);
    appOpenJobLog(data, action === 'up' ? '部署 Compose' : '停止 Compose', name);
  } catch (e) {
    showToastErr(e.message);
    btn.disabled = false;
  }
  await loadDocker();
}

$('docker-refresh').onclick = () => loadDocker();
$('docker-uninstall').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm('卸载 Docker 将停止并卸载 Docker 软件包；容器、镜像与数据卷文件会保留在磁盘上，但不再运行。确认卸载？')) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('components/uninstall', {component: 'docker'});
    showToast(data.msg || '卸载任务已开始，请稍候…', false);
  } catch (e) {
    showToastErr(e.message);
  }
  await loadDocker();
};
$('docker-tabs').onclick = event => {
  const button = event.target.closest('[data-tab]');
  if (!button) return;
  appsState.dockerTab = button.dataset.tab;
  renderDockerPage();
};
$('docker-install').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm('现在使用系统软件源安装并启动 Docker，并尝试安装 Docker Compose 组件？')) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('components/install', {component: 'docker'});
    showToast(data.msg || '安装任务已开始，请稍候…', false);
  } catch (e) {
    showToastErr(e.message);
  }
  await loadDocker();
};
for (const action of ['start', 'restart']) {
  $('docker-service-' + action).onclick = async event => {
    const btn = event.currentTarget;
    if (btn.disabled) return;
    if (!confirm(`${action === 'start' ? '启动' : '重启'} Docker 服务？正在运行的容器可能短暂中断。`)) return;
    btn.disabled = true;
    try {
      const data = await adminRequest('docker/service', {action});
      showToast(data.msg || '已执行', false);
    } catch (e) {
      showToastErr(e.message);
    }
    btn.disabled = false;
    await loadDocker();
  };
}
$('docker-run-open').onclick = () => openDockerRunModal();
$('docker-run-form').onsubmit = async event => {
  event.preventDefault();
  const btn = $('docker-run-save');
  if (btn.disabled) return;
  const payload = {
    name: $('docker-run-name').value,
    image: $('docker-run-image').value,
    ports: $('docker-run-ports').value,
    env: $('docker-run-env').value,
    volumes: $('docker-run-volumes').value,
    restart: $('docker-run-restart').value,
  };
  btn.disabled = true;
  try {
    const data = await adminRequest('docker/run', payload);
    closeOpenModal();
    showToast(data.msg || '容器创建任务已开始，请稍候…', false);
  } catch (e) {
    showToastErr(e.message);
  }
  btn.disabled = false;
  await loadDocker();
};
$('docker-pull-form').onsubmit = async event => {
  event.preventDefault();
  const btn = event.target.querySelector('button[type=submit]');
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('docker/pull', {image: $('docker-pull-image').value});
    showToast(data.msg || '镜像拉取任务已开始，请稍候…', false);
    $('docker-pull-image').value = '';
  } catch (e) {
    showToastErr(e.message);
  }
  btn.disabled = false;
  await loadDocker();
};
function appTerminalAppend(text) {
  const out = $('terminal-output');
  if (!text) return;
  out.textContent += text;
  if (out.textContent.length > 200000) out.textContent = out.textContent.slice(-200000);
  out.scrollTop = out.scrollHeight;
}
function appTerminalStopPolling() {
  if (appsState.terminalTimer) {
    clearTimeout(appsState.terminalTimer);
    appsState.terminalTimer = null;
  }
}
function appTerminalSetEnabled(enabled) {
  $('terminal-input').disabled = !enabled;
  $('terminal-send').disabled = !enabled;
}
async function appCloseTerminal() {
  appTerminalStopPolling();
  const session = appsState.terminalSession;
  appsState.terminalSession = '';
  appsState.terminalSince = 0;
  appTerminalSetEnabled(false);
  if (session) {
    try { await adminRequest('docker/terminal/close', {session}); } catch (e) { /* 会话可能已结束 */ }
  }
}
async function appTerminalPoll() {
  const state = appsState;
  if (state.terminalPolling) {
    state.terminalPollAgain = true;
    return;
  }
  const session = state.terminalSession;
  if (!session) return;
  if (!$('terminal-modal').classList.contains('open')) {
    appCloseTerminal();
    return;
  }
  state.terminalPolling = true;
  state.terminalPollAgain = false;
  let schedule = false;
  try {
    const data = await adminRequest('docker/terminal/poll', {session, since: state.terminalSince});
    if (state.terminalSession === session) {
      appTerminalAppend(data.chunk || '');
      state.terminalSince = data.next || state.terminalSince;
      if (!data.alive) {
        appTerminalAppend('\n[终端会话已结束]');
        state.terminalSession = '';
        appTerminalSetEnabled(false);
      } else if (!$('terminal-modal').classList.contains('open')) {
        appCloseTerminal();
      } else {
        schedule = true;
      }
    } else {
      schedule = !!state.terminalSession;
    }
  } catch (e) {
    if (state.terminalSession === session) {
      appTerminalAppend('\n[读取终端失败：' + e.message + ']');
      state.terminalSession = '';
      appTerminalSetEnabled(false);
    } else {
      schedule = !!state.terminalSession;
    }
  } finally {
    state.terminalPolling = false;
  }
  if (state.terminalPollAgain) {
    state.terminalPollAgain = false;
    if (state.terminalSession) {
      appTerminalPoll();
      return;
    }
  }
  if (schedule && state.terminalSession === session) {
    state.terminalTimer = setTimeout(appTerminalPoll, 350);
  }
}
function appOpenTerminal(container) {
  if (container.state !== 'running') {
    showToastErr('容器未运行，无法进入终端');
    return;
  }
  appCloseTerminal();
  appsState.terminalSession = '';
  appsState.terminalSince = 0;
  setT('terminal-title', '容器终端 · ' + container.name);
  setT('terminal-output', '正在连接容器终端…');
  $('terminal-input').value = '';
  appTerminalSetEnabled(false);
  $('terminal-modal').classList.add('open');
  (async () => {
    try {
      const data = await adminRequest('docker/terminal/open', {id: container.id});
      if (!$('terminal-modal').classList.contains('open')) {
        try { await adminRequest('docker/terminal/close', {session: data.session}); } catch (e) { /* ignore */ }
        return;
      }
      appsState.terminalSession = data.session;
      appsState.terminalSince = 0;
      setT('terminal-output', '');
      appTerminalSetEnabled(true);
      $('terminal-input').focus();
      appTerminalPoll();
    } catch (e) {
      setT('terminal-output', '打开终端失败：' + e.message);
    }
  })();
}
$('terminal-form').onsubmit = async event => {
  event.preventDefault();
  const session = appsState.terminalSession;
  if (!session || appsState.terminalSending) return;
  const input = $('terminal-input');
  const text = input.value;
  input.value = '';
  input.focus();
  appsState.terminalSending = true;
  try {
    await adminRequest('docker/terminal/input', {session, text});
    appTerminalStopPolling();
    appTerminalPoll();
  } catch (e) {
    appTerminalAppend('\n[' + e.message + ']');
  } finally {
    appsState.terminalSending = false;
  }
};
$('terminal-interrupt').onclick = async () => {
  const session = appsState.terminalSession;
  if (!session) return;
  try {
    await adminRequest('docker/terminal/input', {session, text: '\u0003', enter: false});
    appTerminalStopPolling();
    appTerminalPoll();
  } catch (e) {
    appTerminalAppend('\n[' + e.message + ']');
  }
};
$('terminal-clear').onclick = () => { setT('terminal-output', ''); $('terminal-input').focus(); };
$('terminal-close').onclick = () => { appCloseTerminal(); closeOpenModal(); };

$('compose-form').onsubmit = async event => {
  event.preventDefault();
  const btn = $('compose-save');
  if (btn.disabled) return;
  const name = $('compose-name').value.trim();
  const content = $('compose-content').value;
  if (!name || !content.trim()) {
    showToastErr('请填写项目名与 compose.yml 内容');
    return;
  }
  btn.disabled = true;
  try {
    const data = await adminRequest('docker/compose', {action: 'up', name, content});
    showToast(data.msg || '已提交部署', false);
    appOpenJobLog(data, '部署 Compose', name);
  } catch (e) {
    showToastErr(e.message);
  }
  btn.disabled = false;
  await loadDocker();
};
$('compose-clear').onclick = () => {
  $('compose-form').reset();
  $('compose-name').focus();
};
$('docker-logs-refresh').onclick = appRefreshLogs;

$('component-log-refresh').onclick = () => refreshComponentLog();
document.addEventListener('visibilitychange', () => {
  if (document.hidden) return;
  if (!$('sites-panel').hidden || !$('certs-panel').hidden) loadSites();
  if (!$('docker-panel').hidden) loadDocker();
  if (!$('certs-panel').hidden && appsState.certsTab === 'ip' && typeof loadCertificate === 'function') loadCertificate();
});
