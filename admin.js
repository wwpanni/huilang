// Only embedded in the authenticated main panel. Treat all system output as text.
const adminHeaders = {'X-HuiLang-Admin': '1'};
async function adminRequest(path, payload) {
  const options = {method:'POST', credentials:'same-origin', headers:{...adminHeaders}};
  if (payload instanceof FormData) options.body = payload;
  else if (payload) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(APIBASE + path, options);
  if (response.redirected) throw Error('登录已过期，请刷新页面');
  const data = await response.json();
  if (!response.ok || !data.ok) throw Error(data.msg || '请求失败，请刷新重试');
  return data;
}

function element(tag, text, cls) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}
function actionButton(text, callback, style='reset') {
  const btn = element('button', text, 'btn-sm-' + style);
  btn.type = 'button';
  btn.onclick = () => callback(btn);
  return btn;
}
function opsTable(id, headers, rows, empty) {
  const box = $(id);
  if (!rows.length) {
    box.replaceChildren(element('div', empty, 'empty-state'));
    return;
  }
  const table = element('table', undefined, 'ops-table');
  const head = table.createTHead().insertRow();
  headers.forEach(title => head.append(element('th', title)));
  const body = table.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    row.forEach((value, i) => {
      const cell = tr.insertCell();
      if (Array.isArray(value)) {
        const actions = element('div', undefined, 'ops-actions');
        actions.append(...value);
        cell.append(actions);
      } else {
        if (i) cell.dataset.label = headers[i];
        cell.append(value === '' || value == null ? '—' : value);
      }
    });
  }
  box.replaceChildren(table);
}
function selectTab(id, tab) {
  for (const btn of $(id).querySelectorAll('[data-tab]')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.tab === tab));
  }
}
async function changeHost(btn, path, payload, refresh, question) {
  if (btn.disabled || (question && !confirm(question))) return;
  btn.disabled = true;
  try {
    const data = await adminRequest(path, payload);
    showToast(data.msg, false);
    await refresh();
  } catch (e) { showToastErr(e.message); }
  finally { btn.disabled = false; }
}

// 计划任务：定时器实际运行在服务器，页面仅在可见时刷新执行结果。
let taskTab = 'list', taskData, taskRequest = 0, taskTimer;
const taskNames = {firewall_save:'保存防火墙快照', cert_renew:'检查证书续期', install_fail2ban:'安装 Fail2ban'};
function taskSchedule(t) {
  if (t.schedule === 'weekly') return '每周' + '一二三四五六日'[t.weekday-1] + ' ' + t.at;
  if (t.schedule === 'daily') return '每天 ' + t.at;
  return t.schedule === 'once' ? t.at.replace('T', ' ') : '立即执行一次';
}
function taskResult(t) {
  const state = {waiting:'等待执行',running:'执行中',failed:'执行失败',success:'执行成功'};
  const badge = element('span', state[t.status] || t.status, 'tag');
  if (t.status === 'success') badge.classList.add('status-run');
  if (t.status === 'failed') badge.classList.add('status-pause');
  return badge;
}
function taskButtons(t) {
  if (t.status === 'running') return [element('span', '执行中…')];
  const buttons = [];
  const recurring = ['daily','weekly'].includes(t.schedule);
  const finished = !recurring && ['failed','success'].includes(t.status);
  function add(action,label,style,question) {
    buttons.push(actionButton(label, btn => changeHost(btn,'tasks/change',{action,id:t.id},loadTasks,question),style));
  }
  if (finished || (t.enabled && t.schedule !== 'now')) add('run','执行','reset','立即执行「' + t.name + '」？' +
    (t.schedule === 'once' && !finished ? '本次执行将替代原定的单次计划。' : ''));
  if (!finished && t.schedule !== 'now') add('toggle',t.enabled?'暂停':'启用',t.enabled?'warn':'resume');
  add('delete','删除','danger','确定删除计划任务「' + t.name + '」？');
  return buttons;
}
function renderTasks() {
  selectTab('task-tabs', taskTab);
  if (!taskData) return;
  const {tasks, logs, installed} = taskData;
  const installing = tasks.some(t => t.kind === 'install_fail2ban' && (t.enabled || t.status === 'running'));
  setT('task-count', tasks.length);
  setT('task-clock', (taskData.timer_active ? '调度器运行中' : '调度器未运行，请检查 huilang-tasks.timer') +
    ' · 服务器时间 ' + taskData.now + ' ' + taskData.timezone);
  setT('install-info', installing ? '安装任务已创建，进度和结果见下方记录。' : installed ?
    '已安装，可在安全中心管理防护规则和封禁。' : '通过系统软件源安装并启动服务。保护范围以启用的防护规则组为准。');
  $('install-btn').hidden = installed || installing;
  $('install-btn').disabled = installed || installing;
  $('guard-link').hidden = !installed || installing;
  if (taskTab === 'logs') {
    opsTable('task-results', ['任务名称','执行时间','状态','执行结果'],
      logs.map(log => [log.name,log.time,taskResult(log),log.message]), '暂无执行记录');
  } else {
    const rows = tasks.map(t => {
      const paused = !t.enabled && (t.status === 'waiting' || ['daily','weekly'].includes(t.schedule));
      const name = element('div',t.name);
      if (taskNames[t.kind] && t.name !== taskNames[t.kind]) name.append(element('small',taskNames[t.kind]));
      const status = element('div');
      status.append(paused ? element('span','已暂停','tag') : taskResult(t));
      if (t.message) status.append(element('small',t.message));
      return [name,taskSchedule(t),t.last_run,t.next_run,status,taskButtons(t)];
    });
    opsTable('task-results',['任务名称','执行周期','上次执行','下次执行','状态','操作'],rows,'暂无任务，点击「创建任务」添加定时操作');
  }
}
async function loadTasks() {
  clearTimeout(taskTimer);
  const number = ++taskRequest;
  try {
    const data = await adminRequest('tasks/list');
    if (taskRequest !== number) return;
    taskData = data;
    renderTasks();
  } catch (e) {
    setT('task-clock', '刷新失败：' + e.message);
  }
  const busy = taskData?.tasks.some(t => t.status === 'running' || (t.enabled && t.schedule === 'now'));
  taskTimer = setTimeout(() => {
    if (!$('tasks-panel').hidden && !document.hidden) loadTasks();
  }, busy ? 2500 : 30000);
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && !$('tasks-panel').hidden) loadTasks();
});
$('task-tabs').onclick = e => {
  if (e.target.dataset.tab) { taskTab = e.target.dataset.tab; renderTasks(); }
};
$('install-btn').onclick = e => changeHost(e.target,'tasks/change',
  {action:'add',kind:'install_fail2ban',schedule:'now'},loadTasks,
  '现在使用系统软件源安装 Fail2ban，并启动服务、设置开机自启？');
function taskFields() {
  const kind = $('kind-select').value;
  const schedule = $('schedule-select');
  const install = kind === 'install_fail2ban';
  for (const opt of schedule.options) opt.disabled = install && ['daily','weekly'].includes(opt.value);
  if (schedule.selectedOptions[0].disabled) schedule.value = 'now';
  const at = $('task-at');
  at.type = schedule.value === 'once' ? 'datetime-local' : 'time';
  at.parentElement.hidden = at.disabled = schedule.value === 'now';
  const day = $('task-weekday');
  day.parentElement.hidden = day.disabled = schedule.value !== 'weekly';
  setT('task-help', (install ? '安装将启动 Fail2ban 并设置开机自启。' : '') +
    '按服务器时间运行，精度为分钟。' + (taskData ? '当前：' + taskData.now + ' ' + taskData.timezone : ''));
}
function openTaskDialog() {
  $('task-form').reset(); taskFields();
  $('task-modal').classList.add('open'); $('kind-select').focus();
}
$('kind-select').onchange = $('schedule-select').onchange = taskFields;
$('task-form').onsubmit = e => {
  e.preventDefault();
  const payload = {action:'add',...Object.fromEntries(new FormData(e.target))};
  changeHost(e.target.querySelector('[type=submit]'),'tasks/change',payload,() => {
    closeOpenModal(); taskTab = 'list'; return loadTasks();
  });
};

// A single IP can be blocked by multiple jails and by UFW. Remove only the selected source.
function guardBans(guard, refresh) {
  const rows = [];
  for (const jail of guard.jails) {
    for (const ip of jail.banned) {
      const button = actionButton('解封', btn => changeHost(btn,'fail2ban/manage',
        {action:'unban',jail:jail.name,ip},refresh,`仅从 Fail2ban 的 ${jail.name} 解封 ${ip}？`),'resume');
      rows.push([ip, 'Fail2ban', jail.name, [button]]);
    }
  }
  return rows;
}
let guardRequest = 0;
async function loadGuard() {
  const number = ++guardRequest;
  setT('guard-info','正在读取服务状态…');
  $('guard-controls').replaceChildren(); $('guard-ban').hidden = true;
  $('guard-jails').replaceChildren(); $('guard-bans').replaceChildren();
  try {
    const d = await adminRequest('fail2ban/status');
    if (number !== guardRequest) return;
    setT('guard-state', d.running ? '运行中' : d.installed ? '已停止' : '未安装');
    $('guard-state').className = 'tag ' + (d.running ? 'status-run' : 'status-pause');
    const controls = $('guard-controls');
    if (!d.installed) {
      setT('guard-info',d.warning || '安装后可按防护规则查看和管理封禁。');
      const a = element('a','前往计划任务安装 Fail2ban →'); a.href = '#tasks';
      controls.append(a); return;
    }
    setT('guard-info', [d.version && '版本 ' + d.version, d.enabled?'已设置开机自启':'未设置开机自启',
      d.running && `${d.jails.length} 个防护规则组（Jail）`, d.warning].filter(Boolean).join(' · '));
    function control(action,label,style) {
      controls.append(actionButton(label, btn => changeHost(btn,'fail2ban/manage',{action},loadGuard,
        `确认${label}？` + (['stop','restart'].includes(action) ? '停止服务可能解除当前动态封禁。' : '')),style));
    }
    if (d.running) { control('restart','重启服务'); control('stop','停止服务','danger'); }
    else control('start','启动服务','resume');
    control(d.enabled?'disable':'enable',d.enabled?'关闭开机自启':'开启开机自启');
    if (!d.running) return;
    opsTable('guard-jails',['防护规则组','当前失败','当前封禁','累计封禁'],
      d.jails.map(j => [j.name,j.failed,j.banned.length,j.total_banned]),'未检测到活动的防护规则组，请检查 Fail2ban 配置');
    const select = $('guard-jail'), selection = select.value;
    select.replaceChildren(...d.jails.map(j => new Option(j.name, j.name)));
    if (d.jails.some(j => j.name === selection)) select.value = selection;
    $('guard-ban').hidden = !d.jails.length;
    if (d.jails.length) opsTable('guard-bans',['封禁 IP','来源','防护规则组','操作'],guardBans(d,loadGuard),'当前没有 Fail2ban 封禁');
  } catch (e) {
    if (number === guardRequest) { setT('guard-state','未知'); setT('guard-info',e.message); }
  }
}
$('guard-ban').onsubmit = e => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  changeHost(e.target.querySelector('button'),'fail2ban/manage',{action:'ban',...data},
    () => { e.target.elements.ip.value = ''; return loadGuard(); },`在 ${data.jail} 封禁 ${data.ip}？`);
};

let fwTab = 'ports', fwRequest = 0;
document.addEventListener('click', e => {
  const button = e.target.closest('#fw-tabs button');
  if (button) { fwTab = button.dataset.tab; loadFirewall(); }
});
document.addEventListener('submit', e => {
  if (e.target.id !== 'fw-block') return;
  e.preventDefault();
  const payload = new FormData(e.target);
  changeHost(e.target.querySelector('button'),'firewall/block',payload,() => {
    e.target.reset(); return loadFirewall();
  }, `在 UFW 顶部添加规则，拒绝 ${payload.get('ip')} 访问全部端口？`);
});
async function loadFirewall() {
  const number = ++fwRequest;
  const tab = fwTab;
  selectTab('fw-tabs',tab);
  const add = document.querySelector('#fw-panel .fw-add');
  const allow = document.querySelector('#fw-panel .panel-head .btn-sm');
  add.hidden = allow.disabled = $('fw-block').hidden = true;
  setT('fw-count',''); setT('fw-summary','正在刷新…'); $('fw-body').replaceChildren();
  try {
    if (tab === 'listen') {
      const d = await adminRequest('firewall/listeners');
      if (fwRequest !== number) return;
      setT('fw-summary','本机 TCP / UDP 监听地址，包含本地回环。监听不代表防火墙或云安全组已放行。');
      setT('fw-count', d.listeners.length);
      opsTable('fw-body',['端口','协议','本机地址'],d.listeners.map(l => [l.port,l.proto.toUpperCase(),l.address]),'没有检测到监听端口');
      return;
    }
    const [ufw,guard] = await Promise.allSettled([adminRequest('firewall/list'),
      tab === 'blocked' ? adminRequest('fail2ban/status') : null]);
    if (fwRequest !== number) return;
    const d = ufw.value;
    const messages = [];
    FW.rules = d?.rules || []; FW.off = !d || d.ufw_off; FW.ip = d?.current_ip || ''; FW.port = d?.panel_port || 0;
    if (!d) messages.push('UFW 读取失败：' + ufw.reason.message);
    else if (FW.off) messages.push(d.state === 'inactive' ? 'UFW 未启用' : 'UFW 未安装');
    else messages.push(`UFW 已启用 · 当前 IP：${FW.ip} · 面板端口：${FW.port}`);
    allow.disabled = FW.off;
    if (tab === 'blocked') {
      $('fw-block').hidden = FW.off;
      const rows = FW.rules.filter(r => r.direction === 'IN' && ['DENY','REJECT'].includes(r.action)).map(r => {
        const btn = actionButton('解封', () => fwDelete(r.num), 'resume');
        return [r.from,'UFW · ' + r.action, r.to, [btn]];
      });
      const g = guard.value;
      if (!g) messages.push('Fail2ban 读取失败：' + guard.reason.message);
      else {
        if (!g.installed || !g.running) messages.push(g.installed?'Fail2ban 未运行':'Fail2ban 未安装');
        if (g.warning) messages.push(g.warning);
        rows.push(...guardBans(g,loadFirewall));
      }
      messages.push('同一 IP 可能有多个封禁来源，解封仅作用于所选记录。');
      setT('fw-count', rows.length);
      opsTable('fw-body',['来源 IP / 范围','封禁来源','目标 / 规则组','操作'],rows,'已读取的数据中没有封禁记录');
    } else if (!FW.off) {
      add.hidden = false;
      const rules = tab === 'ports' ? FW.rules.filter(r => r.direction === 'IN' && ['ALLOW','LIMIT'].includes(r.action)) : FW.rules;
      if (tab === 'ports') messages.push('仅列出入站放行和限速规则，实际访问还受规则顺序、封禁和云安全组影响。');
      setT('fw-count', rules.length);
      renderRules(rules);
    }
    setT('fw-summary', messages.join(' · '));
  } catch (e) { if (fwRequest === number) setT('fw-summary', '刷新失败：' + e.message); }
}
