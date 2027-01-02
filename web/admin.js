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
  let data;
  try {
    data = await response.json();
  } catch (_) {
    throw Error('服务器返回了非 JSON 响应，请刷新页面后重试');
  }
  if (!response.ok || !data.ok) throw Error(data.msg || '请求失败，请刷新重试');
  return data;
}

// Tick from the server's wall time using elapsed time, not the browser's clock.
let clockSample;
const clockVisible = () => !$('sys-status').hidden || !$('billing-panel').hidden;
function tickServerClock() {
  if (!clockSample || document.hidden || !clockVisible()) return;
  const elapsed = performance.now() - clockSample.received;
  setT('sv-time', elapsed > 20000 ? '等待同步…' :
    new Date(clockSample.wall + elapsed).toISOString().slice(0,19).replace('T',' '));
}
function renderServerClock(data) {
  clockSample = {wall:Date.parse(data.now.replace(' ','T')+'Z'), received:performance.now()};
  setT('sv-zone', data.label);
  setT('sv-tick', data.now.slice(11));
  setT('sv-sync', data.synced == null ? '状态未知' : data.synced ? '已同步' : '未同步');
  $('sv-sync').classList.toggle('synced', data.synced === true);
  tickServerClock();
}
setInterval(tickServerClock, 1000);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && clockVisible()) pollStatus();
});

const openZoneDialog = (() => {
  const dialog = $('zone-dialog'), search = $('zone-search'), select = $('zone-select');
  const save = $('zone-save'), cancel = $('zone-close');
  const common = new Map(Object.entries({
    'Asia/Shanghai':'北京时间 · 中国上海', 'Asia/Hong_Kong':'中国香港', 'Asia/Tokyo':'日本东京',
    'Asia/Singapore':'新加坡', 'UTC':'协调世界时', 'Europe/London':'英国伦敦',
    'America/New_York':'美国纽约', 'America/Los_Angeles':'美国洛杉矶'
  }));
  let choices, preview, generation = 0, saving = false;
  function message(text, error=false) {
    setT('zone-status', text);
    $('zone-status').classList.toggle('error', error);
  }
  async function review() {
    const id = ++generation, zone = select.value;
    preview = null; save.disabled = true;
    setT('zone-after', '—');
    if (!zone) return message(select.options.length > 1 ? '请选择目标时区' : '未找到匹配的时区');
    message('正在读取目标时区…');
    try {
      const data = await adminRequest('timezone/preview', {zone});
      if (id !== generation || !dialog.open) return;
      setT('zone-current', data.current.label);
      setT('zone-before', data.current.now);
      setT('zone-after', data.target.now);
      if (data.current.zone === zone) return message('已在使用该时区');
      preview = data;
      message('目标时区：' + data.target.label);
      save.disabled = false;
    } catch (e) { if (id === generation) message(e.message, true); }
  }
  function filter() {
    const query = search.value.trim().toLowerCase();
    const matches = choices.filter(o => o.title.toLowerCase().includes(query));
    select.replaceChildren(new Option(matches.length ? '请选择时区' : '没有匹配项',''),
      ...matches.map(o => new Option(o.title,o.key)));
    select.disabled = !matches.length;
    if (query && matches.length === 1) select.selectedIndex = 1;
    review();
  }
  search.oninput = filter;
  select.onchange = review;
  cancel.onclick = () => dialog.close();
  dialog.oncancel = e => { if (saving) e.preventDefault(); };
  dialog.onclose = () => { ++generation; };
  save.onclick = async () => {
    if (saving || !preview || preview.target.zone !== select.value) return;
    const {current,target} = preview;
    if (!confirm(`将整台服务器的时区从 ${current.zone} 改为 ${target.zone}？其他程序的定时任务也可能受影响。`)) return;
    saving = save.disabled = search.disabled = select.disabled = cancel.disabled = true;
    message('正在修改时区并核对计划任务…');
    try {
      const data = await adminRequest('timezone/change',{zone:target.zone, previous:current.zone, confirm:true});
      renderServerClock(data.current);
      message('已切换至 ' + data.current.label + '，正在刷新面板…');
      location.reload();
    } catch (e) {
      saving = cancel.disabled = false;
      message(e.message + '。请关闭后重新核对。', true);
      pollStatus();
    }
  };
  return async () => {
    const id = ++generation;
    preview = null; choices = []; search.value = ''; select.replaceChildren();
    search.disabled = select.disabled = save.disabled = true;
    for (const key of ['current','before','after']) setT('zone-'+key,'—');
    message('读取服务器时区…');
    dialog.showModal();
    try {
      const data = await adminRequest('timezone/options');
      if (id !== generation || !dialog.open) return;
      setT('zone-current', data.current.label); setT('zone-before',data.current.now);
      const available = new Set(data.zones);
      choices = [...new Set([...common.keys(),...available])].filter(key => available.has(key))
        .map(key => ({key, title:common.has(key) ? `${common.get(key)} · ${key}` : key}));
      search.disabled = false; filter(); search.focus();
    } catch(e) { if (id === generation) message(e.message, true); }
  };
})();

let usageRequest = 0;
async function pollUsage() {
  const page = location.hash.slice(1) || 'home';
  if (document.hidden) return;
  let targets = [];
  if (page === 'home') targets = [['tenants', $('admin-panel'), $('sys-status')]];
  else if (page === 'billing') targets = [['users', $('clients-panel'), $('billing-panel')]];
  else if (page === 'users') targets = [['users', $('clients-panel'), $('clients-panel')]];
  else if (page === 'tenants') targets = [['tenants', $('admin-panel'), $('admin-panel')]];
  else if (['create-node', 'vless', 'hy2'].includes(page)) {
    targets = [['vless', $('vless-panel'), $('create-node-page')],
               ['hy2', $('hy2-panel'), $('create-node-page')]];
  }
  if (!targets.length) return;
  const request = ++usageRequest;
  for (const [scope, panel, view] of targets) {
    if (!panel || !view || view.hidden) continue;
    if (!panel.querySelector('[data-meter], [data-tenant]')) continue;
    try {
      const {rows, zone} = await adminRequest('admin/usage', {scope, include_bytes: scope === 'users'});
      if (request !== usageRequest || !panel.isConnected || view.hidden ||
          page !== (location.hash.slice(1) || 'home')) return;
      if (zone && zone !== panelZone) {
        if (!panel.dataset.staleZone) showToastErr('服务器时区已变为 ' + zone + '，请刷新页面后查看租户时间');
        panel.dataset.staleZone = '1';
        return;
      }
      for (const cell of panel.querySelectorAll('[data-meter]')) {
        const values = rows[cell.dataset.key];
        if (!values || !values.up) continue;
        if (values.total_bytes != null) cell.dataset.bytes = values.total_bytes;
        for (const [field, prefix] of [['up','↑ '],['down','↓ '],['total','']]) {
          cell.querySelector('.traffic-'+field).textContent = prefix + values[field];
        }
      }
      for (const row of panel.querySelectorAll('tr[data-tenant]')) {
        const t = rows[row.dataset.tenant];
        if (!t) continue;
        row.dataset.level = t.level;
        row.classList.toggle('paused', t.exhausted || t.expired);
        row.querySelector('.tenant-actual').textContent = `↑ ${t.up_h} · ↓ ${t.down_h}`;
        row.querySelector('.tenant-total').textContent = `已用 ${t.used_h} / ${t.quota_h}`;
        row.querySelector('.tenant-left').textContent = `${t.pct}% · 剩余 ${t.remaining_h}`;
        row.querySelector('.tenant-expiry').textContent = t.expiry === '不限时' ? t.expiry : `${t.expiry} 到期`;
        row.querySelector('.tenant-renewal').textContent = t.reset_note || '';
        row.querySelector('.tenant-gauge span').style.width = t.pct+'%';
        const tag = row.querySelector('.row-state .tag');
        tag.textContent = t.status;
        tag.className = 'tag ' + (t.exhausted || !t.enabled ? 'status-pause':'status-run');
        Object.assign(row.querySelector('[data-gb]').dataset, {gb:t.quota_gb, used:t.used_gb, expiry:t.expiry,
          expired:t.expired ? '1':'0', revision:t.revision || '', resetNote:t.reset_note || '',
          lastReset:t.last_reset || '', nextReset:t.next_reset || '', nextQuotaGb:t.next_quota_gb ?? '',
          renewalDates:JSON.stringify(t.renewal_dates || {}), renewalGb:t.renewal_gb || ''});
      }
    } catch (_) { /* Keep the last successful sample during transient failures. */ }
  }
  window.refreshOverview?.();
}
setInterval(pollUsage, 5000);

function element(tag, text, cls) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}

// Release notes are untrusted text. Only create local headings, bullets and emphasis.
function renderReleaseNotes(notes) {
  const box = $('update-notes');
  box.replaceChildren();
  for (const line of (notes || '本次发布未填写更新说明。').split(/\r?\n/)) {
    if (!line.trim()) continue;
    const heading = /^#{1,6} /.test(line);
    const bullet = /^[-*] /.test(line);
    const row = element(heading ? 'h4' : 'div', undefined, bullet ? 'update-item' : '');
    const text = line.replace(/^#{1,6} /,'').replace(/^[-*] /,'•  ').replace(/^> /,'');
    text.split('**').forEach((part, i) => {
      const node = i % 2 ? element('strong') : document.createDocumentFragment();
      let pos = 0;
      for (const m of part.matchAll(/\[([^\[\]]+)\]\((https:\/\/github\.com\/wwpanni\/huilang\/[^\s)]+)\)/g)) {
        const a = element('a', m[1]);
        a.href = m[2]; a.target = '_blank'; a.rel = 'noopener noreferrer';
        node.append(part.slice(pos, m.index), a);
        pos = m.index + m[0].length;
      }
      node.append(part.slice(pos));
      row.append(node);
    });
    box.append(row);
  }
  box.scrollTop = 0;
}

document.addEventListener('DOMContentLoaded', () => {
  const entry = $('panel-version'), dialog = $('update-dialog'), install = $('update-install');
  const refresh = $('update-refresh'), reload = $('update-reload');
  const pending = job => ['queued','running'].includes(job.status);
  let info = null, checking = false, updating = false, timer, failures = 0;
  let channel;
  try { channel = new BroadcastChannel('huilang-updates'); } catch (_) { /* Optional cross-tab sync. */ }
  function badge(unread) {
    for (const btn of document.querySelectorAll('.version-entry')) {
      btn.classList.toggle('unread', unread);
      btn.title = unread ? '发现新版本 ' + info.latest + '，查看更新日志' : '查看版本与更新日志';
      btn.setAttribute('aria-label', btn.textContent + '，' + btn.title);
    }
  }
  if (channel) channel.onmessage = e => {
    if (info?.latest && e.data === info.latest) { info.unread = false; badge(false); }
  };
  function message(text, error=false) {
    $('update-status').textContent = text;
    $('update-status').classList.toggle('error', error);
  }
  function actions() {
    refresh.disabled = checking || updating;
    install.disabled = refresh.disabled || !info?.installable || info.unread;
    install.hidden = updating || !info?.installable;
    $('update-hint').hidden = install.hidden;
    $('update-close').textContent = install.hidden ? '关闭' : '暂不更新';
  }
  async function showDetails() {
    const data = info;
    if (!dialog.open || !data) return;
    $('update-current').textContent = data.current;
    $('update-latest').textContent = data.latest || '—';
    $('update-log').hidden = !data.latest;
    if (data.latest) renderReleaseNotes(data.notes);
    const failed = data.job.status === 'failed' && [data.current, data.latest].includes(data.job.target);
    const status = data.warning || (data.available ? '发现新版本 ' + data.latest : '当前已是最新版本。');
    message(failed ? data.job.message : status, failed || !!data.warning);
    actions();
    if (!data.unread || checking) return;
    // A background check or a dialog closed before loading must not count as a read.
    badge(false);
    checking = true;
    actions();
    try {
      await adminRequest('update/seen', {version:data.latest});
      data.unread = false;
      channel?.postMessage(data.latest);
    } catch(e) {
      message('未能保存已读状态：' + e.message + '。请重新检查。', true);
    } finally { checking = false; actions(); }
  }
  function track(data) {
    info = null;
    updating = pending(data.job);
    badge(false);
    $('update-current').textContent = data.current;
    $('update-latest').textContent = data.job.target || '—';
    $('update-log').hidden = true;
    reload.hidden = data.job.status !== 'success';
    message(data.job.message || '未确认更新任务，请重新检查。', !updating && reload.hidden);
    actions();
    if (updating) timer = setTimeout(poll, 3000);
    else if (!dialog.open) {
      if (reload.hidden) showToastErr($('update-status').textContent);
      else showToast('更新完成，请刷新面板。');
    }
  }
  async function poll() {
    try {
      track(await adminRequest('update/status'));
      failures = 0;
    } catch(e) {
      if (++failures < 24) {
        message('面板暂时断开，正在重新连接…');
        timer = setTimeout(poll, 5000);
      } else {
        updating = false;
        message('暂时无法确认更新结果。请刷新页面或通过 SSH 核对服务，勿重复提交。', true);
        reload.hidden = false;
        actions();
      }
    }
  }
  async function check(manual) {
    if (checking || updating) return;
    checking = true;
    reload.hidden = true;
    if (dialog.open) message('正在检查正式版…');
    actions();
    try {
      const data = await adminRequest('update/check', {refresh:manual});
      if (pending(data.job)) { track(data); return; }
      info = data;
      badge(!!data.unread);
    } catch(e) {
      info = null;
      badge(false);
      $('update-latest').textContent = '—';
      $('update-log').hidden = true;
      message('检查失败：' + e.message, true);
    } finally { checking = false; actions(); }
    if (dialog.open) showDetails();
  }
  entry.onclick = () => {
    dialog.showModal();
    if (updating || !reload.hidden) return;
    $('update-current').textContent = entry.textContent;
    if (info) showDetails();
    else if (checking) message('正在检查正式版…');
    else check(true);
  };
  $('update-close').onclick = () => dialog.close();
  refresh.onclick = () => check(true);
  reload.onclick = () => location.reload();
  install.onclick = async () => {
    if (install.disabled || !dialog.open) return;
    const {current, latest, revision} = info;
    if (!confirm(`确认从 ${current} 更新到 ${latest}？\n面板和部分节点服务会短暂中断，请确认已备份。`)) return;
    updating = true;
    failures = 0;
    clearTimeout(timer);
    actions();
    message('正在提交更新…');
    try {
      track(await adminRequest('update/start', {version:latest, revision, confirm:true}));
    } catch(e) {
      // A disconnect is not evidence that the POST failed. Never replay it.
      message(e.message, true);
      info = null;
      actions();
      try {
        const data = await adminRequest('update/status');
        if (pending(data.job) || (data.job.status === 'success' && data.current === latest)) track(data);
        else { updating = false; actions(); }
      } catch (_) {
        message('更新请求未收到回执，正在重新连接，请勿重复提交。', true);
        timer = setTimeout(poll, 5000);
      }
    }
  };
  check(false);
  setInterval(() => { if (!document.hidden && !dialog.open) check(false); }, 3600000);
});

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

// All summary values use the same response as the table. Never turn a missing reading into zero.
function opsMetrics(id, items) {
  const box = $(id);
  box.replaceChildren(...items.map(([label,value,tone]) => {
    const metric = element('div',undefined,'ops-metric');
    if (tone) metric.dataset.tone = tone;
    metric.append(element('span',label),element('strong',value ?? '—'));
    return metric;
  }));
  box.hidden = false;
}

function opsBadge(text, tone) {
  const badge = element('span',text,'ops-badge');
  if (tone) badge.dataset.tone = tone;
  return badge;
}

// Filter the rendered rows, preserving the original rule numbers, forms and event handlers.
// Refreshing data keeps the current search and focus; changing tabs starts a new search.
function opsFilter(id, target, view, placeholder, categories) {
  const bar = $(id), box = $(target);
  const rows = [...box.querySelectorAll('tbody tr')];
  bar.hidden = !rows.length;
  if (bar.hidden) { bar.replaceChildren(); return; }
  const fresh = bar.dataset.view !== view || !bar.firstChild;
  if (fresh) {
    bar.dataset.view = view;
    const search = element('input'), select = element('select');
    search.type = 'search'; search.placeholder = placeholder; search.autocomplete = 'off';
    search.setAttribute('aria-label',placeholder);
    select.setAttribute('aria-label','在当前列表筛选分类');
    const count = element('span',undefined,'ops-matches'); count.setAttribute('role','status');
    bar.replaceChildren(search,select,count);
  }
  const [search,select,count] = bar.children;
  const options = [...new Set(categories.filter(Boolean))];
  const chosen = select.value;
  select.replaceChildren(new Option('全部分类',''), ...options.map(name => new Option(name,name)));
  if (options.includes(chosen)) select.value = chosen;
  select.hidden = options.length < 2;
  const empty = element('div','未找到匹配项，请尝试其他关键词或分类。','empty-state');
  const table = box.querySelector('table');
  box.append(empty);
  function apply() {
    const query = search.value.trim().toLowerCase();
    let matches = 0;
    rows.forEach((row,i) => {
      const hit = !query || [...row.cells].some(cell => cell.textContent.toLowerCase().includes(query) ||
        cell.querySelector('.fw-cmt-input')?.value.toLowerCase().includes(query));
      row.hidden = !hit || !!(select.value && categories[i] !== select.value);
      if (!row.hidden) matches++;
    });
    count.textContent = `显示 ${matches} / ${rows.length} 条`;
    table.hidden = !matches;
    empty.hidden = !!matches;
  }
  search.oninput = select.onchange = apply;
  apply();
}

const opsPagedState = new Map();
function opsPagerNumbers(current, total) {
  if (total <= 7) return Array.from({length: total}, (_, i) => i + 1);
  const pages = [1];
  const start = Math.max(2, current - 1), end = Math.min(total - 1, current + 1);
  if (start > 2) pages.push('…');
  for (let i = start; i <= end; i++) pages.push(i);
  if (end < total - 1) pages.push('…');
  pages.push(total);
  return pages;
}
// Filter and paginate rows already rendered by opsTable/renderRules.
function opsPagedFilter(id, target, view, placeholder, categories, options = {}) {
  const bar = $(id), box = $(target);
  const table = box.querySelector('table');
  const rows = table ? [...table.querySelectorAll('tbody tr')] : [];
  box.querySelectorAll('.ops-pager, .ops-paged-empty').forEach(el => el.remove());
  if (!rows.length) {
    bar.hidden = true; bar.replaceChildren();
    return;
  }
  let state = opsPagedState.get(id);
  if (!state || state.view !== view) {
    state = {view, page: 1, pageSize: options.pageSize || 10, search: '', category: ''};
    opsPagedState.set(id, state);
    bar.replaceChildren();
  }
  if (!bar.firstChild) {
    const search = element('input'), select = element('select');
    search.type = 'search'; search.placeholder = placeholder; search.autocomplete = 'off';
    search.setAttribute('aria-label', placeholder);
    select.setAttribute('aria-label', '在当前列表筛选分类');
    const count = element('span', undefined, 'ops-matches');
    count.setAttribute('role', 'status');
    bar.replaceChildren(search, select, count);
  }
  bar.hidden = false;
  const [search, select, count] = bar.children;
  search.value = state.search;
  const choices = [...new Set((categories || []).filter(Boolean))];
  select.replaceChildren(new Option('全部分类', ''), ...choices.map(name => new Option(name, name)));
  select.value = choices.includes(state.category) ? state.category : '';
  if (!choices.includes(state.category)) state.category = '';
  select.hidden = choices.length < 2;
  const empty = element('div', '未找到匹配项，请尝试其他关键词或分类。', 'empty-state ops-paged-empty');
  box.append(empty);
  function apply(resetPage = false) {
    state.search = search.value.trim();
    state.category = select.value;
    if (resetPage) state.page = 1;
    const query = state.search.toLowerCase();
    const filtered = rows.filter((row, i) => {
      const hit = !query || [...row.cells].some(cell =>
        cell.textContent.toLowerCase().includes(query) ||
        (cell.querySelector('.fw-cmt-input')?.value || '').toLowerCase().includes(query));
      return hit && (!state.category || categories[i] === state.category);
    });
    const total = filtered.length;
    const pages = Math.max(1, Math.ceil(total / state.pageSize));
    state.page = Math.min(Math.max(1, state.page), pages);
    const start = (state.page - 1) * state.pageSize;
    const visible = new Set(filtered.slice(start, start + state.pageSize));
    rows.forEach(row => { row.hidden = !visible.has(row); });
    table.hidden = !total;
    empty.hidden = !!total;
    count.textContent = `显示 ${total} / ${rows.length} 条`;
    box.querySelectorAll('.ops-pager').forEach(el => el.remove());
    if (!total) return;
    const pager = element('div', undefined, 'ops-pager');
    pager.append(element('span', `共 ${total} 条`, 'ops-pager-total'));
    const sizeLabel = element('label', '每页 ', 'ops-pager-size');
    const size = element('select');
    for (const n of (options.pageSizes || [10, 20, 50])) {
      size.append(new Option(n + ' 条', String(n), false, n === state.pageSize));
    }
    size.setAttribute('aria-label', '每页条数');
    size.onchange = () => { state.pageSize = Number(size.value); state.page = 1; apply(); };
    sizeLabel.append(size);
    pager.append(sizeLabel);
    const nav = element('div', undefined, 'ops-pager-nav');
    const prev = actionButton('上一页', () => { state.page -= 1; apply(); });
    prev.disabled = state.page <= 1;
    nav.append(prev);
    for (const page of opsPagerNumbers(state.page, pages)) {
      if (page === '…') { nav.append(element('span', '…', 'ops-pager-gap')); continue; }
      const button = actionButton(String(page), () => { state.page = page; apply(); });
      if (page === state.page) {
        button.classList.add('active');
        button.setAttribute('aria-current', 'page');
      }
      nav.append(button);
    }
    const next = actionButton('下一页', () => { state.page += 1; apply(); });
    next.disabled = state.page >= pages;
    nav.append(next);
    pager.append(nav);
    box.append(pager);
  }
  search.oninput = () => apply(true);
  select.onchange = () => apply(true);
  apply();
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
const taskNames = {disk_cleanup:'磁盘清理',firewall_save:'保存防火墙快照', cert_renew:'检查证书续期', cert_issue:'申请 IP 证书', cert_enable:'开启自动续期', install_fail2ban:'安装 Fail2ban',uninstall_fail2ban:'卸载 Fail2ban'};
const issueNote = '需要公网 IPv4、本机 TCP 80 空闲、云安全组允许公网访问 80/tcp。若 UFW 已启用且没有对应限制，将放行 IPv4 TCP 80。成功后替换面板证书、重启面板并开启自动续期。';
let certNumber = 0, certBusy = false, certTimer = null;
function scheduleCertificateRefresh(busy) {
  clearTimeout(certTimer);
  certTimer = setTimeout(() => {
    if (!$('certs-panel').hidden && appsState.certsTab === 'ip' && !document.hidden) loadCertificate();
  }, busy ? 2500 : 30000);
}
async function loadCertificate() {
  clearTimeout(certTimer);
  const generation = ++certNumber;
  try {
    const [d, t] = await Promise.all([adminRequest('cert/status'),
      adminRequest('tasks/list').catch(() => null)]);
    if (generation !== certNumber) return;
    const pending = t?.tasks?.some(task => task.kind.startsWith('cert_') &&
      (task.status === 'running' || (task.enabled && task.schedule === 'now')));
    certBusy = d.busy || !!pending;
    const types = {letsencrypt:"Let's Encrypt IP", self_signed:'自签名证书',other:'其他证书',unknown:'无法识别证书'};
    const auto = {enabled:'已开启',disabled:'未开启',error:'运行异常'};
    const port = {free:'空闲',busy:'已占用',unknown:'未知'};
    const status = d.installed ? (d.valid ? '正常' : '已过期或尚未生效') :
      d.type === 'letsencrypt' ? '证书与当前 IP 不匹配' : types[d.type];
    setT('cert-state',certBusy ? '任务处理中…' : status);
    $('cert-state').className = 'tag ' + (d.valid && d.installed ? 'status-run' : 'status-pause');
    setT('cert-details', `${types[d.type] || '未知类型'} · 签发机构：${d.issuer || '未知'} · 绑定 IP：${d.bound_ip || '无'} · 服务器 IP：${d.ip || '未检测到公网 IPv4'}`);
    const hours = Math.floor(d.remaining / 3600);
    const left = d.remaining === 0 ? '已到期' : hours ? `${Math.floor(hours/24)} 天 ${hours%24} 小时` : '不足 1 小时';
    setT('cert-expiry', d.expires ? `到期：${d.expires}（${d.timezone || '服务器时间'}） · ${d.remaining ? '剩余 ' : ''}${left}` : '到期时间未知');
    setT('cert-auto', `自动续期：${auto[d.auto_renew] || '未知'} · 本机 TCP 80：${port[d.port80] || '未知'}（公网可达性需另行确认）`);
    const latest = d.last_renewal && d.last_renewal !== d.last_result ? ` 最近续期：${d.last_renewal}` : '';
    setT('cert-message', (d.error || d.last_result || (d.installed ? '启用后每 6 小时检查一次，剩余不超过 3 天时续签。' : '申请成功后自动开启续期。')) + latest);
    $('cert-message').classList.toggle('cert-error',!!d.error);
    $('cert-log').replaceChildren(...(d.logs.length ? d.logs : ['暂无证书记录']).map(line => element('p',line)));
    $('cert-issue').hidden = false;
    $('cert-issue').disabled = certBusy || !d.ip || d.port80 !== 'free';
    $('cert-issue').className = d.installed ? 'btn-sm-reset' : 'btn-sm';
    setT('cert-issue', d.installed ? '重新申请' : '一键申请 IP 证书');
    $('cert-renew').hidden = !d.installed;
    $('cert-enable').hidden = !d.installed || d.auto_renew === 'enabled';
    $('cert-enable').disabled = $('cert-renew').disabled = certBusy;
    scheduleCertificateRefresh(certBusy);
  } catch (e) {
    if (generation !== certNumber) return;
    setT('cert-state','读取失败'); setT('cert-message',e.message);
    $('cert-state').className = 'tag status-pause';
    $('cert-message').classList.add('cert-error');
    for (const id of ['cert-issue','cert-renew','cert-enable']) $(id).disabled = true;
    for (const id of ['cert-auto','cert-expiry','cert-details','cert-log']) setT(id,'');
    scheduleCertificateRefresh(false);
  }
}
$('cert-refresh').onclick = loadCertificate;
$('cert-more').onclick = () => {
  const log = $('cert-log'); log.hidden = !log.hidden;
  $('cert-more').setAttribute('aria-expanded',String(!log.hidden));
  setT('cert-more', log.hidden ? '查看日志' : '收起日志');
};
for (const [id, question] of [['issue',issueNote + ' 申请前确认？'], ['renew','立即检查有效期，剩余不超过 3 天时才实际续签。继续？'], ['enable','开启面板证书自动续期定时器？']]) {
  $('cert-' + id).onclick = async e => {
    if (certBusy || !confirm(question)) return;
    certBusy = true; ++certNumber;
    for (const key of ['issue','renew','enable']) $('cert-' + key).disabled = true;
    try {
      const data = await adminRequest('tasks/change',{action:'add',kind:'cert_' + id,schedule:'now'});
      showToast(data.msg,false);
    } catch (err) { showToastErr(err.message); }
    finally { certBusy = false; await loadCertificate(); }
  };
}
const cleanupNames = {locks:'过期登录记录',temp:'面板临时文件',cert:'证书申请日志'};
const packageTasks = ['install_fail2ban','uninstall_fail2ban'];
const removalWarning = '卸载 Fail2ban 将停止所有防护规则并可能解除动态封禁。保留配置，不移除依赖。确认继续？';
function taskSchedule(t) {
  if (t.schedule === 'weekly') return '每周' + '一二三四五六日'[t.weekday-1] + ' ' + t.at;
  if (t.schedule === 'daily') return '每天 ' + t.at;
  return t.schedule === 'once' ? t.at.replace('T', ' ') : '立即执行一次';
}
const taskStates = {waiting:'等待执行',running:'执行中',failed:'执行失败',success:'执行成功',paused:'已暂停'};
function taskState(t) {
  const paused = t.enabled === false && (t.status === 'waiting' || ['daily','weekly'].includes(t.schedule));
  return paused ? 'paused' : t.status;
}
function taskResult(t) {
  const key = taskState(t);
  return opsBadge(taskStates[key] || key, {success:'ok',failed:'danger',running:'active',paused:'warn'}[key]);
}
function taskButtons(t) {
  if (t.status === 'running') return [element('span', '执行中…')];
  const buttons = [];
  const recurring = ['daily','weekly'].includes(t.schedule);
  const finished = !recurring && ['failed','success'].includes(t.status);
  function add(action,label,style,question) {
    const data = {action,id:t.id};
    if (t.kind === 'cert_issue' && action === 'run') question += '\n' + issueNote;
    if (t.kind === 'uninstall_fail2ban' && (action === 'run' || (action === 'toggle' && !t.enabled))) {
      question = (question || '重新启用此计划？') + '\n' + removalWarning;
      data.confirm_uninstall = true;
    }
    buttons.push(actionButton(label, btn => changeHost(btn,'tasks/change',data,loadTasks,question),style));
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
  const {tasks, logs} = taskData;
  setT('task-count', tasks.length);
  const running = tasks.filter(t => t.status === 'running').length;
  const failed = tasks.filter(t => t.status === 'failed').length;
  opsMetrics('task-metrics',[
    ['调度器', taskData.timer_active ? '运行中' : '未运行',taskData.timer_active ? 'ok' : 'danger'],
    ['执行中',running,running ? 'active' : ''],
    ['已暂停',tasks.filter(t => taskState(t) === 'paused').length],
    ['上次执行失败',failed,failed ? 'danger' : '']
  ]);
  $('task-clock').classList.toggle('ops-warning', !taskData.timer_active);
  setT('task-clock', (taskData.timer_active ? '调度器运行中' : '调度器未运行，请检查 huilang-tasks.timer') +
    ' · 服务器时间 ' + taskData.now + ' ' + taskData.timezone);
  const records = taskTab === 'logs' ? logs : tasks;
  if (taskTab === 'logs') {
    opsTable('task-results', ['任务名称','执行时间','状态','执行结果'],
      logs.map(log => [log.name,log.time,taskResult(log),log.message]), '暂无执行记录');
  } else {
    const rows = tasks.map(t => {
      const name = element('div',t.name);
      if (taskNames[t.kind] && t.name !== taskNames[t.kind]) name.append(element('small',taskNames[t.kind]));
      if (t.kind === 'disk_cleanup') name.append(element('small',t.items.map(k => cleanupNames[k]).join('、')));
      const status = element('div');
      status.append(taskResult(t));
      if (t.message) status.append(element('small',t.message));
      return [name,taskSchedule(t),t.last_run,t.next_run,status,taskButtons(t)];
    });
    opsTable('task-results',['任务名称','执行周期','上次执行','下次执行','状态','操作'],rows,'暂无任务，点击「创建任务」添加定时操作');
  }
  opsFilter('task-filter','task-results',taskTab,'搜索任务名称、时间或结果',records.map(t => taskStates[taskState(t)]));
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
    if (taskRequest !== number) return;
    taskData = null;
    $('task-clock').classList.add('ops-warning');
    $('task-filter').hidden = $('task-metrics').hidden = true;
    $('task-results').replaceChildren();
    setT('task-count','');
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
function taskFields() {
  const kind = $('kind-select').value;
  const schedule = $('schedule-select');
  const onceOnly = packageTasks.includes(kind);
  const immediate = ['cert_issue','cert_enable'].includes(kind);
  $('task-cleanup').hidden = $('task-cleanup').disabled = kind !== 'disk_cleanup';
  for (const opt of schedule.options) opt.disabled = immediate ? opt.value !== 'now' : onceOnly && ['daily','weekly'].includes(opt.value);
  if (schedule.selectedOptions[0].disabled) schedule.value = 'now';
  const at = $('task-at');
  at.type = schedule.value === 'once' ? 'datetime-local' : 'time';
  at.parentElement.hidden = at.disabled = schedule.value === 'now';
  const day = $('task-weekday');
  day.parentElement.hidden = day.disabled = schedule.value !== 'weekly';
  const description = {disk_cleanup:'系统每小时已做基础维护。额外任务按执行时的保留策略清理。',install_fail2ban:'安装将启动 Fail2ban 并设置开机自启。',uninstall_fail2ban:'卸载将停止防护，保留配置。',cert_issue:issueNote,cert_enable:'需要已安装当前 IP 的证书。',cert_renew:'仅剩余有效期不超过 3 天时才续签。'};
  setT('task-help', (description[kind] || '') +
    (immediate ? '仅支持立即执行。' : '按服务器时间运行，精度为分钟。' + (taskData ? '当前：' + taskData.now + ' ' + taskData.timezone : '')));
}
function openTaskDialog() {
  $('task-form').dataset.zone = taskData?.zone || panelZone;
  $('task-form').reset(); taskFields();
  $('task-modal').classList.add('open'); $('kind-select').focus();
}
$('kind-select').onchange = $('schedule-select').onchange = taskFields;
$('task-form').onsubmit = e => {
  e.preventDefault();
  const payload = {action:'add',...Object.fromEntries(new FormData(e.target))};
  if (payload.schedule !== 'now') payload.expected_zone = e.target.dataset.zone;
  if (payload.kind === 'cert_issue' && !confirm(issueNote + ' 确认申请？')) return;
  if (payload.kind === 'cert_enable' && !confirm('开启面板证书自动续期定时器？')) return;
  if (payload.kind === 'disk_cleanup') {
    payload.items = new FormData(e.target).getAll('items');
    if (!payload.items.length) return showToastErr('请至少选择一项清理内容');
    if (!confirm('按保留策略清理：' + payload.items.map(k => cleanupNames[k]).join('、') + '。确认创建任务？')) return;
  }
  if (payload.kind === 'uninstall_fail2ban') {
    if (!confirm(removalWarning)) return;
    payload.confirm_uninstall = true;
  }
  changeHost(e.target.querySelector('[type=submit]'),'tasks/change',payload,() => {
    closeOpenModal(); taskTab = 'list'; return loadTasks();
  });
};

// Newest ban first. Rows without a readable timestamp keep their original order.
function newestBansFirst(rows) {
  return rows.map((row, index) => {
    const when = row[2] && row[2] !== '未知' ? String(row[2]) : '';
    return { row, when, index };
  }).sort((a, b) => {
    if (!!a.when !== !!b.when) return a.when ? -1 : 1;
    return (b.when || '').localeCompare(a.when || '') || a.index - b.index;
  }).map(item => item.row);
}

// A single IP can be blocked by multiple jails and by UFW. Remove only the selected source.
function guardBans(guard, refresh, locations = {}) {
  const rows = [];
  for (const jail of guard.jails) {
    for (const ip of jail.banned) {
      const button = actionButton('解封', btn => changeHost(btn,'fail2ban/manage',
        {action:'unban',jail:jail.name,ip},refresh,`仅从 Fail2ban 的 ${jail.name} 解封 ${ip}？`),'resume');
      const bannedAt = guard.ban_times?.[jail.name]?.[ip] || '未知';
      rows.push([ip, locations[ip] || '未知', bannedAt, 'Fail2ban', jail.name, [button]]);
    }
  }
  return newestBansFirst(rows);
}
let guardRequest = 0, guardTimer = null;
function renderGuardInstall(d, jobs) {
  const active = (jobs || []).find(job => job.status === 'queued' || job.status === 'running');
  const installed = !!d.installed;
  setT('guard-install-state', active ? (active.status === 'queued' ? '排队中' : '执行中')
    : installed ? '已安装' : '未安装');
  $('guard-install-state').className = 'tag ' + (installed && !active ? 'status-run' : 'status-pause');
  setT('guard-install-info', active ? (active.message || '后台任务执行中…')
    : installed ? '已安装，可在下方管理防护规则与封禁。卸载会停止防护并保留配置。'
    : 'Fail2ban 默认不安装；需要时点击安装，从系统软件源安装并启动服务。');
  $('guard-install-btn').hidden = installed;
  $('guard-install-btn').disabled = !!active;
  $('guard-uninstall-btn').hidden = !installed;
  $('guard-uninstall-btn').disabled = !!active;
  if (typeof appsRenderJobProgress === 'function')
    appsRenderJobProgress('guard-install-progress', 'guard-log-btn', jobs);
}
function scheduleGuardRefresh(active) {
  clearTimeout(guardTimer);
  guardTimer = setTimeout(() => {
    if (!$('guard-panel').hidden && !document.hidden) loadGuard();
  }, active ? 2500 : 30000);
}
async function loadGuard() {
  clearTimeout(guardTimer);
  const number = ++guardRequest;
  setT('guard-info','正在读取服务状态…');
  $('guard-metrics').hidden = $('guard-filter').hidden = true;
  $('guard-info').classList.remove('ops-warning');
  $('guard-controls').replaceChildren(); $('guard-ban').hidden = true;
  $('guard-jails').replaceChildren(); $('guard-bans').replaceChildren();
  try {
    const d = await adminRequest('fail2ban/status');
    if (number !== guardRequest) return;
    const jobs = d.jobs || [];
    renderGuardInstall(d, jobs);
    const active = jobs.some(job => job.status === 'queued' || job.status === 'running');
    setT('guard-state', active ? '任务处理中' : d.running ? '运行中' : d.installed ? '已停止' : '未安装');
    $('guard-state').className = 'tag ' + (d.running && !active ? 'status-run' : 'status-pause');
    const controls = $('guard-controls');
    $('guard-info').classList.toggle('ops-warning',!!d.warning);
    $('guard-tabs').hidden = !d.installed || !!active;
    if (active) {
      ++configRequest; guardConfig = null; guardPage('overview');
      setT('guard-info', active.message || '后台任务执行中，请稍候…');
      scheduleGuardRefresh(true);
      return;
    }
    if (!d.installed) {
      ++configRequest; guardConfig = null; guardPage('overview');
      setT('guard-info',d.warning || '安装后可按防护规则查看和管理封禁。');
      scheduleGuardRefresh(false);
      return;
    }
    const jails = d.running ? d.jails : [];
    const total = key => jails.length ? jails.reduce((n,j) => n + j[key],0) : null;
    const banned = jails.length ? jails.reduce((n,j) => n + j.banned.length,0) : null;
    opsMetrics('guard-metrics',[
      ['防护规则组', d.running ? jails.length : null],
      ['当前失败',total('failed')],['当前封禁',banned,banned ? 'warn' : ''],['累计封禁',total('total_banned')]
    ]);
    setT('guard-info', [d.version && '版本 ' + d.version, d.enabled?'已设置开机自启':'未设置开机自启',
      d.running ? '仅统计已读取的规则组，同一 IP 在不同组分别计数。' : '服务已停止，无法读取当前防护数据。',d.warning].filter(Boolean).join(' · '));
    function control(action,label,style) {
      controls.append(actionButton(label, btn => changeHost(btn,'fail2ban/manage',{action},loadGuard,
        `确认${label}？` + (['stop','restart'].includes(action) ? '停止服务可能解除当前动态封禁。' : '')),style));
    }
    if (d.running) { control('restart','重启服务'); control('stop','停止服务','danger'); }
    else control('start','启动服务','resume');
    control(d.enabled?'disable':'enable',d.enabled?'关闭开机自启':'开启开机自启');
    if (!d.running) {
      scheduleGuardRefresh(false);
      return;
    }
    opsTable('guard-jails',['防护规则组','当前失败','当前封禁','累计封禁'],
      d.jails.map(j => [j.name,j.failed,j.banned.length,j.total_banned]),'未检测到活动的防护规则组，请检查 Fail2ban 配置');
    const select = $('guard-jail'), selection = select.value;
    select.replaceChildren(...d.jails.map(j => new Option(j.name, j.name)));
    if (d.jails.some(j => j.name === selection)) select.value = selection;
    $('guard-ban').hidden = !d.jails.length;
    if (d.jails.length) {
      const rows = guardBans(d,loadGuard,d.locations || {});
      opsTable('guard-bans',['封禁 IP','归属地','封禁时间','来源','防护规则组','操作'],rows,'当前没有 Fail2ban 封禁');
      opsPagedFilter('guard-filter','guard-bans','bans','搜索封禁 IP、归属地或规则组',rows.map(row => row[4]));
    }
    scheduleGuardRefresh(false);
  } catch (e) {
    if (number === guardRequest) {
      $('guard-info').classList.add('ops-warning');
      $('guard-state').className = 'tag';
      setT('guard-state','未知'); setT('guard-info',e.message);
      scheduleGuardRefresh(false);
    }
  }
}
$('guard-install-btn').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm('现在使用系统软件源安装 Fail2ban，并启动服务、设置开机自启？')) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('components/install', {component: 'fail2ban'});
    showToast(data.msg || '安装任务已开始，请稍候…', false);
  } catch (e) { showToastErr(e.message); }
  await loadGuard();
};
$('guard-uninstall-btn').onclick = async event => {
  const btn = event.currentTarget;
  if (btn.disabled) return;
  if (!confirm(removalWarning)) return;
  btn.disabled = true;
  try {
    const data = await adminRequest('components/uninstall', {component: 'fail2ban'});
    showToast(data.msg || '卸载任务已开始，请稍候…', false);
  } catch (e) { showToastErr(e.message); }
  await loadGuard();
};
$('guard-ban').onsubmit = e => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  changeHost(e.target.querySelector('button'),'fail2ban/manage',{action:'ban',...data},
    () => { e.target.elements.ip.value = ''; return loadGuard(); },`在 ${data.jail} 封禁 ${data.ip}？`);
};

let guardConfig = null, configRequest = 0;
function guardPage(tab) {
  selectTab('guard-tabs',tab);
  $('guard-overview').hidden = tab !== 'overview';
  $('guard-config').hidden = tab !== 'config';
  if (tab === 'config' && !guardConfig) readGuardConfig();
}
$('guard-tabs').onclick = e => { if (e.target.dataset.tab) guardPage(e.target.dataset.tab); };
const configKeys = ['maxretry','findtime','bantime'];
const configSections = ['defaults','sshd'];
const maxFindtime = 315360000;
const findtimeUnits = {
  s: {name:'秒',seconds:1}, m: {name:'分钟',seconds:60}, h: {name:'小时',seconds:3600},
  d: {name:'天',seconds:86400}, y: {name:'年',seconds:31536000}
};
for (const section of configSections) {
  const unit = $(section + '-findtime-unit');
  for (const [key,item] of Object.entries(findtimeUnits)) unit.add(new Option(item.name,key));
}
function configValue(section,key) {
  const value = $(section + '-' + key).valueAsNumber;
  if (key !== 'findtime') return value;
  const seconds = value * findtimeUnits[$(section + '-findtime-unit').value].seconds;
  return Number.isInteger(value) && seconds > 0 && seconds <= maxFindtime ? seconds : NaN;
}
function previewConfig() {
  for (const section of configSections) {
    const follows = [];
    let unit = findtimeUnits[$(section + '-findtime-unit').value];
    $(section + '-findtime').max = maxFindtime / unit.seconds;
    const [attempts, seconds, ban] = configKeys.map((key,i) => {
      const value = configValue(section,key);
      if (section === 'sshd' && guardConfig?.inherited?.includes(key) && value === guardConfig.sshd[key]) {
        const effective = configValue('defaults',key);
        if (value !== effective) {
          follows.push(['最大尝试次数','发现周期','封禁时间'][i]);
          if (key === 'findtime') unit = findtimeUnits[$('defaults-findtime-unit').value];
        }
        return effective;
      }
      return value;
    });
    const note = follows.length ? `保存后${follows.join('、')}将沿用新的全局值。` : '';
    const input = $(section + '-bantime');
    input.setCustomValidity(ban === 0 ? '请输入正整数，永久封禁请填 -1' : '');
    const period = unit.seconds === 1 ? `${seconds} 秒` : `${seconds / unit.seconds} ${unit.name}（${seconds} 秒）`;
    setT(section + '-preview', attempts > 0 && seconds > 0 && (ban === -1 || ban > 0) ?
      `${note}${period}内失败 ${attempts} 次，${ban === -1 ? '永久封禁' : `封禁 ${ban} 秒`}。` : '请输入有效的次数和时间。');
  }
}
function fillConfig(data) {
  for (const section of configSections) {
    const {findtime} = data[section];
    const unit = $(section + '-findtime-unit');
    // 服务器只存秒。回读相同值时保留用户选择，否则整年、天、小时无损折算，短周期保留秒。
    if (configValue(section,'findtime') !== findtime) {
      unit.value = ['y','d','h'].find(key => findtime % findtimeUnits[key].seconds === 0) || 's';
    }
    for (const key of configKeys) {
      $(section + '-' + key).value = key === 'findtime' ? findtime / findtimeUnits[unit.value].seconds : data[section][key];
    }
  }
  $('sshd-port').value = data.sshd.port;
  $('sshd-enabled').value = data.sshd.enabled ? 'on' : 'off';
  $('sshd-ignoreip').value = data.sshd.ignoreip;
  previewConfig();
}
async function readGuardConfig() {
  const number = ++configRequest;
  $('config-form').hidden = $('config-example').disabled = true;
  guardConfig = null;
  setT('config-message','正在读取服务器配置…');
  try {
    const data = await adminRequest('fail2ban/config');
    if (number !== configRequest) return;
    guardConfig = data; fillConfig(data);
    setT('config-message',data.warning || '已读取磁盘配置。SSH 未单独设置的参数沿用全局默认值。');
    $('config-form').hidden = $('config-example').disabled = false;
  } catch (e) { if (number === configRequest) setT('config-message', '配置读取失败：' + e.message); }
}
$('config-read').onclick = () => {
  if (!guardConfig || confirm('重新读取将丢弃尚未保存的修改，继续？')) readGuardConfig();
};
$('config-example').onclick = () => {
  if (!guardConfig) return;
  for (const section of configSections) $(section + '-findtime-unit').value = 's';
  fillConfig({defaults:{maxretry:5,findtime:300,bantime:600},sshd:{port:'22',maxretry:2,findtime:300,bantime:600,
    enabled:$('sshd-enabled').value==='on',ignoreip:$('sshd-ignoreip').value}});
  setT('config-message','示例未保存：已填入端口 22，保留防护开关和白名单。非标准 SSH 端口请自行修改。');
};
$('config-form').oninput = previewConfig;
$('config-form').onsubmit = async e => {
  e.preventDefault();
  if (!guardConfig || $('config-read').disabled) return;
  previewConfig();
  if (!e.target.reportValidity()) return;
  const fields = section => Object.fromEntries(configKeys.map(key => [key,configValue(section,key)]));
  const sshd = {...fields('sshd'),port:$('sshd-port').value.trim(),enabled:$('sshd-enabled').value==='on',ignoreip:$('sshd-ignoreip').value.trim()};
  const data = {revision:guardConfig.revision,defaults:fields('defaults'),sshd};
  if (!data.defaults.findtime || !sshd.findtime) return;
  const portNotice = sshd.enabled && sshd.port !== guardConfig.sshd.port ?
    '\n更换端口会重启正在运行的 SSH 防护组，可能短暂中断封禁，不会重启 SSH 服务。' : '';
  const summary = sshd.enabled ? `端口 ${sshd.port}。${$('sshd-preview').textContent}` : '已选择停用。';
  if (!confirm(`将检查并保存配置。SSH 防护：${summary}${portNotice}\n请确认白名单和封禁时间；运行中的服务会重新加载配置。`)) return;
  const controls = [...e.target.querySelectorAll('fieldset,button'),$('config-example'),$('config-read')];
  controls.forEach(el => el.disabled = true);
  setT('config-message','正在检查并保存配置…');
  try {
    const reply = await adminRequest('fail2ban/config/save',data);
    showToast(reply.msg,false);
    await Promise.all([loadGuard(),readGuardConfig()]);
  } catch (err) { setT('config-message',err.message); showToastErr(err.message); }
  finally { controls.forEach(el => el.disabled = false); $('config-example').disabled = !guardConfig; }
};

const logSources = {all:'全部来源',panel:'主面板',tenant:'租户面板',ssh:'SSH 登录'};
const logGroups = {
  all: {sources:Object.keys(logSources), note:'显示 SSH、主面板和租户面板的登录成功、登录失败记录，以及面板退出记录。'},
  ssh: {sources:['ssh'], note:'显示 SSH 登录成功和失败记录。'},
  login: {sources:['all','panel','tenant'], note:'显示主面板和租户面板的登录成功、登录失败及退出记录。'}
};
let logGroup = 'all', logRequest = 0;
function selectLogGroup(group) {
  logGroup = group;
  selectTab('access-tabs',group);
  const {sources,note} = logGroups[group];
  const source = $('access-filter').elements.source;
  source.replaceChildren(...sources.map(key => new Option(logSources[key],key)));
  source.hidden = sources.length === 1;
  setT('access-scope',note);
}
selectLogGroup(logGroup);
$('access-tabs').onclick = e => {
  const group = e.target.dataset.tab;
  if (!group || group === logGroup) return;
  selectLogGroup(group);
  loadAccessLogs();
};
async function loadAccessLogs() {
  const number = ++logRequest;
  const filter = Object.fromEntries(new FormData($('access-filter')));
  filter.group = logGroup;
  filter.limit = filter.limit === 'all' ? 'all' : Number(filter.limit); filter.ip = filter.ip.trim();
  $('access-results').replaceChildren(); setT('access-count',''); setT('access-info','正在读取本机日志…');
  $('access-metrics').hidden = $('access-local').hidden = true;
  $('access-info').classList.remove('ops-warning');
  try {
    const d = await adminRequest('logs/access',filter);
    if (number !== logRequest) return;
    const unique = new Set(d.rows.map(r => r.ip)).size;
    const events = d.rows.map(r => r.event);
    const count = event => events.filter(e => e === event).length;
    const failed = count('登录失败');
    opsMetrics('access-metrics',[
      ['来源 IP',unique],['登录成功',count('登录成功'),'ok'],
      ['登录失败',failed,failed ? 'danger' : ''],['退出登录',count('退出登录')]
    ]);
    setT('access-count',`${d.rows.length} 条`);
    $('access-info').classList.toggle('ops-warning',!!d.warnings.length);
    setT('access-info',[d.window,d.geo,...d.warnings].filter(Boolean).join(' · '));
    opsTable('access-results',['来源 IP','IP 归属地','时间','日志来源','事件','端口'],d.rows.map(r =>
      [r.ip,r.location,r.time,logSources[r.source] || r.source,
       opsBadge(r.event,{'登录成功':'ok','登录失败':'danger'}[r.event]),r.port]), '近期日志中没有匹配的记录');
    opsPagedFilter('access-local','access-results',logGroup,'在结果中搜索归属地、时间或 IP',events);
  } catch (e) {
    if (number !== logRequest) return;
    $('access-info').classList.add('ops-warning');
    setT('access-info','查询失败：' + e.message);
  }
}
$('access-filter').onsubmit = e => { e.preventDefault(); loadAccessLogs(); };
$('access-filter').onreset = () => {
  $('access-local').replaceChildren();
  setTimeout(loadAccessLogs,0);
};
$('access-filter').onchange = e => { if (e.target.tagName === 'SELECT') loadAccessLogs(); };

// A browser connects to the tenant's entry; the host firewall sees the translated destination.
let tenantRequest = 0, editingPolicy;
document.addEventListener('change', async e => {
  const cb = e.target;
  if (cb.id !== 'limitToggle') return;
  const on = cb.checked;
  cb.checked = !on; // Cancel, navigation and failed checks must leave the switch unchanged.
  cb.disabled = true;
  try {
    const data = new FormData(); data.set('on', on ? '1' : '0');
    if (on) {
      const {limit, current_ip} = await adminRequest('firewall/limit');
      if (!cb.isConnected || $('admin-panel').hidden) return;
      if (!limit.base) throw Error(limit.warning || '未检测到租户共享端口');
      if (limit.running) return location.reload();
      if (limit.ufw === 'missing') throw Error('未安装 UFW，请先在服务器安装 UFW。');
      if (!limit.public) {
        if (!limit.source) return openPolicy(limit, current_ip, true);
        if (limit.ufw !== 'active' && !confirm('UFW 未启用，已保存的来源限制和直连保护尚未生效。请先在云安全组限制访问。仍要开启租户服务吗？')) return;
      }
      data.set('ufw', limit.ufw);
    } else if (!confirm('暂停所有租户服务？租户将无法登录或使用节点，登录端口的普通 UFW 规则会保留。')) return;
    const result = await adminRequest('admin/limit_toggle', data);
    if (result.msg?.includes('请检查') || result.msg?.includes('未完全同步')) alert(result.msg);
    location.reload();
  } catch (error) {
    showToastErr(error.message + ' 请刷新核对实际状态。');
    await loadTenantAccess();
  } finally { cb.disabled = false; }
});
function showSharedPort(box, info, currentIp) {
  box.replaceChildren(); box.hidden = false;
  if (!info?.base) {
    box.textContent = info?.warning || '未检测到租户共享端口，请检查租户服务部署。';
    return;
  }
  const copy = element('div',undefined,'ops-copy');
  copy.append(element('strong',`租户端口 · ${info.base}/TCP`));
  if (info.public) {
    const ready = info.ufw === 'active' && info.allow_all;
    const label = info.ufw === 'missing' ? 'UFW 未安装' : info.ufw !== 'active' ? 'UFW 未启用' :
      ready ? '已放行所有 IPv4 来源' : info.allowed.length ? '有其他放行规则' : '未找到放行规则';
    const detail = info.ufw !== 'active' ? '本机未启用 UFW 过滤。' : ready ? '已有拒绝规则仍可能阻止访问。' :
      `请在防火墙核对 ${info.base}/TCP 的放行范围。`;
    copy.append(element('span',label,'tag ' + (ready ? 'status-run' : 'status-pause')));
    copy.append(element('p',[info.running ? '租户运行中。' : '租户未运行。',detail,info.warning].filter(Boolean).join(' ')));
    box.append(copy);
    if (box.id === 'tenant-access') {
      box.append(actionButton('重新检查',loadTenantAccess));
      const link = element('a','查看防火墙 →');
      link.href = '#firewall'; box.append(link);
    }
    return;
  }
  const saved = info.source ? '已授权：' + (info.source === 'any' ? '所有 IPv4 来源' : info.source) + '。' : '';
  let label, detail;
  if (info.ufw !== 'active') {
    label = info.ufw === 'missing' ? 'UFW 未安装' : 'UFW 未启用';
    detail = '来源限制和直连保护未生效。' + (info.source ? '启用 UFW 且租户运行时将按授权同步。' : '可先设置允许的来源。');
  } else if (info.active) {
    label = '仅租户入口转发 · 已生效';
    detail = '阻止外部直连共享端口，已有拒绝规则仍生效。';
  } else if (info.enabled) {
    label = '专用规则异常'; detail = '保存的策略与当前规则不一致，请核对后重新应用。';
  } else if (!info.running) {
    label = info.source ? '已保存授权' : '待授权';
    detail = info.source ? '开启租户时自动恢复专用策略。' : '首次开启租户时请确认允许的来源。';
  } else if (info.source) {
    label = '专用策略未生效'; detail = '请核对来源并重新应用放行策略。';
  } else if (info.allowed.length) {
    label = '普通 UFW 放行'; detail = '尚未配置专用策略。';
  } else {
    label = '未找到放行规则'; detail = 'UFW 检查转发后的共享端口，仅放行入口可能导致所有租户无法登录。';
  }
  const plain = !info.active && info.allowed.length ? `普通放行：${info.allowed.join('、')}，可能允许直连。` : '';
  copy.append(element('span',label,'tag ' + (info.active && info.running ? 'status-run':'status-pause')));
  copy.append(element('p', [info.running ? '租户运行中。' : '租户未运行。',saved,detail,plain,info.warning].filter(Boolean).join(' ')));
  box.append(copy);
  if (box.id === 'tenant-access') {
    box.append(actionButton('重新检查',loadTenantAccess));
    if (info.ufw === 'inactive') {
      const link = element('a','前往启用 UFW →');
      link.href = '#firewall'; box.append(link);
    }
  }
  if (info.ufw !== 'missing' || info.enabled || info.source) {
    box.append(actionButton('设置放行策略', () => openPolicy(info,currentIp)));
  }
}
async function loadTenantAccess() {
  const box = $('tenant-access');
  if (!box) return;
  const number = ++tenantRequest;
  box.textContent = '正在核对共享端口与 UFW 规则…';
  const entries = document.querySelectorAll('#admin-panel [data-entry]');
  entries.forEach(el => el.textContent = '检查中…');
  try {
    const d = await adminRequest('firewall/limit');
    if (number !== tenantRequest || !box.isConnected) return;
    showSharedPort(box,d.limit,d.current_ip);
    const ports = d.limit.entries && new Set(d.limit.entries);
    entries.forEach(el => {
      const matched = ports?.has(Number(el.dataset.entry));
      el.textContent = !ports ? '转发未确认' : matched ? `→ ${d.limit.base}` : '缺少转发';
      el.classList.toggle('unmapped', !matched);
    });
  } catch (error) {
    if (number !== tenantRequest) return;
    box.replaceChildren(element('span','检查失败：' + error.message),actionButton('重试',loadTenantAccess));
    entries.forEach(el => el.textContent = '转发未确认');
  }
}
function policyFields() {
  const mode = $('limit-mode').value;
  const field = $('limit-source');
  field.parentElement.hidden = field.disabled = mode !== 'restricted';
  const scope = mode === 'any' ? '允许所有 IPv4 来源经独立入口访问。' : '只允许指定来源经独立入口访问。仅填自己的 IP 会挡住其他租户。';
  const effect = editingPolicy.ufw !== 'active' ? 'UFW 未启用，保存后不能限制来源或阻止直连，请先核对云安全组。' :
    editingPolicy.running || editingPolicy.start ? '同时阻止外部直连共享端口，保留普通规则。' : '只保存授权，开启租户时自动应用。';
  setT('limit-effect', mode === 'disable' ? '清除授权并撤销专用保护，可能重新开放共享端口或使租户无法登录。' : scope + effect);
}
function openPolicy(info,currentIp,start=false) {
  editingPolicy = {...info, start};
  const mode = $('limit-mode');
  setT('limit-title',start ? '开启租户 · 确认访问来源' : '租户共享端口');
  setT('limit-submit',start ? '授权并开启租户' : '确认策略');
  setT('limit-explain',`适用于所有租户。浏览器仍访问各自的入口，服务器将流量转发到 ${info.base}/TCP。云安全组仍需允许入口端口。`);
  $('limit-source').value = info.source && info.source !== 'any' ? info.source : '';
  $('limit-source').placeholder = currentIp?.includes('.') && !currentIp.includes(':') ? `当前管理 IP：${currentIp}` : '例如 192.0.2.0/24';
  for (const option of mode.options) option.disabled = option.value === 'disable' ? start || !(info.source || info.enabled) : info.ufw === 'missing';
  mode.value = info.ufw === 'missing' ? 'disable' : info.source === 'any' ? 'any' : 'restricted';
  policyFields(); $('limit-modal').classList.add('open'); mode.focus();
}
$('limit-mode').onchange = policyFields;
$('limit-form').onsubmit = e => {
  e.preventDefault();
  const mode = $('limit-mode').value, info = editingPolicy;
  const source = mode === 'restricted' ? $('limit-source').value.trim() : mode === 'any' ? 'any' : '';
  const payload = {action:mode === 'disable' ? 'disable':'enable',base:info.base,previous:info.source,
    source,confirm:true,confirm_all:mode === 'any',start:info.start,ufw:info.ufw};
  const question = mode === 'disable' ? '确定清除授权并移除专用策略？恢复普通规则后，可能重新开放共享端口或导致所有租户无法登录。' :
    `确认将所有租户的访问范围设为${mode === 'any' ? '所有 IPv4 来源（不限来源）' : '仅 ' + source}${info.start ? '，并开启租户服务' : ''}？\n${$('limit-effect').textContent}`;
  changeHost(e.target.querySelector('[type=submit]'),'firewall/limit/change',payload,() => {
    $('limit-modal').classList.remove('open');
    if (info.start) return location.reload();
    return !$('fw-panel').hidden ? loadFirewall() : loadTenantAccess();
  },question);
};

let fwTab = 'ports', fwRequest = 0, fwEnabling = false;
function activationResult(text) {
  const result = $('fw-activation-result');
  result.textContent = text;
  result.hidden = !text;
}
async function enableFirewall() {
  if (fwEnabling || $('fw-activation').hidden) return;
  fwEnabling = true;
  const button = $('fw-enable');
  button.disabled = true;
  button.textContent = '正在检查…';
  activationResult('');
  let submitted = false, result = '';
  try {
    const {plan} = await adminRequest('firewall/enable/preview', {});
    if (!button.isConnected || $('fw-panel').hidden || $('fw-activation').hidden) return;
    if (!confirm(`确认启用 UFW？\n\n${plan}\n\n已保存的规则将生效，其他未放行的入站连接可能中断。请确认以上 SSH 端口正确，已核对其他业务并保留当前 SSH 会话。`)) return;
    submitted = true;
    button.textContent = '正在启用…';
    const {msg} = await adminRequest('firewall/enable', {confirm:true, plan});
    fwTab = 'ports';
    result = msg;
    showToast('UFW 已启用');
  } catch (error) {
    result = (submitted ? '启用结果未确认：' : '未通过启用检查：') + error.message +
      (submitted ? ' 请保留 SSH 会话，核对实际状态后再操作。' : '');
  } finally {
    fwEnabling = false;
    $('fw-enable').disabled = false;
    setT('fw-enable','启用 UFW');
    if (!$('fw-panel').hidden) await loadFirewall(result);
    else if (result) showToast(result);
  }
}
document.addEventListener('click', e => {
  if (e.target.id === 'fw-enable') return enableFirewall();
  if (e.target.id === 'fw-reconcile') return changeHost(e.target,'firewall/reconcile',{},loadFirewall,
    '按运行状态核对节点端口：恢复缺失的托管放行规则，清理已停用节点的托管规则。不会启用 UFW 或覆盖手动规则。继续？');
  if (e.target.id === 'fw-allow-open') return openFirewallModal('fw-allow-modal');
  if (e.target.id === 'fw-block-open') return openFirewallModal('fw-block-modal');
  const close = e.target.closest('[data-close-modal]');
  if (close) return $(close.dataset.closeModal).classList.remove('open');
  if (e.target.classList.contains('fw-rule-modal')) e.target.classList.remove('open');
  const button = e.target.closest('#fw-tabs button');
  if (button) { fwTab = button.dataset.tab; loadFirewall(); }
});
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  const open = document.querySelector('.fw-rule-modal.open');
  if (open) open.classList.remove('open');
});
function openFirewallModal(id) {
  const modal = $(id);
  modal.classList.add('open');
  const form = modal.querySelector('form');
  if (form) form.reset();
  const error = modal.querySelector('.fw-modal-error');
  if (error) { error.hidden = true; error.textContent = ''; }
  const input = modal.querySelector('input');
  if (input) input.focus();
}
function firewallModalError(form, message) {
  const error = form.querySelector('.fw-modal-error');
  if (!error) return;
  error.textContent = message || '';
  error.hidden = !message;
}
document.addEventListener('submit', e => {
  const form = e.target;
  if (form.id !== 'fw-allow-form' && form.id !== 'fw-block-form') return;
  e.preventDefault();
  const modal = form.closest('.modal-backdrop');
  const submit = form.querySelector('[type=submit]');
  const payload = new FormData(form);
  const path = form.id === 'fw-allow-form' ? 'firewall/allow' : 'firewall/block';
  firewallModalError(form, '');
  submit.disabled = true;
  adminRequest(path, payload).then(data => {
    modal.classList.remove('open');
    form.reset();
    showToast(data.msg || (form.id === 'fw-allow-form' ? '端口已放行' : 'IP 已封禁'));
    return loadFirewall();
  }).catch(error => {
    firewallModalError(form, error.message);
  }).finally(() => { submit.disabled = false; });
});
async function loadFirewall(result = '') {
  const number = ++fwRequest;
  const tab = fwTab;
  activationResult(result);
  selectTab('fw-tabs',tab);
  $('fw-reconcile').hidden = $('fw-allow-open').hidden = $('fw-block-open').hidden = $('fw-limit').hidden = true;
  $('fw-activation').hidden = true;
  $('fw-metrics').hidden = $('fw-filter').hidden = true;
  $('fw-summary').classList.remove('ops-warning');
  setT('fw-count',''); setT('fw-summary','正在刷新…'); $('fw-body').replaceChildren();
  try {
    const [ufw,guard,sockets] = await Promise.allSettled([adminRequest('firewall/list'),
      tab === 'blocked' ? adminRequest('fail2ban/status') : null,
      tab === 'listen' ? adminRequest('firewall/listeners') : null]);
    if (fwRequest !== number) return;
    const d = ufw.value;
    if (d?.limit && (tab === 'ports' || tab === 'rules')) showSharedPort($('fw-limit'),d.limit,d.current_ip);
    const messages = [];
    FW.rules = d?.rules || []; FW.off = d?.state !== 'active'; FW.ip = d?.current_ip || ''; FW.port = d?.panel_port || 0;
    const inbound = FW.rules.filter(r => r.direction === 'IN');
    const allowed = inbound.filter(r => ['ALLOW','LIMIT'].includes(r.action));
    const blocked = inbound.filter(r => ['DENY','REJECT'].includes(r.action));
    const state = !d ? '未知' : d.state === 'inactive' ? '未启用' : FW.off ? '未安装' : '已启用';
    opsMetrics('fw-metrics',[
      ['UFW 状态',state,FW.off ? 'warn' : 'ok'],['入站放行 / 限速',FW.off ? null : allowed.length],
      ['入站拒绝',FW.off ? null : blocked.length],['全部 UFW 规则',FW.off ? null : FW.rules.length]
    ]);
    $('fw-summary').classList.toggle('ops-warning',FW.off || !!d?.setup_warning || guard.status === 'rejected' || sockets.status === 'rejected');
    if (!d) messages.push('UFW 读取失败：' + ufw.reason.message);
    else if (FW.off) messages.push(d.state === 'inactive' ? 'UFW 未启用' : 'UFW 未安装，请先在服务器安装 ufw，再刷新页面。');
    else messages.push(`UFW 已启用 · 当前 IP：${FW.ip} · 面板端口：${FW.port}`);
    if (d?.setup_warning) messages.push('上次安装或升级：' + d.setup_warning);
    $('fw-activation').hidden = d?.state !== 'inactive';
    $('fw-enable').disabled = fwEnabling;
    $('fw-reconcile').hidden = FW.off;
    if (tab === 'listen') {
      messages.push('本机 TCP / UDP 监听地址，包含本地回环。监听不代表防火墙或云安全组已放行。');
      if (sockets.value) {
        const rows = sockets.value.listeners.map(l => [l.port,l.proto.toUpperCase(),l.address]);
        setT('fw-count', rows.length);
        opsTable('fw-body',['端口','协议','本机地址'],rows,'没有检测到监听端口');
        opsPagedFilter('fw-filter','fw-body',tab,'搜索端口或本机地址',rows.map(row => row[1]));
      } else messages.push('监听读取失败：' + sockets.reason.message);
    } else if (tab === 'blocked') {
      $('fw-block-open').hidden = FW.off;
      const locations = d?.blocked_locations || {};
      const rows = blocked.map(r => {
        const btn = actionButton('解封', () => fwDelete(r.num), 'resume');
        return [r.from, locations[r.from] || '未知', '未知', 'UFW · ' + r.action, r.to, [btn]];
      });
      const g = guard.value;
      if (!g) messages.push('Fail2ban 读取失败：' + guard.reason.message);
      else {
        if (!g.installed || !g.running) messages.push(g.installed?'Fail2ban 未运行':'Fail2ban 未安装');
        if (g.warning) messages.push(g.warning);
        rows.push(...guardBans(g,loadFirewall,g.locations || {}));
      }
      messages.push('同一 IP 可能有多个封禁来源，解封仅作用于所选记录。');
      const sorted = newestBansFirst(rows);
      setT('fw-count', sorted.length);
      opsTable('fw-body',['来源 IP / 范围','归属地','封禁时间','封禁来源','目标 / 规则组','操作'],sorted,'已读取的数据中没有封禁记录');
      opsPagedFilter('fw-filter','fw-body',tab,'搜索 IP、归属地、目标或规则组',sorted.map(row => row[3].startsWith('Fail2ban') ? 'Fail2ban' : 'UFW'));
    } else if (!FW.off) {
      $('fw-allow-open').hidden = false;
      const rules = tab === 'ports' ? allowed : FW.rules;
      if (tab === 'ports') messages.push('仅列出入站放行和限速规则，实际访问还受规则顺序、封禁和云安全组影响。');
      setT('fw-count', rules.length);
      renderRules(rules);
      opsPagedFilter('fw-filter','fw-body',tab,'搜索端口、来源或备注',rules.map(r => r.action + ' ' + r.direction));
    }
    setT('fw-summary', messages.join(' · '));
  } catch (e) { if (fwRequest === number) setT('fw-summary', '刷新失败：' + e.message); }
}

// Disk scan has no side effects. Every mutation rechecks the policy and eligibility.
let diskState, diskRequest = 0, diskBusy = false;
function diskSize(value) {
  if (value == null) return '无法统计';
  const i = Math.min(4, Math.floor(Math.log(Math.max(1, value)) / Math.log(1024)));
  return (value / 1024**i).toFixed(i ? 2 : 0) + ' ' + ['B','KiB','MiB','GiB','TiB'][i];
}
function diskTab(key) {
  selectTab('disk-tabs',key);
  for (const tab of ['clean','usage','history']) $('disk-'+tab).hidden = key !== tab;
}
$('disk-tabs').onclick = e => { if (e.target.dataset.tab) diskTab(e.target.dataset.tab); };
let retentionTab = 'policy';
function retentionPage(key) {
  retentionTab = key;
  selectTab('retention-tabs', key);
  for (const [name, id] of [['policy','retention-policy'],['usage','retention-usage'],['rotation','retention-rotation']]) {
    $(id).hidden = name !== key;
  }
}
$('retention-tabs').onclick = e => { if (e.target.dataset.tab) retentionPage(e.target.dataset.tab); };
retentionPage('policy');
function diskSelection() {
  const keys = [...$('disk-items').querySelectorAll('input:checked')].map(box => box.value);
  const rows = (diskState?.items || []).filter(row => keys.includes(row.key));
  $('disk-run').disabled = diskBusy || !rows.length;
  setT('disk-estimate',`已选 ${rows.length} 项 · 预计可清理 ${diskSize(rows.reduce((n,r) => n+r.bytes, 0))}`);
  return rows;
}
$('disk-items').onchange = diskSelection;
function diskRender(data) {
  const cfg = data.policy;
  for (const [key,value] of Object.entries(cfg)) $('disk-policy').elements[key].value = value;
  const eligible = data.items.filter(r => !r.error && (r.count || r.rotate));
  const errors = data.items.filter(r => r.error).length;
  const estimated = eligible.reduce((sum,item) => sum + item.bytes,0);
  opsMetrics('disk-metrics',[
    ['每小时维护',data.timer,data.timer === '运行中' ? 'ok' : 'warn'],
    ['可清理项目',eligible.length],['预计减少',diskSize(estimated)],['检查异常',errors,errors ? 'warn' : '']
  ]);
  opsMetrics('retention-metrics',[
    ['证书日志轮转',cfg.cert_mb + ' MiB'],['归档上限',cfg.cert_keep + ' 份'],
    ['归档保留',cfg.cert_days + ' 天'],['临时文件保留',cfg.temp_hours + ' 小时']
  ]);
  const logPolicy = data.log_policy || {};
  $('log-retention-days').value = logPolicy.retention_days ?? 30;
  setT('journald-policy', logPolicy.journald || '未读取到 journald 策略');
  const logUsage = data.log_usage || {rows: [], total: null};
  const logSize = name => (logUsage.rows.find(row => row.name === name) || {}).size;
  opsMetrics('log-usage-metrics',[
    ['日志占用合计',diskSize(logUsage.total)],
    ['系统日志',diskSize(logSize('系统日志'))],
    ['UFW 日志',diskSize(logSize('UFW 日志'))],
    ['Fail2ban 日志',diskSize(logSize('Fail2ban 日志'))]
  ]);
  opsTable('log-usage-table',['日志项目','占用空间','说明'],
    logUsage.rows.map(row => [row.name, diskSize(row.size), row.note]), '未检测到日志占用');
  $('disk-volumes').replaceChildren(...data.volumes.map(v => {
    const card = element('div',undefined,'disk-volume');
    card.dataset.level = v.level;
    if (!v.total) { card.textContent = v.warning; return card; }
    const line = element('div');
    line.append(element('strong',v.paths[0] + ' · ' + v.severity),element('b',v.percent+'%'));
    const bar = element('div',undefined,'tenant-gauge');
    bar.setAttribute('role','meter'); bar.setAttribute('aria-label',v.paths[0] + ' 磁盘已用');
    bar.setAttribute('aria-valuenow',v.percent); bar.setAttribute('aria-valuemax',100);
    const fill = element('span'); fill.style.width = v.percent+'%'; bar.append(fill);
    card.append(line,bar,element('div',`已用 ${diskSize(v.used)} / ${diskSize(v.total)} · 可用 ${diskSize(v.free)}`),
      element('small',`inode 已用 ${v.inode == null ? '未知' : v.inode+'%'} · ` + (v.paths.slice(1).join('、') || v.paths[0])));
    if (v.warning) card.append(element('strong', v.warning));
    return card;
  }));
  const notes = {locks:'已到期锁定及 24 小时无新失败的记录',temp:`超过 ${cfg.temp_hours} 小时且未使用`,cert:`${cfg.cert_mb} MiB 轮转，最多 ${cfg.cert_keep} 份、${cfg.cert_days} 天`};
  opsTable('disk-items',['项目','当前大小','清理内容','预计减少'],data.items.map(r => {
    const label = element('label',undefined,'disk-check');
    const box = element('input'); box.type='checkbox'; box.value=r.key;
    box.disabled = !!r.error || (!r.count && !r.rotate);
    label.append(box,r.name);
    const title = element('div'); title.append(label,element('small',notes[r.key]));
    const detail = r.error || (r.count ? r.count + (r.key==='locks'?' 条':' 份') : '') + (r.rotate?' 压缩轮转':'') || '暂无到期项目';
    return [title,diskSize(r.size),detail,r.error?'—':diskSize(r.bytes)];
  }),'暂无可检查的项目');
  const readRows = data.readonly.map(([title,size,note]) => [title,diskSize(size),note]);
  opsTable('disk-other',['只读项目','文件大小','说明'],readRows,'暂无其他占用');
  opsTable('disk-rotation',['系统日志源','文件大小','轮转检查'],readRows.filter(r=>r[0].includes('日志')),'未获取系统日志状态');
  setT('rotation-status',`系统日志保留由 journald 管理，可在上方设置保留时长 · logrotate 定时器：${data.logrotate}。仅检查常见配置，未检测到不代表没有轮转，系统也可能使用 cron。`);
  opsTable('disk-records',['执行时间','来源','可用空间前后','结果'],data.history.map(r =>
    [r.time + (r.inferred ? '（旧记录推算）' : ''), r.source, r.delta == null ? '无法统计' : `${diskSize(r.before)} → ${diskSize(r.after)}`, (r.failed?'未全部完成 · ':'')+r.message]),'暂无清理记录');
  opsFilter('disk-filter','disk-records','history','搜索时间、来源或清理结果',data.history.map(r => r.source));
  diskSelection();
}
async function loadDisk() {
  const request = ++diskRequest;
  const note = (text,warn = false) => document.querySelectorAll('.disk-status').forEach(el => {
    el.textContent = text; el.classList.toggle('ops-warning',warn);
  });
  diskState = null;
  $('disk-metrics').hidden = $('retention-metrics').hidden = true;
  $('disk-policy').querySelector('button').disabled = $('disk-run').disabled = true;
  $('log-policy-form').querySelector('button').disabled = true;
  note('正在扫描固定目录，不会删除数据…');
  try {
    const data = await adminRequest('disk/scan');
    if (request !== diskRequest) return;
    diskState = data;
    diskRender(data);
    note(`服务器时间 ${data.now} ${data.timezone || ''} · 每小时维护：${data.timer} · 扫描不会删除数据`);
    $('disk-policy').querySelector('button').disabled = false;
    $('log-policy-form').querySelector('button').disabled = false;
  } catch(e) {
    if (request !== diskRequest) return;
    diskState = null;
    note('扫描失败，以下旧数据不可操作：'+e.message,true);
  }
}
$('disk-scan').onclick = loadDisk;
$('disk-plan').onclick = () => {
  location.hash='tasks';
  window.addEventListener('hashchange', () => {
    openTaskDialog(); $('kind-select').value='disk_cleanup'; $('schedule-select').value='daily';
    taskFields(); $('task-at').value='03:00';
  },{once:true});
};
$('disk-policy').onsubmit = e => {
  e.preventDefault();
  if (!diskState) return;
  const cfg = Object.fromEntries([...new FormData(e.target)].map(([k,v]) => [k,Number(v)]));
  changeHost(e.target.querySelector('button'),'disk/policy',cfg,loadDisk,'新设置会用于后续自动维护和已有任务，缩短保留期可能删除更多归档。确认保存？');
};
$('log-policy-form').onsubmit = async e => {
  e.preventDefault();
  const days = Number($('log-retention-days').value);
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    showToastErr('日志保留时长必须在 1–3650 天之间');
    return;
  }
  const button = e.target.querySelector('button');
  button.disabled = true;
  try {
    const data = await adminRequest('logs/policy', {retention_days: days});
    showToast(data.msg || '日志保留时长已保存');
    await loadDisk();
  } catch (err) {
    showToastErr(err.message);
  } finally {
    button.disabled = false;
  }
};
$('disk-run').onclick = async () => {
  const rows = diskSelection();
  if (!rows.length || diskBusy || !confirm('将按当前保留策略处理：'+rows.map(r=>r.name).join('、')+'。已删除的数据无法恢复，确认执行？')) return;
  diskBusy = true;
  $('disk-run').disabled = $('disk-scan').disabled = true;
  try {
    const {result} = await adminRequest('disk/clean',{items:rows.map(r=>r.key),confirm:true,policy:diskState.policy});
    if (result.failed) showToastErr(result.message); else showToast(result.message,false);
    diskTab('history');
  } catch(e) { showToastErr(e.message); }
  finally {
    diskBusy = false;
    $('disk-scan').disabled = false;
    await loadDisk();
  }
};

let subscriptionTemplateRequest = 0;
let subscriptionTemplatePresets = [];
const HUILANG_TEMPLATE_NAME = 'HuiLang模板';
function syncSubscriptionPreset(url, presetKey = '') {
  const value = (url || '').trim();
  const key = (presetKey || '').trim();
  const match = key
    ? subscriptionTemplatePresets.find(item => item.key === key)
    : subscriptionTemplatePresets.find(item => item.url === value);
  document.querySelectorAll('#subscription-template-presets .subscription-preset').forEach(button => {
    const selected = match ? button.dataset.key === match.key : button.dataset.custom === '1';
    button.setAttribute('aria-checked', selected ? 'true' : 'false');
  });
}
function renderSubscriptionPresets(presets) {
  const box = $('subscription-template-presets');
  if (!box || !Array.isArray(presets)) return;
  subscriptionTemplatePresets = presets;
  box.replaceChildren();
  for (const item of presets) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'subscription-preset';
    button.dataset.key = item.key;
    button.dataset.url = item.url;
    button.dataset.builtin = item.builtin ? '1' : '0';
    button.setAttribute('role', 'radio');
    button.setAttribute('aria-checked', 'false');
    const title = document.createElement('strong');
    title.textContent = item.name;
    const description = document.createElement('small');
    description.textContent = item.description || item.url;
    button.append(title, description);
    button.onclick = () => {
      if (item.builtin) {
        $('subscription-template-url').value = '';
        $('subscription-template-preset').value = item.key;
        syncSubscriptionPreset('', item.key);
      } else {
        $('subscription-template-url').value = item.url;
        $('subscription-template-preset').value = '';
        syncSubscriptionPreset(item.url, '');
      }
    };
    box.append(button);
  }
  const custom = document.createElement('button');
  custom.type = 'button';
  custom.className = 'subscription-preset';
  custom.dataset.custom = '1';
  custom.setAttribute('role', 'radio');
  custom.setAttribute('aria-checked', 'false');
  const title = document.createElement('strong');
  title.textContent = '自定义模板';
  const description = document.createElement('small');
  description.textContent = '手动填写自己的 .ini 模板链接';
  custom.append(title, description);
  custom.onclick = () => {
    const input = $('subscription-template-url');
    input.value = '';
    $('subscription-template-preset').value = '';
    syncSubscriptionPreset('', '');
    input.focus();
  };
  box.append(custom);
}
function renderSubscriptionTemplate(data) {
  const status = $('subscription-template-status');
  const previewCard = $('subscription-template-preview-card');
  const preview = $('subscription-template-preview');
  const meta = $('subscription-template-meta');
  const groups = $('subscription-template-groups');
  if (data.presets) renderSubscriptionPresets(data.presets);
  const url = (data.url || '').trim();
  const presetKey = (data.preset || '').trim();
  const preset = subscriptionTemplatePresets.find(item => item.key === presetKey);
  const builtin = Boolean(preset && preset.builtin);
  const isDefault = Boolean(data.default);
  $('subscription-template-url').value = builtin ? '' : url;
  $('subscription-template-preset').value = builtin ? presetKey : '';
  syncSubscriptionPreset(builtin ? '' : url, builtin ? presetKey : '');
  status.classList.remove('ops-warning');
  if (!url) {
    status.textContent = `未设置模板，当前订阅使用默认模板「${HUILANG_TEMPLATE_NAME}」。`;
    previewCard.hidden = true;
    preview.textContent = '';
    groups.replaceChildren();
    meta.textContent = '';
    return;
  }
  const updated = data.updated_at ? new Date(data.updated_at * 1000).toLocaleString() : '未知时间';
  status.textContent = isDefault
    ? `当前使用默认模板「${preset ? preset.name : HUILANG_TEMPLATE_NAME}」。`
    : builtin
      ? `已保存内置模板「${preset.name}」 · 更新于 ${updated}`
      : `已保存模板 · 更新于 ${updated}`;
  if (data.error) {
    status.textContent += ' · 解析错误：' + data.error;
    status.classList.add('ops-warning');
  }
  meta.textContent = `${data.group_count || 0} 个策略组 · ${data.rule_count || 0} 条规则 · ${data.rule_provider_count || 0} 个规则集`;
  groups.replaceChildren();
  for (const name of data.groups || []) {
    const chip = document.createElement('span');
    chip.className = 'subscription-group-chip';
    chip.textContent = name;
    groups.append(chip);
  }
  preview.textContent = (data.rules || []).join('\n');
  previewCard.hidden = false;
}
async function loadSubscriptionTemplate() {
  const status = $('subscription-template-status');
  const request = ++subscriptionTemplateRequest;
  status.textContent = '正在读取模板设置…';
  status.classList.remove('ops-warning');
  try {
    const data = await adminRequest('subscription/template', {action:'get'});
    if (request !== subscriptionTemplateRequest) return;
    renderSubscriptionTemplate(data);
  } catch (e) {
    if (request !== subscriptionTemplateRequest) return;
    status.textContent = '读取失败：' + e.message;
    status.classList.add('ops-warning');
  }
}
$('subscription-template-url').addEventListener('input', e => {
  $('subscription-template-preset').value = '';
  syncSubscriptionPreset(e.target.value, '');
});
$('subscription-template-form').onsubmit = async e => {
  e.preventDefault();
  const status = $('subscription-template-status');
  const url = $('subscription-template-url').value.trim();
  const preset = $('subscription-template-preset').value.trim();
  status.textContent = preset ? '正在加载内置模板…' : '正在下载并解析模板…';
  status.classList.remove('ops-warning');
  try {
    const data = await adminRequest('subscription/template',
      preset ? {action:'save', preset} : {action:'save', url});
    renderSubscriptionTemplate(data);
    showToast(data.msg || '订阅模板已保存');
  } catch (err) {
    status.textContent = '保存失败：' + err.message;
    status.classList.add('ops-warning');
    showToastErr(err.message);
  }
};
$('subscription-template-clear').onclick = async () => {
  if (!confirm('清除订阅模板？订阅将恢复使用默认模板「HuiLang模板」。')) return;
  const status = $('subscription-template-status');
  try {
    const data = await adminRequest('subscription/template', {action:'save', url:'', preset:''});
    renderSubscriptionTemplate(data);
    showToast(data.msg || '订阅模板已清除');
  } catch (err) {
    status.textContent = '清除失败：' + err.message;
    status.classList.add('ops-warning');
    showToastErr(err.message);
  }
};

// Shared SNI / masquerade domain pool for new nodes (main + tenant panels).
let nodePoolDefaults = [];
function renderNodePool(data) {
  nodePoolDefaults = data.defaults || [];
  $('nodepool-input').value = (data.sites || []).join('\n');
  const count = (data.sites || []).length;
  const usingDefault = !count || (data.sites.length === nodePoolDefaults.length &&
    data.sites.every((s,i) => s === nodePoolDefaults[i]));
  $('nodepool-count').textContent = usingDefault ? ('内置默认 ' + (nodePoolDefaults.length) + ' 个') : (count + ' 个域名');
  $('nodepool-count').dataset.tone = usingDefault ? 'ok' : 'active';
}
async function loadNodePool() {
  const status = $('nodepool-status');
  status.textContent = '正在读取域名池…';
  status.classList.remove('ops-warning');
  try {
    const data = await adminRequest('node-template', {action:'get'});
    renderNodePool(data);
    status.textContent = data.sites && data.sites.length ?
      '当前使用自定义域名池；留空保存可恢复内置默认。' :
      '当前使用内置默认域名；修改后点「保存域名池」生效。';
  } catch (e) {
    status.textContent = '读取失败：' + e.message;
    status.classList.add('ops-warning');
  }
}
$('nodepool-form').onsubmit = async e => {
  e.preventDefault();
  const status = $('nodepool-status');
  const sites = $('nodepool-input').value;
  status.textContent = '正在保存…';
  status.classList.remove('ops-warning');
  try {
    const data = await adminRequest('node-template', {action:'save', sites});
    renderNodePool(data);
    status.textContent = data.msg || '域名池已保存';
    showToast(data.msg || '域名池已保存');
  } catch (err) {
    status.textContent = '保存失败：' + err.message;
    status.classList.add('ops-warning');
    showToastErr(err.message);
  }
};
$('nodepool-reset').onclick = () => {
  $('nodepool-input').value = nodePoolDefaults.join('\n');
};

// --- VPS diagnostics --------------------------------------------------------
const vpsState = {
  tab: 'line',
  ipv6: true,
  history: {line: [], speed: [], unlock: []},
  latest: {line: null, speed: null, unlock: null},
  busy: {line: false, speed: false, unlock: false},
};
function vpsTime(at) {
  const value = Number(at);
  if (!Number.isFinite(value) || value <= 0) return '—';
  const date = new Date(value * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${p(date.getMonth() + 1)}-${p(date.getDate())} ${p(date.getHours())}:${p(date.getMinutes())}`;
}
function vpsMbps(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(2) : '—';
}
function vpsBadge(text, tone) {
  const badge = element('span', text || '—', 'vps-badge');
  badge.dataset.tone = tone || 'muted';
  return badge;
}
function vpsLevelTone(level) {
  return {top: 'ok', good: 'ok', ordinary: 'warn', unknown: 'muted'}[level] || 'muted';
}
function vpsVerdictTone(code) {
  return {optimized: 'ok', partial: 'warn', ordinary: 'bad', error: 'bad', unavailable: 'muted'}[code] || 'muted';
}
function vpsUnlockTone(status) {
  return {yes: 'ok', no: 'bad', partial: 'warn', error: 'bad'}[status] || 'muted';
}
function vpsIpTone(code) {
  return {native: 'ok', china: 'bad', 'partial-china': 'warn',
          mixed: 'warn', error: 'bad'}[code] || 'muted';
}
function vpsIpIdentityCard(identity) {
  const card = element('section', undefined, 'vps-ipcheck');
  const head = element('div', undefined, 'vps-ipcheck-head');
  head.append(element('strong', 'IP 识别地址'));
  const verdict = identity.verdict || {};
  head.append(vpsBadge(verdict.label || '未识别', vpsIpTone(verdict.code)));
  card.append(head);
  const line = element('div', undefined, 'vps-ipcheck-address');
  line.append(element('span', '识别地址'));
  line.append(element('code', identity.address || '—'));
  const countries = Array.isArray(identity.countries) ? identity.countries : [];
  if (identity.country || countries.length) {
    const label = '本机归属 ' + (identity.country || '未知') +
      (countries.length > 1 ? '（来源：' + countries.join(' / ') + '）' : '');
    line.append(element('span', label, 'vps-ipcheck-country'));
  }
  card.append(line);
  if (identity.note) card.append(element('p', identity.note, 'vps-ipcheck-note'));
  const quality = identity.quality || {};
  const qualityBits = [];
  if (quality.asn || quality.org) {
    qualityBits.push([quality.asn, quality.org].filter(Boolean).join(' '));
  }
  if (quality.network_type) qualityBits.push('类型 ' + quality.network_type);
  if (quality.risk && quality.risk.score != null) {
    qualityBits.push('风险 ' + (quality.risk.source || '') + ' ' +
      quality.risk.score + (quality.risk.level ? '（' + quality.risk.level + '）' : ''));
  }
  if (Array.isArray(quality.privacy_flags) && quality.privacy_flags.length) {
    qualityBits.push('标记 ' + quality.privacy_flags.join('/'));
  }
  if (qualityBits.length) {
    card.append(element('div', qualityBits.join(' · '), 'vps-ipquality'));
  }
  const sources = Array.isArray(identity.sources) ? identity.sources : [];
  if (sources.length) {
    const grid = element('div', undefined, 'vps-ipcheck-sources');
    for (const source of sources) {
      const row = element('div', undefined, 'vps-ipcheck-source');
      row.append(element('b', source.name || source.key || '来源'));
      const detail = [];
      if (source.country) detail.push('归属 ' + source.country);
      if (source.region) detail.push(source.region);
      if (source.org) detail.push(source.org);
      if (source.error) detail.push(source.error);
      row.append(element('code', source.ip || '—'));
      row.append(element('span', detail.join(' · ') || '无数据'));
      if (source.error) row.classList.add('vps-ipcheck-error');
      grid.append(row);
    }
    card.append(grid);
  }
  return card;
}
function vpsSetStatus(kind, text, error = false) {
  const node = $('vps-' + kind + '-status');
  if (!node) return;
  node.textContent = text || '';
  node.classList.toggle('warn', !!error);
  node.classList.toggle('ok', !error && !!text && /完成/.test(text));
}
function vpsPlaceholder(box, text) {
  box.replaceChildren(element('div', text, 'vps-placeholder'));
}
function vpsShowTab(tab) {
  if (!['line', 'speed', 'unlock'].includes(tab)) tab = 'line';
  vpsState.tab = tab;
  for (const button of document.querySelectorAll('#vps-tabs [data-vps-tab]')) {
    button.setAttribute('aria-pressed', String(button.dataset.vpsTab === tab));
  }
  for (const name of ['line', 'speed', 'unlock']) {
    const view = $('vps-' + name + '-view');
    if (view) view.hidden = name !== tab;
  }
}
function vpsApplyIpv6() {
  const allowed = vpsState.ipv6;
  const note = $('vps-ipv6-note');
  if (note) {
    note.textContent = allowed ? 'IPv6 已开启且可用' : 'IPv6 已关闭或不可用，仅检测 IPv4';
    note.classList.toggle('bad', !allowed);
  }
  const v6 = $('vps-line-v6');
  if (v6) {
    v6.disabled = !allowed;
    if (!allowed) v6.checked = false;
  }
  for (const id of ['vps-speed-family', 'vps-unlock-family']) {
    const select = $(id);
    if (!select) continue;
    const option = select.querySelector('option[value="6"]');
    if (option) option.disabled = !allowed;
    if (!allowed && select.value === '6') select.value = '4';
  }
}
function renderVpsLine(result, target) {
  const box = target || $('vps-line-result');
  if (!box) return;
  box.replaceChildren();
  if (!result || !result.families) {
    vpsPlaceholder(box, '点击「开始检测」获取上海方向电信、联通、移动三网线路。');
    return;
  }
  for (const family of ['4', '6']) {
    const data = result.families[family];
    if (!data) continue;
    const card = element('section', undefined, 'vps-family');
    const head = element('div', undefined, 'vps-family-head');
    const titleBox = element('div');
    titleBox.style.display = 'flex'; titleBox.style.alignItems = 'center'; titleBox.style.gap = '9px';
    titleBox.append(element('strong', 'IPv' + family + ' 回程线路'),
      element('span', data.available === false ? '未检测' : '上海方向 · 电信 / 联通 / 移动', 'vps-family-meta'));
    const verdict = data.verdict || {};
    head.append(titleBox, vpsBadge(verdict.label || '未检测', vpsVerdictTone(verdict.code)));
    card.append(head);
    if (data.available === false || !Array.isArray(data.targets) || !data.targets.length) {
      card.append(element('p', data.error || '未执行检测', 'vps-family-note warn'));
      box.append(card);
      continue;
    }
    const grid = element('div', undefined, 'vps-targets');
    for (const row of data.targets) {
      const item = element('div', undefined, 'vps-target');
      const carrier = element('div', undefined, 'vps-carrier');
      carrier.append(element('strong', row.carrier || '—'),
        element('span', row.ip || row.target || '', 'vps-target-ip'));
      const line = element('div', undefined, 'vps-target-line');
      line.append(vpsBadge(row.line || '线路未识别', vpsLevelTone(row.level)));
      if (Array.isArray(row.key_hops) && row.key_hops.length) {
        const evidence = row.key_hops.slice(0, 2)
          .map(hop => `${hop.ip}${hop.tag ? ' [' + hop.tag + ']' : ''}`).join(' · ');
        line.append(element('span', '判断节点：' + evidence, 'vps-hops'));
      }
      if (row.error) line.append(element('span', row.error, 'vps-hops'));
      const side = element('div', undefined, 'vps-target-side');
      side.append(element('span', row.latency_ms == null ? '— ms' : row.latency_ms + ' ms', 'vps-latency'));
      if (row.loss_percent != null) side.append(element('span', '丢包 ' + row.loss_percent + '%', 'vps-hops'));
      item.append(carrier, line, side);
      if (Array.isArray(row.hops) && row.hops.length) {
        const route = element('details', undefined, 'vps-route');
        route.style.gridColumn = '1 / -1';
        route.append(element('summary', '查看路由详情'));
        const lines = row.hops.map(hop => {
          const asn = hop.asns && hop.asns.length ? '  AS' + hop.asns.join('/AS') : '';
          return `${String(hop.ttl).padStart(2, ' ')}  ${hop.ip}${asn}${hop.ms == null ? '' : '  ' + hop.ms + ' ms'}`;
        });
        route.append(element('pre', lines.join('\n')));
        item.append(route);
      }
      grid.append(item);
    }
    card.append(grid);
    box.append(card);
  }
}
function vpsHistoryItem(row, buildSummary, buildDetail) {
  const item = element('div', undefined, 'vps-history-item');
  item.tabIndex = 0;
  item.setAttribute('role', 'button');
  item.setAttribute('aria-expanded', 'false');
  item.title = '点击查看详情';
  const time = element('span', vpsTime(row.at), 'vps-history-time');
  const body = element('div', undefined, 'vps-history-body');
  buildSummary(body);
  const hint = element('span', '点击查看', 'vps-history-hint');
  body.append(hint);
  const detail = element('div', undefined, 'vps-history-detail');
  detail.hidden = true;
  detail.addEventListener('click', event => event.stopPropagation());
  let built = false;
  function toggle() {
    const open = detail.hidden;
    detail.hidden = !open;
    item.classList.toggle('open', open);
    item.setAttribute('aria-expanded', String(open));
    hint.textContent = open ? '收起' : '点击查看';
    if (open && !built) {
      buildDetail(detail);
      built = true;
    }
  }
  item.addEventListener('click', toggle);
  item.addEventListener('keydown', event => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    event.preventDefault();
    toggle();
  });
  item.append(time, body, detail);
  return item;
}
function renderVpsLineHistory(rows) {
  const box = $('vps-line-history');
  if (!box) return;
  box.replaceChildren();
  if (!rows || !rows.length) {
    vpsPlaceholder(box, '暂无历史记录');
    return;
  }
  for (const row of rows) {
    box.append(vpsHistoryItem(row, body => {
      for (const family of ['4', '6']) {
        const data = row.families && row.families[family];
        if (!data) continue;
        body.append(element('b', 'IPv' + family));
        body.append(vpsBadge((data.verdict && data.verdict.label) || '未检测',
          vpsVerdictTone(data.verdict && data.verdict.code)));
        if (data.available !== false && Array.isArray(data.targets)) {
          for (const target of data.targets) {
            body.append(element('span', `${target.carrier || ''} ${target.line || '未识别'}`.trim()));
          }
        }
      }
    }, detail => renderVpsLine(row, detail)));
  }
}
function renderVpsSpeed(result, target) {
  const box = target || $('vps-speed-result');
  if (!box) return;
  box.replaceChildren();
  if (!result) {
    vpsPlaceholder(box, '点击「开始测速」检测下载与上传速度。');
    return;
  }
  const meta = element('div', `IPv${result.family} · ${vpsTime(result.at)} · ${result.node || 'Cloudflare Speed'}`, 'vps-family-meta');
  box.append(meta);
  const grid = element('div', undefined, 'vps-speed-grid');
  for (const [key, label, tone] of [['download', '↓ 下载', 'ok'], ['upload', '↑ 上传', 'warn']]) {
    const part = result[key];
    const card = element('div', undefined, 'vps-speed-card');
    card.append(element('span', label));
    const strong = element('strong', part ? vpsMbps(part.mbps) : '—');
    strong.append(element('small', 'Mbps'));
    card.append(strong);
    let note = '测速失败';
    if (part) {
      note = `传输 ${typeof fmtB === 'function' ? fmtB(part.bytes) : part.bytes + ' B'} · 用时 ${(part.time_ms / 1000).toFixed(1)} 秒`;
      if (part.partial) note += ' · 达到超时上限';
    }
    card.append(element('em', note));
    grid.append(card);
  }
  box.append(grid);
  if (result.error) box.append(element('p', result.error, 'vps-family-note warn'));
}
function renderVpsSpeedHistory(rows) {
  const box = $('vps-speed-history');
  if (!box) return;
  box.replaceChildren();
  if (!rows || !rows.length) {
    vpsPlaceholder(box, '暂无测速记录');
    return;
  }
  for (const row of rows) {
    box.append(vpsHistoryItem(row, body => {
      body.append(element('b', 'IPv' + row.family));
      body.append(element('span', `↓ ${row.download ? vpsMbps(row.download.mbps) + ' Mbps' : '—'}`));
      body.append(element('span', `↑ ${row.upload ? vpsMbps(row.upload.mbps) + ' Mbps' : '—'}`));
    }, detail => renderVpsSpeed(row, detail)));
  }
}
function renderVpsUnlock(result, target) {
  const box = target || $('vps-unlock-result');
  if (!box) return;
  box.replaceChildren();
  if (!result) {
    vpsPlaceholder(box, '点击「开始检测」查看流媒体与 AI 服务的 IP 解锁情况。');
    return;
  }
  box.append(element('div', `IPv${result.family} · ${vpsTime(result.at)}`, 'vps-family-meta'));
  if (result.ip) box.append(vpsIpIdentityCard(result.ip));
  const grid = element('div', undefined, 'vps-unlock-grid');
  for (const service of result.services || []) {
    const card = element('div', undefined, 'vps-unlock-item');
    const top = element('div', undefined, 'vps-unlock-top');
    top.append(element('b', service.name || service.key || '—'),
      vpsBadge(service.label || '未识别', vpsUnlockTone(service.status)));
    card.append(top);
    const meta = [];
    if (service.native_label) meta.push(service.native_label);
    if (service.region) {
      meta.push('地区 ' + service.region +
        (service.region_source === 'local' ? '（本机归属）' : ''));
    }
    if (service.note) meta.push(service.note);
    if (meta.length) {
      const metaEl = element('span', meta.join(' · '), 'vps-unlock-meta');
      if (service.native === true) metaEl.classList.add('native');
      else if (service.native_label && service.native_label.includes('中国')) {
        metaEl.classList.add('china');
      }
      card.append(metaEl);
    }
    grid.append(card);
  }
  box.append(grid);
}
function renderVpsUnlockHistory(rows) {
  const box = $('vps-unlock-history');
  if (!box) return;
  box.replaceChildren();
  if (!rows || !rows.length) {
    vpsPlaceholder(box, '暂无解锁检测记录');
    return;
  }
  for (const row of rows) {
    box.append(vpsHistoryItem(row, body => {
      const services = row.services || [];
      const yes = services.filter(s => s.status === 'yes').length;
      const no = services.filter(s => s.status === 'no').length;
      body.append(element('b', 'IPv' + row.family));
      body.append(element('span', `解锁 ${yes} · 屏蔽 ${no} · 其他 ${Math.max(0, services.length - yes - no)}`));
      if (row.ip && row.ip.verdict) {
        body.append(vpsBadge(row.ip.verdict.label || 'IP 未识别',
          vpsIpTone(row.ip.verdict.code)));
        if (row.ip.address) body.append(element('span', row.ip.address, 'vps-history-ip'));
      }
    }, detail => renderVpsUnlock(row, detail)));
  }
}
async function loadVpsTests() {
  if (!$('vps-test-panel')) return;
  try {
    const data = await adminRequest('vps/history', {});
    vpsState.ipv6 = Boolean(data.ipv6);
    vpsState.history = {
      line: Array.isArray(data.line) ? data.line : [],
      speed: Array.isArray(data.speed) ? data.speed : [],
      unlock: Array.isArray(data.unlock) ? data.unlock : [],
    };
    vpsState.latest = {
      line: vpsState.history.line[0] || null,
      speed: vpsState.history.speed[0] || null,
      unlock: vpsState.history.unlock[0] || null,
    };
    vpsApplyIpv6();
    renderVpsLine(vpsState.latest.line);
    renderVpsSpeed(vpsState.latest.speed);
    renderVpsUnlock(vpsState.latest.unlock);
    renderVpsLineHistory(vpsState.history.line);
    renderVpsSpeedHistory(vpsState.history.speed);
    renderVpsUnlockHistory(vpsState.history.unlock);
    vpsShowTab(vpsState.tab);
  } catch (error) {
    vpsSetStatus('line', '读取历史失败：' + error.message, true);
  }
}
async function runVpsLine() {
  if (vpsState.busy.line) return;
  const families = [];
  if ($('vps-line-v4') && $('vps-line-v4').checked) families.push('4');
  if ($('vps-line-v6') && $('vps-line-v6').checked) families.push('6');
  if (!families.length) return vpsSetStatus('line', '请至少选择 IPv4 或 IPv6', true);
  vpsState.busy.line = true;
  const button = $('vps-line-run');
  if (button) button.disabled = true;
  vpsSetStatus('line', '正在检测回程线路，预计 10–20 秒…');
  try {
    const data = await adminRequest('vps/line', {action: 'run', families: families.join(',')});
    vpsState.latest.line = data.result || null;
    if (Array.isArray(data.line)) vpsState.history.line = data.line;
    renderVpsLine(vpsState.latest.line);
    renderVpsLineHistory(vpsState.history.line);
    vpsSetStatus('line', '检测完成 · ' + vpsTime(vpsState.latest.line && vpsState.latest.line.at));
  } catch (error) {
    vpsSetStatus('line', '检测失败：' + error.message, true);
    showToastErr(error.message);
  } finally {
    vpsState.busy.line = false;
    if (button) button.disabled = false;
  }
}
async function runVpsSpeed() {
  if (vpsState.busy.speed) return;
  const family = $('vps-speed-family') ? $('vps-speed-family').value : '4';
  vpsState.busy.speed = true;
  const button = $('vps-speed-run');
  if (button) button.disabled = true;
  vpsSetStatus('speed', '正在测速（下载 + 上传），预计 10–30 秒…');
  try {
    const data = await adminRequest('vps/speed', {action: 'run', family});
    vpsState.latest.speed = data.result || null;
    if (Array.isArray(data.speed)) vpsState.history.speed = data.speed;
    renderVpsSpeed(vpsState.latest.speed);
    renderVpsSpeedHistory(vpsState.history.speed);
    vpsSetStatus('speed', '测速完成 · ' + vpsTime(vpsState.latest.speed && vpsState.latest.speed.at));
  } catch (error) {
    vpsSetStatus('speed', '测速失败：' + error.message, true);
    showToastErr(error.message);
  } finally {
    vpsState.busy.speed = false;
    if (button) button.disabled = false;
  }
}
async function runVpsUnlock() {
  if (vpsState.busy.unlock) return;
  const family = $('vps-unlock-family') ? $('vps-unlock-family').value : '4';
  vpsState.busy.unlock = true;
  const button = $('vps-unlock-run');
  if (button) button.disabled = true;
  vpsSetStatus('unlock', '正在检测流媒体与 AI 服务，预计 10–20 秒…');
  try {
    const data = await adminRequest('vps/unlock', {action: 'run', family});
    vpsState.latest.unlock = data.result || null;
    if (Array.isArray(data.unlock)) vpsState.history.unlock = data.unlock;
    renderVpsUnlock(vpsState.latest.unlock);
    renderVpsUnlockHistory(vpsState.history.unlock);
    vpsSetStatus('unlock', '检测完成 · ' + vpsTime(vpsState.latest.unlock && vpsState.latest.unlock.at));
  } catch (error) {
    vpsSetStatus('unlock', '检测失败：' + error.message, true);
    showToastErr(error.message);
  } finally {
    vpsState.busy.unlock = false;
    if (button) button.disabled = false;
  }
}
async function clearVpsHistory(kind) {
  const labels = {line: '线路测试', speed: '测速', unlock: 'IP 解锁检测'};
  if (!labels[kind]) return;
  if (!confirm(`清空${labels[kind]}历史记录？此操作不可恢复。`)) return;
  try {
    const data = await adminRequest('vps/clear', {kind});
    for (const name of ['line', 'speed', 'unlock']) {
      if (Array.isArray(data[name])) vpsState.history[name] = data[name];
      vpsState.latest[name] = vpsState.history[name][0] || null;
    }
    renderVpsLine(vpsState.latest.line);
    renderVpsSpeed(vpsState.latest.speed);
    renderVpsUnlock(vpsState.latest.unlock);
    renderVpsLineHistory(vpsState.history.line);
    renderVpsSpeedHistory(vpsState.history.speed);
    renderVpsUnlockHistory(vpsState.history.unlock);
    vpsSetStatus(kind, '历史记录已清空');
    showToast('历史记录已清空');
  } catch (error) {
    vpsSetStatus(kind, '清空失败：' + error.message, true);
    showToastErr(error.message);
  }
}
document.addEventListener('click', event => {
  const tab = event.target.closest('#vps-tabs [data-vps-tab]');
  if (tab) return vpsShowTab(tab.dataset.vpsTab);
  const clear = event.target.closest('[data-vps-clear]');
  if (clear) return clearVpsHistory(clear.dataset.vpsClear);
  if (event.target.closest('#vps-line-run')) return runVpsLine();
  if (event.target.closest('#vps-speed-run')) return runVpsSpeed();
  if (event.target.closest('#vps-unlock-run')) return runVpsUnlock();
});
