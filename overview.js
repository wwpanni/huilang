// The page body is replaced after form submissions. Look up current elements
// on each render; share one live timeline between the two dashboard routes.
function setGauge(id, pct, text) {
  const card = $(id);
  if (!card) return;
  const valid = Number.isFinite(pct);
  const value = valid ? Math.min(100, Math.max(0, pct)) : 0;
  setT(id + '-t', text ?? (valid ? value.toFixed(1) + '%' : '—'));
  card.dataset.level = value >= 90 ? 'high' : value >= 80 ? 'warn' : 'normal';
  const ring = card.querySelector('.ov-meter');
  if (ring) ring.setAttribute('stroke-dasharray', `${value} 100`);
}

const overview = (() => {
  const speedOptions = {method:'POST', headers:adminHeaders};
  const timeline = new SpeedChart.Timeline(APIBASE + 'status/speed', speedOptions);
  let pending, serverDate, sawActiveXray = false;
  const valid = value => Number.isFinite(value) && value >= 0;
  const bytes = value => valid(value) ? fmtB(value) : '—';
  const datePart = text => /^\d{4}-\d\d-\d\d/.test(text) ? text.slice(0, 10) : '';

  function connectionStats(data) {
    const count = valid(data.tcpCount) && valid(data.udpCount) ? data.tcpCount + data.udpCount : null;
    setT('ov-connections', count ?? '—');
    setT('sv-tcp', data.tcpCount ?? '—');
    setT('sv-udp', data.udpCount ?? '—');
  }

  // Keep one request in flight for both dashboard routes. The slower /status
  // response must never overwrite these values or insert extra data points.
  const monitoring = () => !document.hidden && (!$('sys-status').hidden || !$('billing-panel').hidden);
  let timer, staleTimer, inFlight, current, caption = '等待采样';
  let sampleMs = 1000, configuredInterval;

  function showSpeed() {
    for (const prefix of ['sv', 'ov-bill']) {
      setT(prefix + '-net-up', SpeedChart.rate(current?.up));
      setT(prefix + '-net-down', SpeedChart.rate(current?.down));
    }
    for (const card of document.querySelectorAll('.ov-trend')) {
      if (card.closest('.ov-page').hidden) continue;
      card.querySelector('.ov-cadence').textContent = caption;
      timeline.draw(card.querySelector('.ov-chart'));
    }
  }

  function interrupted() {
    clearTimeout(staleTimer);
    current = null;
    caption = '采样中断';
  }

  function acceptSpeed(data, started) {
    if (!data.ok) {
      timeline.warning = data.warning || '';
      throw Error();
    }
    timeline.accept(data);
    sampleMs = timeline.liveStep;
    const {age_ms:age, netIO} = data;
    const remaining = 2.5 * sampleMs - (valid(age) ? age : 0) - (performance.now() - started);
    if (remaining <= 0) throw Error();
    clearTimeout(staleTimer);
    current = valid(netIO?.up) && valid(netIO?.down) ? netIO : null;
    caption = current ? `网卡 · 约 ${sampleMs / 1000} 秒` : '等待采样';
    if (current) staleTimer = setTimeout(() => {
      interrupted();
      if (monitoring()) showSpeed();
    }, remaining);
  }

  async function pollSpeed() {
    if (!monitoring() || inFlight) return;
    const started = performance.now();
    const controller = inFlight = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 1900);
    try {
      const response = await fetch(timeline.url(), {
        ...speedOptions, signal:controller.signal, cache:'no-store'
      });
      if (controller !== inFlight) return;
      if (response.redirected || response.status === 401 || response.status === 403) timeline.clear();
      if (!response.ok || response.redirected) throw Error();
      const data = await response.json();
      if (controller === inFlight && monitoring()) acceptSpeed(data, started);
    } catch (_) {
      if (controller === inFlight) interrupted();
    } finally {
      clearTimeout(timeout);
      if (controller === inFlight) {
        inFlight = null;
        if (monitoring()) {
          timer = setTimeout(pollSpeed, Math.max(200, sampleMs - (performance.now() - started)));
          showSpeed();
        }
      }
    }
  }

  function stopSpeed() {
    clearTimeout(timer);
    clearTimeout(staleTimer);
    inFlight?.abort();
    timeline.clear();
    timer = inFlight = current = null;
    caption = '等待采样';
  }

  function syncSpeed() {
    if (!monitoring()) return stopSpeed();
    // A successful billing save replaces the form. Start the new cadence
    // immediately, but never act on a draft value while the user is editing.
    const configured = $('sample-interval').defaultValue;
    if (configured !== configuredInterval) {
      if (configuredInterval !== undefined) stopSpeed();
      configuredInterval = configured;
      sampleMs = (Number(configured) || 1) * 1000;
    }
    showSpeed();
    if (!timer && !inFlight) pollSpeed();
  }
  document.addEventListener('visibilitychange', syncSpeed);
  window.addEventListener('pagehide', stopSpeed);
  window.addEventListener('pageshow', syncSpeed);

  // This form updates only the speed archive. Never submit it through the
  // billing form handler, which replaces the panel and reloads quota data.
  let sizeRefresh;
  function scheduleSizeRefresh(delay) {
    clearTimeout(sizeRefresh);
    sizeRefresh = setTimeout(async () => {
      const form = $('speed-settings');
      if (!form || $('traffic-settings-panel').hidden || document.hidden) return;
      if (form.dataset.busy) return;
      // The two writers reclaim space asynchronously. Refresh only the size,
      // not the controls, so editing a selection is safe during a refresh.
      const saved = form.dataset.revision;
      try {
        const result = await adminRequest('speed/settings', {action:'get'});
        if (form.isConnected && !form.dataset.busy && form.dataset.revision === saved)
          setT('speed-storage', '历史占用 ' + bytes(result.bytes));
      } catch (_) { /* Keep the last known size while offline. */ }
      if (form.isConnected && form.dataset.revision === saved) scheduleSizeRefresh(60000);
    }, delay);
  }

  async function speedSettings(action) {
    const form = $('speed-settings');
    if (!form || form.dataset.busy || (action !== 'get' && !form.dataset.loaded)) return;
    if (action === 'clear' && !confirm('确定清空服务器网卡和所有租户的网速历史？操作不可撤销，不会清零计费流量。')) return;
    const retention = $('speed-retention');
    const status = $('speed-settings-status'), retry = $('speed-retry');
    const payload = {action};
    if (action === 'save') {
      payload.retention = Number(retention.value);
      if (payload.retention < Number(form.dataset.retention) &&
          !confirm('缩短保留时长将删除服务器和所有租户的超期网速记录，之后延长也无法恢复。确定保存？')) return;
    }
    form.dataset.busy = '1';
    for (const control of form.elements) control.disabled = true;
    retry.hidden = true;
    status.dataset.state = 'busy';
    status.textContent = {get:'正在读取设置…', save:'正在保存设置…', clear:'正在清空历史…'}[action];
    try {
      const result = await adminRequest('speed/settings', payload);
      if (action !== 'get') {
        // Invalidate older live and range responses even if the page was
        // replaced while the settings operation was in flight.
        stopSpeed();
        syncSpeed();
      }
      if (!form.isConnected) return;
      form.dataset.loaded = '1';
      form.dataset.retention = String(result.retention);
      form.dataset.revision = String(Number(form.dataset.revision || 0) + 1);
      scheduleSizeRefresh(action === 'get' ? 60000 : 3000);
      if (action !== 'clear') retention.value = String(result.retention);
      setT('speed-storage', '历史占用 ' + bytes(result.bytes));
      const summary = '历史保留 ' + SpeedChart.duration(result.retention);
      status.dataset.state = result.warning ? 'warning' : 'success';
      status.textContent = [result.message || summary, result.warning].filter(Boolean).join(' ');
    } catch (err) {
      status.dataset.state = 'warning';
      status.textContent = err.message || '操作失败，请刷新重试';
      retry.hidden = false;
    } finally {
      delete form.dataset.busy;
      for (const control of form.elements) control.disabled = !form.dataset.loaded && control !== retry;
    }
  }

  function services(data) {
    const xray = data.xray || {};
    const recent = sawActiveXray && Date.now() - svXrayWasRunning < 12000;
    const state = xray.running === true ? 'active' : xray.running === false ? (recent ? 'checking' : 'inactive') : 'unknown';
    if (xray.running) {
      svXrayWasRunning = Date.now();
      sawActiveXray = true;
    }
    const statuses = [state];
    const labels = {active:'运行中', inactive:'未运行', failed:'运行异常', missing:'未安装', checking:'确认中…'};
    const keys = ['xray', 'hy2', 'ufw', 'fail2ban'];
    for (const key of keys) {
      const value = key === 'xray' ? state : data.services?.[key] || 'unknown';
      if (key !== 'xray') statuses.push(value);
      const status = $('sv-' + key);
      status.dataset.state = value;
      status.textContent = key === 'ufw' && value === 'active' ? '已启用' :
        key === 'ufw' && value === 'inactive' ? '未启用' : labels[value] || '未知';
    }
    if (xray.version) {
      const version = element('small', String(xray.version));
      version.title = version.textContent;
      $('sv-xray').append(version);
    }
    const health = $('ov-health');
    const active = statuses.filter(value => value === 'active').length;
    const bad = statuses.includes('failed') || state === 'inactive';
    health.dataset.state = bad ? 'failed' : active === keys.length ? 'active' : 'partial';
    health.textContent = bad ? '服务异常' : active === keys.length ? '服务正常' :
      statuses.includes('unknown') ? '状态待确认' : `${active} / ${keys.length} 项运行`;
  }

  // The dialog stays outside the replaceable overview. Only the sampler can
  // advance a period; opening a dialog or polling the card never resets it.
  const nicDialog = $('nic-dialog'), nicForm = $('nic-settings'), schedule = $('nic-schedule');
  const fields = nicForm.querySelector('fieldset');
  let plan, savingPlan = false, nicRead = 0, nicVersion = 0;
  function renderNic({netTraffic, nicPeriod:info}) {
    const {sent, recv} = netTraffic || {};
    setT('sv-nic-total', valid(sent) && valid(recv) ? fmtB(sent + recv) : '—');
    setT('sv-nic-up', bytes(sent)); setT('sv-nic-down', bytes(recv));
    if (!info) return;
    const names = {boot:'自开机', daily:'每天', weekly:'每周', monthly:'每月', once:'单次'};
    setT('nic-mode', names[info.mode]);
    const note = $('nic-note');
    note.textContent = info.warning || (info.next ? '下次 ' + info.next.slice(5,16) :
      info.since ? '自 ' + info.since.slice(0,16) : '');
    note.hidden = !note.textContent;
    note.classList.toggle('error', !!info.warning);
    $('nic-open').title = '设置网卡统计周期 · ' + (info.since || '自开机') +
      (info.next ? ' 至 ' + info.next : '') + ' · ' + info.timezone;
  }
  function nicFields() {
    const mode = schedule.value;
    const show = (id, visible) => {
      const control = $(id);
      control.disabled = control.parentElement.hidden = !visible;
    };
    show('nic-weekday', mode === 'weekly');
    show('nic-monthday', mode === 'monthly');
    show('nic-time', ['daily','weekly','monthly'].includes(mode));
    show('nic-once', mode === 'once');
    const help = mode === 'boot' ? '显示系统网卡自开机以来的读数，取消原来的重算计划。' :
      (mode === 'monthly' ? '当月没有所选日期时，按月末执行。' : mode === 'once' ? '只执行一次，之后继续累计。' : '') +
      '保存时保留当前流量，到点后从首次有效采样重新累计。';
    setT('nic-help', help + '仅影响网卡统计，不改变配额、计费或网速历史。');
  }
  async function openNic() {
    const read = ++nicRead;
    plan = null;
    fields.disabled = $('nic-save').disabled = true;
    nicForm.reset(); nicFields();
    setT('nic-clock', '正在读取服务器时间…');
    setT('nic-since', '—'); setT('nic-next', '—'); setT('nic-status', '');
    nicDialog.showModal();
    try {
      const result = await adminRequest('nic/settings', {action:'get'});
      if (read !== nicRead || !nicDialog.open) return;
      plan = result.nicPeriod;
      renderNic(result);
      setT('nic-clock', `服务器时间：${plan.now} · ${plan.timezone}`);
      setT('nic-since', plan.since || '自开机');
      setT('nic-next', plan.next || (plan.mode === 'once' ? '已执行' : '未设置'));
      setT('nic-status', plan.warning);
      schedule.value = plan.mode;
      if (plan.mode === 'once') $('nic-once').value = plan.next ? plan.at : '';
      else $('nic-time').value = plan.at || '00:00';
      if (plan.mode === 'monthly') $('nic-monthday').value = plan.day;
      if (plan.mode === 'weekly') $('nic-weekday').value = plan.day;
      nicFields();
      fields.disabled = $('nic-save').disabled = false;
      schedule.focus();
    } catch (e) {
      if (read === nicRead) setT('nic-clock', e.message);
    }
  }
  schedule.onchange = nicFields;
  $('nic-close').onclick = () => nicDialog.close();
  nicDialog.oncancel = e => { if (savingPlan) e.preventDefault(); };
  nicForm.onsubmit = async e => {
    e.preventDefault();
    if (!plan || savingPlan || !nicDialog.open) return;
    const mode = schedule.value, payload = {action:'save', mode, revision:plan.revision};
    if (mode !== 'boot') payload.at = $(mode === 'once' ? 'nic-once' : 'nic-time').value;
    if (mode === 'weekly' || mode === 'monthly') payload.day = Number($(mode === 'weekly' ? 'nic-weekday' : 'nic-monthday').value);
    if (mode === 'boot' && plan.mode !== 'boot' && !confirm('恢复自开机统计？当前周期的统计起点和重算计划将被移除。')) return;
    savingPlan = fields.disabled = $('nic-save').disabled = $('nic-close').disabled = true;
    setT('nic-status', '正在保存…');
    try {
      const result = await adminRequest('nic/settings', payload);
      ++nicVersion; // Ignore older /status responses still in flight.
      renderNic(result);
      nicDialog.close();
      showToast(result.nicPeriod.next ? '下次重算：' + result.nicPeriod.next : '已恢复自开机统计');
    } catch (e) {
      setT('nic-status', e.message);
    } finally {
      savingPlan = fields.disabled = $('nic-save').disabled = $('nic-close').disabled = false;
    }
  };

  function render(data, version) {
    const before = serverDate;
    if (data.clock?.now) {
      renderServerClock(data.clock);
      serverDate = datePart(data.clock.now);
    }
    setGauge('g-cpu', data.cpu);
    setT('g-cpu-sub', data.cpuNum ? data.cpuNum + ' 核处理器' : '—');
    for (const key of ['mem','disk','swap']) {
      const {used, total, percent} = data[key] || {};
      const available = valid(used) && valid(total) && total > 0;
      setGauge('g-' + key, valid(percent) ? percent : available ? used / total * 100 : null);
      setT('g-' + key + '-sub', available ? `${fmtB(used)} / ${fmtB(total)}` : key === 'swap' && total === 0 ? '未启用' : '—');
    }
    $('disk-alert').hidden = !data.disk_warning;
    $('disk-alert').querySelector('span').textContent = data.disk_warning || '';
    const uptime = data.uptime;
    const days = Math.floor(uptime / 86400), hours = Math.floor(uptime % 86400 / 3600);
    setT('sv-uptime', valid(uptime) ? `${days ? days + ' 天 ' : ''}${hours ? hours + ' 小时 ' : ''}${Math.floor(uptime % 3600 / 60)} 分` : '—');
    setT('sv-load', (data.loads || []).map(n => Number(n).toFixed(2)).join(' / ') || '—');
    const {up, down} = data.totTraffic || {};
    const total = valid(up) && valid(down) ? fmtB(up + down) : '—';
    setT('sv-total', total); setT('ov-total', total);
    setT('sv-tot-up', bytes(up)); setT('ov-upload', bytes(up));
    setT('sv-tot-down', bytes(down)); setT('ov-download', bytes(down));
    if (version === nicVersion) renderNic(data);
    services(data);
    connectionStats(data);
    if (serverDate !== before && !$('sys-status').hidden) reminders();
  }

  async function request() {
    const controller = new AbortController();
    const version = nicVersion;
    const timeout = setTimeout(() => controller.abort(), 15000);
    let error = '';
    try {
      const response = await fetch(APIBASE + 'status', {method:'POST', signal:controller.signal});
      if (response.redirected) error = '登录已过期，请刷新页面';
      else {
        if (!response.ok) throw Error('status');
        const data = await response.json();
        if (!data || !data.services) throw Error('status');
        render(data, version);
      }
    } catch (_) {
      error = '服务器状态更新失败，当前数据可能已过期，将自动重试。';
    } finally {
      clearTimeout(timeout);
    }
    if (error) {
      setT('ov-health', '状态未知');
      $('ov-health').dataset.state = 'unknown';
    }
    for (const box of document.querySelectorAll('.ov-error')) {
      box.hidden = !error;
      box.textContent = error;
    }
  }

  function meter(value) {
    const bar = element('span', undefined, 'ov-progress');
    bar.setAttribute('aria-hidden', 'true');
    const fill = element('i');
    fill.style.width = Math.max(0, Math.min(100, value)) + '%';
    bar.append(fill);
    return bar;
  }

  function reminders() {
    // Compare server calendar dates only; never interpret expiration in the
    // browser's time zone. The server remains authoritative for expired state.
    const today = Date.parse(serverDate || datePart($('sys-status').dataset.now));
    const items = [];
    const panel = $('admin-panel');
    const rows = $('limitToggle')?.checked && panel ? panel.querySelectorAll('tr[data-tenant]') : [];
    for (const row of rows) {
      const source = row.querySelector('button[data-id][data-gb]');
      if (!source) continue;
      const {name, id, used, gb, expiry, expired} = source.dataset;
      const due = datePart(expiry);
      const days = (Date.parse(due) - today) / 86400000;
      const level = row.dataset.level;
      const pct = gb > 0 ? used * 100 / gb : 0;
      const notes = [];
      if (expiry === '时间异常') notes.push('时间异常');
      else if (expired === '1' || level === 'expired') notes.push('已到期');
      else if (days >= 0 && days <= 7) notes.push(days ? `${days} 天后到期` : '今日到期');
      if (level === 'full' || pct >= 100) notes.push('流量已耗尽');
      else if (level === 'high' || pct >= 90) notes.push('流量将尽');
      else if (level === 'warn' || pct >= 80) notes.push('用量较高');
      if (!notes.length) continue;
      const urgent = expired === '1' || level === 'full' || pct >= 100 || expiry === '时间异常';
      items.push({name, id, source, urgent, days:days >= 0 ? days : Infinity, pct, expiry, notes,
        usage:row.querySelector('.tenant-total')?.textContent.replace(/^已用\s*/, '') || '—'});
    }
    items.sort((a,b) => b.urgent - a.urgent || a.days - b.days || b.pct - a.pct);
    setT('ov-alert-count', items.length);
    $('ov-alert-head').hidden = !items.length;
    $('ov-no-alerts').hidden = !!items.length;
    const box = $('ov-alerts');
    // The quota dialog reads the live source dataset at click time. Avoid
    // replacing focused buttons on timer ticks when the display is unchanged.
    const signature = JSON.stringify(items.map(({source,...values}) => values));
    if (box._rendered === signature) return;
    box._rendered = signature;
    const active = box.contains(document.activeElement) ? document.activeElement : null;
    const nodes = items.map(item => {
      const row = element('div', undefined, 'ov-alert');
      const name = element('div', undefined, 'ov-row');
      const initial = element('span', Array.from(item.name)[0] || '·', 'ov-tile');
      initial.setAttribute('aria-hidden', 'true');
      name.append(initial, element('b', item.name));
      const usage = element('div', undefined, 'ov-row');
      usage.append(element('span', item.usage), meter(item.pct));
      const tags = element('div', undefined, 'ov-flags');
      for (const note of item.notes) tags.append(element('span', note));
      const edit = element('button', '调整配额', 'ov-link');
      edit.type = 'button';
      edit.dataset.ovTenant = item.id;
      edit.setAttribute('aria-label', '调整配额 · ' + item.name);
      edit.onclick = () => openQuotaModal(item.source.dataset);
      row.dataset.level = item.urgent ? 'urgent' : item.pct >= 80 ? 'warn' : 'normal';
      const date = element('span', datePart(item.expiry) || item.expiry, 'ov-date');
      date.title = item.expiry;
      row.append(name, usage, date, tags, edit);
      return row;
    });
    box.replaceChildren(...nodes);
    if (active) Array.from(box.querySelectorAll('button')).find(b => b.dataset.ovTenant === active.dataset.ovTenant)?.focus({preventScroll:true});
  }

  function ranking() {
    const cells = Array.from(document.querySelectorAll('#clients-panel [data-meter="user"]'));
    const top = cells.filter(c => valid(Number(c.dataset.bytes))).sort((a,b) => b.dataset.bytes - a.dataset.bytes).slice(0,10);
    $('ov-no-ranks').hidden = !!top.length;
    $('ov-rank-head').hidden = !top.length;
    $('ov-ranks').replaceChildren(...top.map((cell, i) => {
      const row = element('div', undefined, 'ov-rank');
      const name = element('div', undefined, 'ov-row');
      name.append(element('span', i + 1, 'ov-tile'), element('b', cell.dataset.key));
      const total = element('div', undefined, 'ov-row');
      total.append(element('b', cell.querySelector('.traffic-total').textContent), meter(cell.dataset.bytes * 100 / (Number(top[0].dataset.bytes) || 1)));
      row.append(name, element('span', cell.querySelector('.traffic-up').textContent),
        element('span', cell.querySelector('.traffic-down').textContent), total);
      return row;
    }));
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && !$('traffic-settings-panel').hidden) scheduleSizeRefresh(1000);
  });

  // Delegation keeps settings and menus functional after updatePanel().
  function validateIntervals(form) {
    const sample = form.elements.sample_interval, billing = form.elements.interval;
    billing.setCustomValidity(billing.valueAsNumber < sample.valueAsNumber ? '计费间隔不能小于实时流量采集间隔。' : '');
  }
  document.addEventListener('input', e => {
    if (e.target.form?.id === 'billingForm') validateIntervals(e.target.form);
  });
  document.addEventListener('submit', e => {
    if (e.target.id === 'billingForm') {
      validateIntervals(e.target);
      if (!e.target.reportValidity()) e.preventDefault();
      return;
    }
    if (e.target.id !== 'speed-settings') return;
    e.preventDefault();
    speedSettings('save');
  }, true); // Validate before the generic async-form handler sends FormData.
  document.addEventListener('click', e => {
    if (e.target.closest('#nic-open')) openNic();
    if (e.target.id === 'speed-clear') speedSettings('clear');
    if (e.target.id === 'speed-retry') speedSettings('get');
    for (const menu of document.querySelectorAll('.ov-menu[open]')) {
      if (!menu.querySelector('summary').contains(e.target)) menu.open = false;
    }
  });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    const menu = document.querySelector('.ov-menu[open]');
    if (menu) { menu.open = false; menu.querySelector('summary').focus(); }
  });

  return {
    poll() {
      if (!monitoring()) return;
      if (!pending) pending = request().finally(() => { pending = null; });
      return pending;
    },
    refresh() {
      syncSpeed();
      if (!$('sys-status').hidden) reminders();
      if (!$('billing-panel').hidden) ranking();
      if (!$('traffic-settings-panel').hidden) {
        if (!$('speed-settings').dataset.loaded) speedSettings('get');
        else scheduleSizeRefresh(1000);
      }
    }
  };
})();

function pollStatus() { return overview.poll(); }
function refreshOverview() { overview.refresh(); }
