// The page body is replaced after form submissions. Look up current elements
// on each render; retain only the short, in-memory history across updates.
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
  const history = [], connections = [];
  let pending, serverDate, sawActiveXray = false;
  const valid = value => Number.isFinite(value) && value >= 0;
  const bytes = value => valid(value) ? fmtB(value) : '—';
  const datePart = text => /^\d{4}-\d\d-\d\d/.test(text) ? text.slice(0, 10) : '';

  function connectionStats(data) {
    const count = valid(data.tcpCount) && valid(data.udpCount) ? data.tcpCount + data.udpCount : null;
    setT('ov-connections', count ?? '—');
    setT('sv-tcp', data.tcpCount ?? '—');
    setT('sv-udp', data.udpCount ?? '—');
    connections.push(count);
    if (connections.length > 15) connections.shift();
    const counts = connections.filter(valid);
    const peak = Math.max(1, ...counts);
    $('ov-bars').replaceChildren(...counts.map(n => {
      const bar = document.createElement('i');
      bar.style.height = n / peak * 100 + '%';
      return bar;
    }));
  }

  // Keep one request in flight for both dashboard routes. The slower /status
  // response must never overwrite these values or insert extra data points.
  const monitoring = () => !document.hidden && (!$('sys-status').hidden || !$('billing-panel').hidden);
  let timer, inFlight, lastSample, current, caption = '等待采样';

  function showSpeed() {
    for (const prefix of ['sv', 'ov-bill']) {
      setT(prefix + '-net-up', current ? fmtB(current.up) + '/s' : '—');
      setT(prefix + '-net-down', current ? fmtB(current.down) + '/s' : '—');
    }
    for (const card of document.querySelectorAll('.ov-trend')) {
      if (card.closest('.ov-page').hidden) continue;
      card.querySelector('.ov-cadence').textContent = caption;
      drawChart(card);
    }
  }

  function acceptSpeed(data, started) {
    const {sample_ms:sample, age_ms:age, netIO} = data;
    const received = performance.now();
    if (!data.ok || !valid(sample) || !valid(age) || received - started + age > 2000) throw Error();
    if (sample === lastSample) {
      // Do not extend a cached reading's lifetime or draw the same point twice.
      if (current && received - current.at > 2000) throw Error();
      return;
    }
    const delta = sample - lastSample;
    lastSample = sample;
    if (delta < 0 || !valid(netIO?.up) || !valid(netIO?.down)) {
      current = null;
      caption = '等待采样';
      return;
    }
    // Measure spacing on the server's monotonic clock, not by browser ticks.
    // Anchor each new segment locally; a cached sample predates its receipt.
    const join = !!current && delta <= 1800 && received - current.at <= 2500;
    const at = join ? Math.min(current.at + delta, received - age) : received - age;
    current = {at, up:netIO.up, down:netIO.down, join};
    caption = '网卡 · 约 1 秒';
    history.push(current);
    while (history.length > 380 || history[0].at < received - 300000) history.shift();
  }

  async function pollSpeed() {
    if (!monitoring() || inFlight) return;
    const started = performance.now();
    const controller = inFlight = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 1900);
    try {
      const response = await fetch(APIBASE + 'status/speed', {
        method:'POST', headers:adminHeaders, signal:controller.signal, cache:'no-store'
      });
      if (!response.ok || response.redirected) throw Error();
      const data = await response.json();
      if (controller === inFlight && monitoring()) acceptSpeed(data, started);
    } catch (_) {
      if (controller === inFlight) {
        current = null;
        caption = '采样中断';
      }
    } finally {
      clearTimeout(timeout);
      if (controller === inFlight) {
        inFlight = null;
        if (monitoring()) showSpeed();
      }
    }
  }

  function stopSpeed() {
    clearInterval(timer);
    inFlight?.abort();
    timer = inFlight = current = null;
    caption = '等待采样';
  }

  function syncSpeed() {
    if (!monitoring()) return stopSpeed();
    showSpeed();
    if (!timer) {
      timer = setInterval(pollSpeed, 1000);
      pollSpeed();
    }
  }
  document.addEventListener('visibilitychange', syncSpeed);
  window.addEventListener('pagehide', stopSpeed);
  window.addEventListener('pageshow', syncSpeed);

  function drawChart(card) {
    const chart = card.querySelector('.ov-chart');
    const minutes = Number(card.querySelector('.ov-range').value);
    const span = minutes * 60000;
    const end = performance.now();
    const points = history.filter(p => end - p.at <= span);
    const peak = Math.max(0, ...points.map(p => Math.max(p.up, p.down)));
    const power = Math.min(4, Math.floor(Math.log(Math.max(peak, 1)) / Math.log(1024)));
    const unit = ['B','KB','MB','GB','TB'][power] + '/s';
    const step = Math.max(.1, Math.ceil(peak / 1024 ** power * 2.5) / 10);
    const ceiling = step * 4 * 1024 ** power;
    const ticks = Array.from({length:5}, (_, i) => +(step * (4 - i)).toFixed(1));
    const labels = [minutes + ' 分钟前', '现在'];
    for (const [axis, values] of [['.ov-y', ticks], ['.ov-x', labels]]) {
      chart.querySelector(axis).replaceChildren(...values.map(value => element('span', value)));
    }
    chart.querySelector('.ov-y').firstChild.append(' ' + unit);
    // Don't join samples across hidden tabs, failed requests or other pauses.
    const segments = [];
    points.forEach((p, i) => {
      if (!i || !p.join) segments.push([]);
      segments[segments.length - 1].push(p);
    });
    const x = p => (640 * (1 - (end - p.at) / span)).toFixed(1);
    for (const [i, key] of ['down', 'up'].entries()) {
      const lines = [], fills = [];
      for (const segment of segments) {
        const line = 'M' + segment.map(p => x(p) + ' ' + (160 * (1 - p[key] / ceiling)).toFixed(1)).join('L');
        lines.push(line + (segment.length === 1 ? 'h.1' : ''));
        fills.push(line + `L${x(segment[segment.length - 1])} 160L${x(segment[0])} 160Z`);
      }
      chart.querySelectorAll('.ov-stroke')[i].setAttribute('d', lines.join(''));
      chart.querySelectorAll('.ov-fill')[i].setAttribute('d', fills.join(''));
    }
    const blank = chart.querySelector('.ov-empty');
    blank.hidden = segments.some(segment => segment.length > 1);
    chart.setAttribute('aria-label', blank.hidden ? `近 ${minutes} 分钟，当前会话 ${points.length} 次采样，网卡峰值 ${fmtB(peak)}/s` : '等待连续网卡采样');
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

  function render(data) {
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
    setT('sv-nic-up', bytes(data.netTraffic?.sent)); setT('sv-nic-down', bytes(data.netTraffic?.recv));
    services(data);
    connectionStats(data);
    if (serverDate !== before && !$('sys-status').hidden) reminders();
  }

  async function request() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    let error = '';
    try {
      const response = await fetch(APIBASE + 'status', {method:'POST', signal:controller.signal});
      if (response.redirected) error = '登录已过期，请刷新页面';
      else {
        if (!response.ok) throw Error('status');
        const data = await response.json();
        if (!data || !data.services) throw Error('status');
        render(data);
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

  // Delegation keeps menus and time ranges functional after updatePanel().
  document.addEventListener('change', e => {
    if (e.target.matches('.ov-range')) drawChart(e.target.closest('.ov-trend'));
  });
  document.addEventListener('click', e => {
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
    }
  };
})();

function pollStatus() { return overview.poll(); }
function refreshOverview() { overview.refresh(); }
