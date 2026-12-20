function rndSite(){ return SITES[Math.floor(Math.random()*SITES.length)]; }
function showToast(msg, ok){
  if(!window._toastEl){ window._toastEl = document.createElement('div'); window._toastEl.id = 'async-toast'; document.body.appendChild(window._toastEl); }
  window._toastEl.textContent = msg;
  window._toastEl.classList.add('show');
  if(ok === false){ window._toastEl.classList.add('err'); } else { window._toastEl.classList.remove('err'); }
  if(window._toastTimer) clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(function(){ if(window._toastEl) window._toastEl.classList.remove('show'); }, 2500);
}
async function copyText(txt,msg){
  try {
    await navigator.clipboard.writeText(txt);
  } catch (_) {
    const ta = document.createElement('textarea');
    ta.value = txt; ta.style.position = 'fixed'; ta.style.top = '-1000px';
    document.body.appendChild(ta); ta.select();
    let copied = false;
    try { copied = document.execCommand('copy'); } catch (_) {}
    ta.remove();
    if (!copied) { window.prompt('浏览器不允许自动复制，请手动复制：', txt); return; }
  }
  showToast(msg || '已复制');
}
function openSubscription(button){
  subscriptionDialog(button, '我的节点', async fields => {
    const response = await fetch(P + '/subscription', {
      method:'POST', headers:{'X-Limit-Panel':'1','Content-Type':'application/json'},
      body:JSON.stringify(fields)
    });
    if (response.redirected) throw Error('请刷新并重新登录');
    const data = await response.json();
    if (!response.ok || !data.ok) throw Error(data.msg || '请刷新后重试');
    return data;
  }, msg => showToast(msg, false));
}
function showQR(text, title){
  document.getElementById('qrTitle').textContent = title || '节点二维码';
  document.getElementById('qrLink').textContent = text || '';
  var box = document.getElementById('qrBox');
  box.innerHTML = '';
  try {
    var qr = qrcode(0, 'L');
    qr.addData(text || '');
    qr.make();
    box.innerHTML = qr.createSvgTag({ cellSize: 5, margin: 2 });
  } catch (e) { box.innerHTML = '<div class="empty-state">生成二维码失败</div>'; }
  openModal('qrModal');
}
async function copyYaml(kind, key){
  try {
    var r = await fetch(P + '/yaml/' + kind + '/' + key);
    if(!r.ok){ showToast('读取失败', false); return; }
    await copyText(await r.text(), '已复制YAML');
  } catch(e){ showToast('读取失败', false); }
}
const account = document.querySelector('.tenant-account');
function closeAccount(e) {
  if (account.open && !account.contains(e.target)) account.open = false;
}
document.addEventListener('pointerdown', closeAccount);
document.addEventListener('focusin', closeAccount);
function toggleTools(button) {
  const controls = document.getElementById(button.getAttribute('aria-controls'));
  controls.hidden = !controls.hidden;
  button.setAttribute('aria-expanded', String(!controls.hidden));
}
let previousFocus;
function openModal(id) {
  previousFocus = document.activeElement;
  const dialog = document.getElementById(id);
  dialog.classList.add('open');
  dialog.querySelector('input,button').focus();
}
function closeModal(id) {
  const dialog = document.getElementById(id);
  if (dialog.querySelector('form[data-busy]')) return;
  dialog.classList.remove('open');
  previousFocus?.focus();
}
document.addEventListener('keydown', e => {
  const dialog = e.target.closest('.modal-backdrop.open');
  if (dialog) {
    if (dialog.id === 'subscription-modal') return; // Shared dialog handles its own keyboard events.
    if (e.key === 'Escape') closeModal(dialog.id);
    if (e.key === 'Tab') {
      const buttons = dialog.querySelectorAll('input:enabled,button:enabled');
      const first = buttons[0], last = buttons[buttons.length - 1];
      if (e.shiftKey && e.target === first) { e.preventDefault(); last.focus(); }
      if (!e.shiftKey && e.target === last) { e.preventDefault(); first.focus(); }
    }
    return;
  }
  if (e.key !== 'Escape') return;
  if (account.open) {
    account.open = false;
    account.querySelector('summary').focus();
  }
  const expanded = e.target.closest('.node-card')?.querySelector('.node-more[aria-expanded=true]');
  if (expanded) { toggleTools(expanded); expanded.focus(); }
});
function openAdd(id){
  const form=document.getElementById(id).querySelector('form');
  form.reset();
  const port=form.elements.port;
  const lo=Number(port.dataset.lo),hi=Number(port.dataset.hi);
  port.value=lo+Math.floor(Math.random()*(hi-lo+1));
  port.setCustomValidity('');
  port.oninput=()=>port.setCustomValidity(port.valueAsNumber>21999 && port.valueAsNumber<30000 ? '请使用 21000–21999 或 30000–30999' : '');
  if(form.elements.sni) form.elements.sni.value=rndSite();
  openModal(id);
}
function genSecret(){
  var v = (window.crypto && crypto.randomUUID) ? crypto.randomUUID()
    : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(cc){ var r=Math.random()*16|0; return (cc==='x'?r:(r&0x3|0x8)).toString(16); });
  document.getElementById('ss-pass').value = v;
}
function openSetSecret(kind,key,val){
  document.getElementById('ssTitle').textContent = (kind==='vless' ? '修改节点 UUID' : '修改节点密码');
  document.getElementById('ssHint').textContent = (kind==='vless' ? 'UUID 格式；点「生成」随机生成。' : '点「生成」随机生成密码。');
  document.getElementById('ss-pass').value = val || '';
  document.getElementById('ssForm').setAttribute('action', P + '/setsecret/' + kind + '/' + key);
  openModal('secretModal');
}
async function postToggle(button,url){
  if(button.disabled) return;
  button.disabled=true;
  try {
    const bytes=crypto.getRandomValues(new Uint8Array(16));
    const id=Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('');
    const r=await fetch(url,{method:'POST',headers:{'X-Limit-Panel':'1'},body:new URLSearchParams({enabled:button.dataset.enabled==='1'?'0':'1',request_id:id})});
    const d=await r.json();
    if(!r.ok || !d.ok) throw Error(d.msg || '操作失败');
    const row=button.closest('[data-node]'), tag=row.querySelector('.status-run,.status-pause');
    row.classList.toggle('paused',!d.enabled);
    tag.className='tag '+(d.enabled?'status-run':'status-pause');
    tag.textContent=d.enabled?'运行中':'已暂停';
    button.dataset.enabled=d.enabled?'1':'0';
    button.className=d.enabled?'btn-sm-warn':'btn-sm-resume';
    button.textContent=d.enabled?'暂停':'恢复';
    showToast(d.msg); pollTraffic(); restartSpeed();
  } catch(e){showToast(e.message || '请刷新核对状态',false)}
  finally {button.disabled=false}
}
// Keep the server's formatted amount intact for copying, but give the unit less visual weight.
function showBalance(value) {
  const amount = document.getElementById('q-left');
  const parts = /^(\d+(?:\.\d+)?)([A-Z]+)$/.exec(value);
  if (!parts) { amount.textContent = value; return; }
  const unit = document.createElement('small');
  unit.textContent = parts[2];
  amount.replaceChildren(parts[1], unit);
}
let trafficTimer, trafficRequest;
function scheduleTraffic(){
  clearTimeout(trafficTimer);
  // Keep quota and expiry changes visible even on slower meters.
  if(!document.hidden) trafficTimer=setTimeout(pollTraffic,Math.min(5,trafficInterval)*1000);
}
async function pollTraffic(){
  clearTimeout(trafficTimer);
  if(trafficRequest) trafficRequest.abort();
  if(document.hidden) return;
  const controller=trafficRequest=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),8000);
  try {
    const r=await fetch(P + '/traffic',{cache:'no-store',signal:controller.signal});
    if(!r.ok) throw Error();
    const d=await r.json();
    const panel=document.getElementById('quota-panel');
    if(trafficRequest!==controller || !panel) return;
    if(!d.rows) throw Error();
    if(Number.isInteger(d.interval) && d.interval>0) trafficInterval=d.interval;
    // Re-render actions on a hold or when another session adds the first node
    // or deletes the last. Don't discard a form being edited in this tab.
    const empty = Object.values(d.rows).every(rows => !Object.keys(rows).length);
    if ((typeof d.blocked==='boolean' && d.blocked !== (panel.dataset.blocked==='1')) ||
        (empty !== !!document.getElementById('node-guide') && !document.querySelector('.modal-backdrop.open, form[data-busy]'))) {
      location.reload(); return;
    }
    for(const [kind,rows] of Object.entries(d.rows)){
      for(const row of document.querySelectorAll('#'+kind+'-panel [data-node]')){
        const used=rows[row.dataset.node];
        if(typeof used==='string') row.querySelector('.traffic-used').textContent=used;
      }
    }
    panel.dataset.level=d.level;
    const showReset=!!d.next_reset && d.next_quota_gb != null;
    document.getElementById('q-renewal').hidden=!showReset;
    panel.querySelector('.tenant-gauge').hidden=d.quota_h==='不限';
    const fields={used:d.used_h,total:d.quota_h,
      state:d.status==='正常'?'使用中':d.status,percent:d.quota_h==='不限'?'':'已用 '+d.pct+'%',
      expiry:d.expiry_note,term:d.remaining_term,warning:d.warning,
      'reset-time':showReset ? '下次重置：'+d.next_reset+'（'+d.zone+'）' : '',
      refill:showReset ? '重置后流量：'+d.next_quota_gb+' GB' : ''};
    for(const [key,value] of Object.entries(fields))document.getElementById('q-'+key).textContent=value;
    showBalance(d.remaining_h);
    document.getElementById('q-fill').style.width=d.pct+'%';
  } catch(e) {
    // Keep the last known quota until the next successful poll.
  } finally {
    clearTimeout(timeout);
    if(trafficRequest===controller){trafficRequest=null; scheduleTraffic()}
  }
}
document.addEventListener('visibilitychange',pollTraffic);
window.addEventListener('pageshow',e=>{if(e.persisted) pollTraffic()});
showBalance(document.getElementById('q-left').textContent);
scheduleTraffic();

// Speed is a separate, read-only stream. Never derive it from rounded quota totals.
const restartSpeed = (() => {
  const byId = id => document.getElementById(id);
  const valid = n => Number.isFinite(n) && n >= 0;
  const units = ['B/s','KB/s','MB/s','GB/s','TB/s'];
  const unit = n => Math.min(units.length - 1, Math.floor(Math.log2(Math.max(1,n)) / 10));
  const points = [];
  let minutes = 1, lastSample = null, received, gap = true;
  let request, timer, staleTimer;

  function rate(n) {
    if (!valid(n)) return '—';
    const power = unit(n);
    if (n > 0 && n < .01) return '< 0.01 B/s';
    return (n / 1024 ** power).toFixed(power || n % 1 ? 2 : 0) + ' ' + units[power];
  }

  function display(state, label, data) {
    byId('speed-panel').dataset.state = state;
    const status = byId('speed-status');
    if (status.textContent !== label) status.textContent = label;
    byId('speed-up').textContent = rate(data?.up);
    byId('speed-down').textContent = rate(data?.down);
    for (const kind of ['vless','hy2']) {
      for (const node of document.querySelectorAll('#'+kind+'-panel [data-node]')) {
        const row = node.classList.contains('paused') ? null : data?.rows?.[kind]?.[node.dataset.node];
        node.querySelector('.speed-up').textContent = rate(row?.up);
        node.querySelector('.speed-down').textContent = rate(row?.down);
      }
    }
  }

  function draw() {
    // The server's monotonic seconds, not polling intervals, determine x spacing.
    const end = lastSample === null ? 0 : lastSample + (performance.now() - received) / 1000;
    const span = minutes * 60;
    const visible = points.filter(p => p.sample >= end - span);
    const peak = Math.max(1, ...visible.map(p => Math.max(p.up,p.down)));
    const power = unit(peak), scale = 1024 ** power;
    const top = Math.ceil(peak / scale * 2) / 2;
    const ticks = document.querySelectorAll('.speed-axis span');
    ticks[0].textContent = top + ' ' + units[power];
    ticks[1].textContent = top / 2;
    ticks[2].textContent = '0';
    byId('speed-since').textContent = minutes + ' 分钟前';
    for (const dir of ['up','down']) {
      let d = '', connect = false;
      for (const p of visible) {
        if (p[dir] === null) { connect = false; continue; }
        const x = 600 * (1 - (end - p.sample) / span);
        const y = 100 * (1 - p[dir] / scale / top);
        const xy = x.toFixed(2) + ' ' + y.toFixed(2);
        // A zero-length, round-capped subpath shows an isolated sample as a dot.
        d += connect && !p.gap ? 'L' + xy : 'M' + xy + 'h0';
        connect = true;
      }
      byId('speed-line-' + dir).setAttribute('d', d);
    }
  }

  function missing(label) {
    clearTimeout(staleTimer);
    gap = true;
    display(label ? 'error' : 'waiting', label || '等待采样');
    draw();
  }

  function accept(data, started) {
    const sample = data?.sample;
    if (!valid(sample)) { missing(lastSample === null ? '' : '暂无数据'); return; }
    const age = (valid(data.age) ? data.age * 1000 : 0) + performance.now() - started;
    if (age >= 3000) { missing('更新中断'); return; }
    // A cache hit must not extend freshness, duplicate a point or restore stale values.
    if (sample === lastSample) { draw(); return; }
    if (lastSample !== null && sample < lastSample) points.length = 0; // Server clock restarted.
    const up = valid(data.up) ? data.up : null, down = valid(data.down) ? data.down : null;
    points.push({sample, up, down, gap:gap || sample - lastSample > 2.5});
    while (points.length > 360 || points[0].sample < sample - 300) points.shift();
    lastSample = sample;
    received = performance.now() - age;
    gap = false;
    clearTimeout(staleTimer);
    staleTimer = setTimeout(() => missing('更新中断'), Math.max(0,3000-age));
    if (up === null || down === null) display('waiting', '暂无完整数据', data);
    else display('live', '实时更新', data);
    draw();
  }

  async function poll() {
    timer = null;
    if (document.hidden || request) return;
    const controller = request = new AbortController();
    const start = performance.now();
    const timeout = setTimeout(() => controller.abort(), 2500);
    try {
      const r = await fetch(P + '/speed', {cache:'no-store',signal:controller.signal});
      if (request !== controller) return;
      if (r.redirected || r.status === 401 || r.status === 403) {
        stop(); points.length = 0; missing('登录已失效'); return;
      }
      if (!r.ok) throw Error();
      const data = await r.json();
      if (request === controller && !document.hidden) accept(data, start);
    } catch (_) {
      if (request === controller && !document.hidden) missing('更新中断');
    } finally {
      clearTimeout(timeout);
      if (request === controller) {
        request = null;
        if (!document.hidden) timer = setTimeout(poll, Math.max(200, 1000 - (performance.now() - start)));
      }
    }
  }

  function stop() {
    clearTimeout(timer);
    clearTimeout(staleTimer);
    request?.abort();
    request = timer = null;
    gap = true;
  }

  function resume() {
    if (document.hidden || request || timer || !byId('speed-panel')) return;
    if (!document.querySelector('.node-card:not(.paused)')) {
      display('off', '已暂停'); return;
    }
    missing();
    poll();
  }

  document.addEventListener('change', e => {
    if (e.target.id !== 'speed-range') return;
    minutes = Number(e.target.value);
    draw();
  });
  document.addEventListener('visibilitychange', () => document.hidden ? stop() : resume());
  window.addEventListener('pagehide', stop);
  window.addEventListener('pageshow', e => { if (e.persisted) resume(); });
  return () => {
    // Node changes can replace the entire main element while a request is in flight.
    stop();
    points.length = 0;
    lastSample = null;
    if (!byId('speed-range')) return;
    byId('speed-range').value = minutes;
    resume();
  };
})();
restartSpeed();
const notice = document.getElementById('op-result');
if (notice.textContent) showToast(notice.textContent, notice.dataset.ok === '1');
document.addEventListener('submit',async function(e){
  var f=e.target;
  if(!f.matches('form[method="post"]')) return;
  e.preventDefault();
  if(f.dataset.busy || (f.dataset.confirm && !confirm(f.dataset.confirm))) return;
  f.dataset.busy='1';
  const submit=f.querySelector('[type=submit]');
  if(submit) submit.disabled=true;
  try {
    const r=await fetch(f.action,{method:'POST',headers:{'X-Limit-Panel':'1'},body:new FormData(f)});
    if(r.status===403){ location.reload(); return; }
    if(!r.ok){const d=await r.json(); throw Error(d.msg || '操作失败')}
    const dom=new DOMParser().parseFromString(await r.text(),'text/html');
    const result=dom.querySelector('#op-result');
    if(!result) throw Error('请刷新并重新登录');
    if(result.dataset.ok!=='1') throw Error(result.textContent);
    // Grants can change between requests; a deleted node may remove its whole panel.
    document.getElementById('tenant-content').replaceWith(dom.getElementById('tenant-content'));
    showBalance(document.getElementById('q-left').textContent);
    const modal=f.closest('.modal-backdrop'); if(modal) modal.classList.remove('open');
    showToast(result.textContent); pollTraffic(); restartSpeed();
  } catch(err){showToast(err.message || '请刷新核对状态',false)}
  finally{delete f.dataset.busy;if(submit)submit.disabled=false}
},true);
