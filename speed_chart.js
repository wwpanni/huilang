// One server timeline per page. Live deltas own the clock, cursor and latest
// readings; range requests only replace the displayed historical samples.
const SpeedChart = (() => {
  const units = ['B/s','KB/s','MB/s','GB/s','TB/s'];
  const valid = n => Number.isFinite(n) && n >= 0;
  const power = n => Math.min(units.length - 1, Math.floor(Math.log2(Math.max(1,n)) / 10));
  const clamp = (x, lo, hi) => Math.max(lo, Math.min(x, hi));
  const views = new WeakMap();
  const usable = p => p && valid(p.up) && valid(p.down);
  const node = (tag, name, parent) => {
    const el = document.createElement(tag);
    el.className = name;
    parent.append(el);
    return el;
  };
  function rate(n) {
    if (!valid(n)) return '—';
    if (n > 0 && n < .01) return '< 0.01 B/s';
    const i = power(n);
    return (n / 1024 ** i).toFixed(i || n % 1 ? 2 : 0) + ' ' + units[i];
  }
  function duration(seconds) {
    if (seconds % 86400 === 0) return seconds / 86400 + ' 天';
    if (seconds >= 3600) return +(seconds / 3600).toFixed(1) + ' 小时';
    if (seconds >= 60) return +(seconds / 60).toFixed(1) + ' 分钟';
    return seconds + ' 秒';
  }
  const DEFAULT_SPAN = 1800 * 1000;
  function serverClock(zone) {
    const options = {timeZone:zone, month:'2-digit', day:'2-digit', hour:'2-digit',
      minute:'2-digit', second:'2-digit', hourCycle:'h23'};
    try { return new Intl.DateTimeFormat('sv-SE', options); }
    catch (_) { return new Intl.DateTimeFormat('sv-SE', {...options,timeZone:'UTC'}); }
  }
  function ticks(axis, {clock, start, end, span}) {
    if (!clock) return axis.replaceChildren();
    const date = span >= 14400000, seconds = span < 3600000;
    const count = clamp(Math.floor(axis.clientWidth / (date ? 104 : seconds ? 77 : 62)), 2, 7);
    const compact = date && axis.clientWidth < 166;
    const zone = clock.resolvedOptions().timeZone;
    if (axis.childElementCount !== count) {
      axis.replaceChildren();
      for (let i = 0; i < count; ++i) node('span','',axis);
    }
    for (let i = 0; i < count; ++i) {
      const at = i === count - 1 ? end : start + span * i / (count - 1);
      const parts = Object.fromEntries(clock.formatToParts(at).map(p => [p.type, p.value]));
      const day = parts.month + '-' + parts.day, time = parts.hour + ':' + parts.minute;
      const label = (date ? day + (compact ? '\n' : ' ') : '') + time + (seconds ? ':' + parts.second : '');
      const el = axis.children[i];
      if (el.textContent !== label) el.textContent = label;
      el.title = day + ' ' + time + ':' + parts.second + ' · ' + zone;
    }
  }

  // Map the thumb's actual travel (including its minimum touch width) to the
  // time outside the visible window. The right edge always means live.
  function historyRail(card, timeline) {
    const rail = card.querySelector('.speed-rail');
    const thumb = rail.querySelector('.speed-thumb');
    const guide = card.querySelector('.speed-guide');
    const travel = () => timeline.retention * 1000 - timeline.span;
    const position = () => timeline.live() || !travel() ? 1 :
      clamp(1 - (timeline.now() - timeline.pinned) / travel(), 0, 1);
    let drag;
    function seek(value) {
      const fraction = clamp(value, 0, 1);
      if (fraction === 1 && timeline.live()) return;
      timeline.pinned = fraction === 1 ? null : Math.round(timeline.now() - (1 - fraction) * travel());
      timeline.loadRange(160);
      timeline.redraw();
    }
    function cancel() {
      if (!drag) return;
      if (rail.hasPointerCapture(drag.id)) rail.releasePointerCapture(drag.id);
      drag = null;
      rail.classList.remove('dragging');
    }
    rail.addEventListener('pointerdown', e => {
      if (drag || !e.isPrimary || e.button !== 0 || !timeline.clock || timeline.full()) return;
      const track = rail.getBoundingClientRect(), handle = thumb.getBoundingClientRect();
      const room = track.width - handle.width;
      if (room <= 0) return;
      const onThumb = thumb.contains(e.target);
      const offset = onThumb ? e.clientX - handle.left : handle.width / 2;
      drag = {id:e.pointerId, start:e.clientX, top:e.clientY, origin:track.left + offset, room, onThumb};
      rail.setPointerCapture(e.pointerId);
      rail.classList.add('dragging');
    });
    function slide(e) {
      if (drag?.id !== e.pointerId) return;
      // Wait for a horizontal gesture before claiming a touch on the track.
      // A cancelled vertical scroll must not change the time window.
      if (!drag.moved) {
        const dx = Math.abs(e.clientX - drag.start), dy = Math.abs(e.clientY - drag.top);
        if (e.pointerType === 'touch' && dy > dx && dy > 5) return cancel();
        if (dx < 3 && (e.type !== 'pointerup' || drag.onThumb)) return;
      }
      if (drag.last === e.clientX) return;
      drag.last = e.clientX;
      drag.moved = true;
      const x = e.clientX - drag.origin;
      seek(x >= drag.room - .5 ? 1 : x <= .5 ? 0 : x / drag.room);
    }
    rail.addEventListener('pointermove', slide);
    rail.addEventListener('pointerup', e => {
      if (drag?.id !== e.pointerId) return;
      slide(e);
      cancel();
    });
    for (const type of ['pointercancel','lostpointercapture']) {
      rail.addEventListener(type, e => { if (drag?.id === e.pointerId) cancel(); });
    }
    rail.addEventListener('keydown', e => {
      if (!timeline.clock || timeline.full() || drag) return;
      const step = timeline.span / travel(), p = position();
      const keys = {Home:0, End:1, ArrowLeft:p-step/10, ArrowRight:p+step/10,
        ArrowDown:p-step/10, ArrowUp:p+step/10, PageDown:p-step, PageUp:p+step};
      if (!Number.isFinite(keys[e.key])) return;
      e.preventDefault();
      seek(keys[e.key]);
    });
    return {cancel, update(frame) {
      const disabled = !frame.clock || timeline.full();
      if (disabled) cancel();
      const percent = position() * 100;
      thumb.style.setProperty('--window', frame.span / (timeline.retention * 1000) * 100 + '%');
      thumb.style.setProperty('--position', percent + '%');
      rail.tabIndex = disabled ? -1 : 0;
      rail.setAttribute('aria-disabled', String(disabled));
      rail.setAttribute('aria-valuenow', percent.toFixed(3));
      const text = !frame.clock ? '等待采样' : timeline.full() ? '已显示全部保留时段' :
        timeline.live() ? '实时 · 最近 ' + duration(frame.span / 1000) :
        frame.clock.format(frame.start) + ' 至 ' + frame.clock.format(frame.end);
      rail.setAttribute('aria-valuetext', text);
      rail.title = text;
      const hint = (disabled ? text : '拖动滑块查看历史') + ' · 滚轮或双指缩放';
      if (guide.textContent !== hint) guide.textContent = hint;
    }};
  }

  // Position HTML markers in CSS pixels so they stay round on non-uniform SVGs.
  function inspection(scope, timeline) {
    const card = scope.closest('.ov-trend,#speed-panel');
    const tools = card.querySelector('.speed-tools');
    const range = tools.querySelector('select[data-speed="range"]');
    const custom = range.options[0];
    const reset = tools.querySelector('[data-speed=reset]');
    const rail = historyRail(card, timeline);
    const line = node('div','speed-probe',scope);
    const down = node('i','probe-down',line), up = node('i','probe-up',line);
    const tip = node('div','speed-tip',scope);
    const label = node('div','probe-time',tip);
    const values = {};
    for (const dir of ['down','up']) {
      const row = node('div','probe-value probe-' + dir,tip);
      row.append(dir === 'down' ? '下载' : '上传');
      values[dir] = node('b','',row);
    }
    tip.setAttribute('role','status');
    let frame, selected, dismiss, touch = false;
    function hide() {
      clearTimeout(dismiss);
      selected = null;
      line.hidden = tip.hidden = true;
    }
    hide();
    function show(at, point) {
      if (!frame || at < frame.start || at > frame.end) return hide();
      selected = at;
      const x = (at - frame.start) / frame.span;
      line.style.left = x * 100 + '%';
      line.hidden = tip.hidden = false;
      const ok = usable(point);
      label.textContent = ok ? point.time : '暂无数据';
      down.hidden = up.hidden = !ok;
      for (const dir of ['down','up']) {
        values[dir].parentElement.hidden = !ok;
        if (ok) values[dir].textContent = rate(point[dir]);
      }
      if (ok) {
        down.style.top = (1 - point.down / frame.ceiling) * 100 + '%';
        up.style.top = (1 - point.up / frame.ceiling) * 100 + '%';
      }
      const box = scope.getBoundingClientRect();
      const w = tip.offsetWidth, h = tip.offsetHeight;
      const px = x * box.width;
      // Narrow charts and touch pointers: put the readout above the plot.
      const above = touch || Math.max(px, box.width - px) < w + 18;
      const top = above ? (box.top > h + 16 ? -h - 10 : box.height + 10) : 4;
      const left = above ? px - w / 2 : px + w + 16 <= box.width ? px + 14 : px - w - 14;
      const bounds = card.getBoundingClientRect();
      const min = Math.max(8, bounds.left + 4) - box.left;
      const max = Math.min(document.documentElement.clientWidth - 8, bounds.right - 4) - box.left - w;
      tip.style.left = clamp(left, min, max) + 'px';
      tip.style.top = clamp(top, 8 - box.top, window.innerHeight - box.top - h - 8) + 'px';
    }
    function fraction(x) {
      const box = scope.getBoundingClientRect();
      return clamp((x - box.left) / box.width, 0, 1);
    }
    function pick(e) {
      if (!frame?.clock) return;
      clearTimeout(dismiss);
      touch = e.pointerType !== 'mouse';
      const at = frame.start + fraction(e.clientX) * frame.span;
      // Use an actual sample (including explicit nulls), never an interpolation.
      let nearest;
      for (const p of frame.points) {
        if (!nearest || Math.abs(p.at - at) < Math.abs(nearest.at - at)) nearest = p;
      }
      // In a wide view a pixel can cover many seconds of raw live readings.
      const halfPixel = frame.span / (2 * scope.clientWidth);
      if (nearest && Math.abs(nearest.at - at) <= Math.max(halfPixel, nearest.step)) show(nearest.at, nearest);
      else show(at);
    }

    const pointers = new Map();
    let pinch;
    function distance() {
      const [a, b] = pointers.values();
      return Math.max(8, Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY));
    }
    function cancel() {
      pointers.clear();
      rail.cancel();
      hide();
    }
    scope.addEventListener('pointerdown', e => {
      if (!frame?.clock || e.button !== 0 || pointers.size >= 2) return;
      pointers.set(e.pointerId, e);
      if (e.isTrusted) scope.setPointerCapture(e.pointerId);
      if (pointers.size === 1) return pick(e);
      hide();
      const [a, b] = pointers.values();
      const x = fraction((a.clientX + b.clientX) / 2);
      pinch = {x, distance:distance(), span:timeline.span, at:timeline.end() - (1 - x) * timeline.span};
    });
    scope.addEventListener('pointermove', e => {
      if (!pointers.has(e.pointerId)) {
        if (!pointers.size && e.pointerType !== 'touch') pick(e);
        return;
      }
      pointers.set(e.pointerId, e);
      if (pointers.size === 1) return pick(e);
      // Zoom around the original midpoint, not a moving drag anchor.
      timeline.move(pinch.span * pinch.distance / distance(), pinch.at, pinch.x);
    });
    scope.addEventListener('pointerup', e => {
      if (!pointers.delete(e.pointerId)) return;
      if (pointers.size) return;
      if (e.pointerType !== 'mouse') dismiss = setTimeout(hide, 3000);
    });
    scope.addEventListener('pointerleave', e => { if (e.pointerType === 'mouse' && !pointers.size) hide(); });
    scope.addEventListener('pointercancel', cancel);
    scope.addEventListener('lostpointercapture', e => { if (pointers.has(e.pointerId)) cancel(); });
    scope.addEventListener('blur', hide);
    scope.addEventListener('wheel', e => {
      if (!frame?.clock || !e.deltaY) return;
      const dy = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 300 : 1);
      if (dy > 0 && timeline.full()) return; // scroll the page at the outer limit
      e.preventDefault();
      hide();
      timeline.zoom(Math.exp(clamp(dy * .0025, -.8, .8)), fraction(e.clientX));
    }, {passive:false});
    range.addEventListener('change', () => {
      const seconds = Number(range.value);
      if (!frame?.clock || seconds < 10 || seconds > timeline.retention) return;
      cancel();
      timeline.setWindow(seconds);
    });
    reset.addEventListener('click', () => {
      if (!frame?.clock) return;
      cancel();
      timeline.reset();
    });
    scope.addEventListener('keydown', e => {
      if (e.key === 'Escape') return hide();
      const points = frame?.points;
      if (!points?.length || !['ArrowLeft','ArrowRight','Home','End'].includes(e.key)) return;
      e.preventDefault();
      clearTimeout(dismiss);
      touch = false;
      const index = points.findIndex(p => p.at === selected);
      const next = e.key === 'Home' ? 0 : e.key === 'End' || index < 0 ? points.length - 1 :
        clamp(index + (e.key === 'ArrowLeft' ? -1 : 1), 0, points.length - 1);
      show(points[next].at, points[next]);
    });
    const view = {hide, cancel, update(next) {
      if (frame?.span !== next.span) hide();
      frame = next;
      rail.update(frame);
      // Keep the selected instant, not its screen coordinate, during live ticks.
      if (selected !== null) show(selected, frame.points.find(p => p.at === selected));
      range.disabled = !frame.clock;
      if (range.dataset.retention !== String(timeline.retention)) {
        range.dataset.retention = timeline.retention;
        for (const option of range.options) {
          option.disabled = option === custom || Number(option.value) > timeline.retention;
        }
      }
      // Do not mutate an open native picker on every live poll. A wheel or
      // pinch can produce an arbitrary span, not just one of the presets.
      const seconds = frame.span / 1000;
      if (range.dataset.span !== String(seconds)) {
        range.dataset.span = seconds;
        const exact = [...range.options].some(option => Number(option.value) === seconds);
        custom.hidden = exact;
        if (!exact) custom.textContent = duration(seconds);
        range.value = exact ? String(seconds) : '';
      }
      reset.disabled = !frame.clock;
      reset.textContent = timeline.live() ? '重置' : '回到实时';
      reset.title = timeline.live() ? '重置显示时长' : '保留当前显示时长，回到最新数据';
      card.querySelector('.speed-retention').textContent = frame.clock ? '保留 ' + duration(timeline.retention) : '';
      const detail = card.querySelector('.speed-detail');
      detail.textContent = '服务器时间' + (timeline.step > 1000 ? ' · 峰值' : '');
      detail.title = timeline.zone || '';
      const notice = card.querySelector('.speed-notice');
      const message = [...new Set([timeline.warning, timeline.error, timeline.rangeWarning].filter(Boolean))].join(' ');
      if (notice.textContent !== message) notice.textContent = message;
    }};
    views.set(scope, view);
    return view;
  }
  function dismissAll(e) {
    for (const scope of document.querySelectorAll('.speed-scope')) {
      if (e.type === 'pointerdown') {
        if (!scope.contains(e.target)) views.get(scope)?.hide();
      } else views.get(scope)?.cancel();
    }
  }
  document.addEventListener('pointerdown', dismissAll);
  document.addEventListener('visibilitychange', dismissAll);
  window.addEventListener('resize', dismissAll);
  window.addEventListener('hashchange', dismissAll);

  // A tab may stay open for days. Fold older live rows into peak buckets,
  // retaining the actual readings (and breaks), not synthetic averages.
  function compact(points, step) {
    const out = [];
    let bin, up, down, gap;
    function flush() {
      const rows = new Set([up, down, gap]);
      for (const p of [...rows].filter(Boolean).sort((a,b) => a.at - b.at)) out.push({...p, step});
      up = down = gap = null;
    }
    for (const p of points) {
      const key = Math.floor(p.at / step);
      if (key !== bin) { flush(); bin = key; }
      if (!usable(p)) gap = p;
      else {
        if (!up || p.up > up.up) up = p;
        if (!down || p.down > down.down) down = p;
      }
    }
    flush();
    return out;
  }

  class Timeline {
    constructor(path, options) {
      this.path = path;
      this.options = options;
      this.clear();
    }
    cancelRange() {
      clearTimeout(this.delay);
      this.request?.abort();
      this.request = null;
      this.loading = false;
    }
    clear() {
      this.cancelRange();
      cancelAnimationFrame(this.repaint);
      this.repaint = null;
      this.view?.cancel();
      this.points = [];
      this.archive = [];
      this.archiveEnd = 0;
      this.step = 1000;
      this.liveStep = 1000;
      this.cursor = this.generation = this.clock = null;
      this.anchor = 0;
      this.retention = 86400;
      this.span = Math.min(this.retention * 1000, DEFAULT_SPAN);
      this.pinned = null;
      this.error = this.warning = this.rangeWarning = '';
    }
    url() { return this.cursor ? this.path + '?since=' + encodeURIComponent(this.cursor) : this.path; }
    live() { return this.pinned === null; }
    full() { return this.span === this.retention * 1000; }
    now() { return this.anchor + performance.now(); }
    end() {
      const now = this.now();
      return this.live() ? now : clamp(this.pinned, now - this.retention * 1000 + this.span, now);
    }
    accept(data) {
      if (!valid(data.now_ms) || !Array.isArray(data.history)) { this.clear(); return; }
      const retention = Number.isInteger(data.retention) ? data.retention : 86400;
      const zone = data.timezone || 'UTC';
      // A stream with no samples may have no cursor and send reset on every tick.
      const reset = !this.clock || this.generation !== data.generation || this.retention !== retention ||
        this.zone !== zone || (data.reset && (this.cursor || this.points.length));
      if (reset) {
        this.clear();
        this.generation = data.generation;
        this.retention = retention;
        this.span = Math.min(retention * 1000, DEFAULT_SPAN);
        this.zone = zone;
        this.clock = serverClock(zone);
      }
      this.anchor = data.now_ms - performance.now();
      this.warning = data.warning || '';
      // Use the collector cadence for both polling and gaps, independently
      // of the archive bucket size or billing interval.
      const interval = data.sample_interval;
      this.liveStep = Number.isInteger(interval) && interval >= 1 && interval <= 30 ? interval * 1000 : 1000;
      for (const [at, time, up, down] of data.history) {
        if (valid(at) && at <= data.now_ms && (!this.points.length || this.points[this.points.length - 1].at < at))
          this.points.push({at, time, up, down, step:this.liveStep});
      }
      this.cursor = data.cursor;
      // Retain the raw suffix independently: a fast pan back to the live edge
      // must not wait for a range read. Retire only rows visible in this view
      // that weren't already represented by its initial server snapshot.
      const end = this.live() ? data.now_ms : this.end();
      const oldest = end - this.span;
      while (this.points.length && (this.points.length > 360 || this.points[0].at < data.now_ms - 300000)) {
        const point = this.points.shift();
        if (point.at > this.archiveEnd && point.at >= oldest && point.at <= end) this.archive.push(point);
      }
      while (this.archive.length && this.archive[0].at < oldest) this.archive.shift();
      // Bound memory even after a failed range read, which can leave the
      // previous viewport's raw (1 s) bucket size in a new week-long view.
      if (this.archive.length > 3000) {
        this.step = Math.max(this.step, Math.ceil(this.span / 500000) * 1000);
        this.archive = compact(this.archive, this.step);
      }
      if (reset) this.loadRange();
    }
    zoom(factor, x) {
      this.move(this.span * factor, this.end() - (1 - x) * this.span, x);
    }
    setWindow(seconds) {
      const span = Number(seconds) * 1000;
      if (!Number.isFinite(span)) return;
      this.span = clamp(span, 10000, this.retention * 1000);
      this.pinned = null;
      this.loadRange();
      this.redraw();
    }
    move(span, at, x) {
      const now = this.now(), limit = this.retention * 1000;
      const width = clamp(Math.round(span / 1000) * 1000, 10000, limit);
      const end = clamp(at + (1 - x) * width, now - limit + width, now);
      this.pinned = end >= now - 1 ? null : Math.round(end);
      this.span = width;
      this.loadRange(160);
      this.redraw();
    }
    reset() {
      // A panned chart returns to the live edge at the same zoom level.
      this.setWindow((this.live() ? DEFAULT_SPAN : this.span) / 1000);
    }
    redraw() {
      if (this.repaint != null) return;
      this.repaint = requestAnimationFrame(() => {
        this.repaint = null;
        if (!document.hidden && this.chart?.isConnected) this.draw(this.chart);
      });
    }
    loadRange(delay = 0) {
      this.cancelRange();
      this.loading = true;
      this.error = this.rangeWarning = '';
      this.delay = setTimeout(() => this.fetchRange(), delay);
    }
    async fetchRange() {
      if (!this.clock || document.hidden) return;
      const controller = this.request = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 15000);
      const end = this.live() ? '' : '&end=' + Math.round(this.end());
      const url = this.path + '?span=' + this.span / 1000 + '&points=500' + end;
      try {
        const response = await fetch(url, {...this.options, signal:controller.signal, cache:'no-store'});
        if (!response.ok || response.redirected) throw Error();
        const data = await response.json();
        if (controller !== this.request || controller.signal.aborted || document.hidden) return;
        if ((data.generation != null && data.generation !== this.generation) || data.retention !== this.retention) return;
        if (!Array.isArray(data.history) || !valid(data.end_ms) || !(data.step_ms >= 1000)) throw Error();
        this.rangeWarning = data.warning || '';
        this.step = data.step_ms;
        this.archiveEnd = data.end_ms;
        const spacing = Math.max(this.step, this.liveStep);
        this.archive = data.history.map(([at,time,up,down]) => ({at,time,up,down,step:spacing}));
      } catch (_) {
        if (controller === this.request) this.error = '历史读取失败，请重置重试';
      } finally {
        clearTimeout(timeout);
        if (controller === this.request) {
          this.request = null;
          this.loading = false;
          this.redraw();
        }
      }
    }
    draw(chart) {
      this.chart = chart;
      const scope = chart.querySelector('.speed-scope');
      const admin = chart.classList.contains('ov-chart');
      const end = this.end(), span = this.span, start = end - span;
      const firstLive = this.points.length ? this.points[0].at : Infinity;
      const points = this.archive.filter(p => p.at >= start && p.at <= end && p.at < firstLive)
        .concat(this.points.filter(p => p.at >= start && p.at <= end));
      const samples = points.filter(usable);
      const peak = Math.max(1, ...samples.map(p => Math.max(p.up, p.down)));
      const unit = power(peak), scale = 1024 ** unit;
      const divisions = admin ? 4 : 2;
      const step = Math.ceil(peak / scale / divisions * 10) / 10;
      const ceiling = step * divisions * scale;
      const axis = chart.querySelector('.ov-y,.speed-axis');
      if (axis.dataset.ceiling !== String(ceiling)) {
        axis.dataset.ceiling = ceiling;
        axis.replaceChildren();
        for (let i = divisions; i >= 0; --i) {
          node('span','',axis).textContent = +(step * i).toFixed(1) + (i === divisions ? ' ' + units[unit] : '');
        }
      }
      chart.dataset.span = span / 1000;
      chart.dataset.live = this.live();
      chart.dataset.retention = this.retention;
      const frame = {points, start, end, span, ceiling, clock:this.clock};
      ticks(chart.querySelector('.ov-x,.speed-time'), frame);
      const box = scope.querySelector('svg').viewBox.baseVal;
      const x = p => (box.width * (p.at - start) / span).toFixed(2);
      const segments = [];
      points.forEach((p, i) => {
        if (!usable(p)) return;
        const prev = points[i-1];
        // Adjacent bucket peaks can occur at opposite ends of their buckets.
        const step = Math.max(p.step, prev?.step || 1000);
        if (!usable(prev) || p.at - prev.at > (step === 1000 ? 1800 : 2 * step)) segments.push([]);
        segments[segments.length - 1].push(p);
      });
      for (const dir of ['down','up']) {
        const lines = [], fills = [];
        for (const group of segments) {
          const line = 'M' + group.map(p => x(p) + ' ' + (box.height * (1 - p[dir] / ceiling)).toFixed(2)).join('L');
          lines.push(line + (group.length === 1 ? 'h0' : ''));
          if (admin) fills.push(line + `L${x(group[group.length - 1])} ${box.height}L${x(group[0])} ${box.height}Z`);
        }
        scope.querySelector(`[data-rate="${dir}"]`).setAttribute('d', lines.join(''));
        if (admin) scope.querySelector(`[data-fill="${dir}"]`).setAttribute('d', fills.join(''));
      }
      const empty = chart.querySelector('.ov-empty,.speed-empty');
      empty.hidden = samples.length > 0;
      empty.textContent = this.loading ? '读取历史…' : !this.clock ? '等待采样…' : '此时段暂无数据';
      scope.setAttribute('aria-label', `${this.live() ? '近' : '历史'} ${duration(span / 1000)}${admin ? '网卡' : '租户'}网速，${samples.length} 个有效采样，左右方向键查看，时间为服务器时间`);
      this.view = views.get(scope) || inspection(scope,this);
      this.view.update(frame);
    }
  }
  return {Timeline, rate, duration};
})();
