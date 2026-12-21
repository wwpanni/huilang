// Main-console tables. Keep the filter state in this page, not in browser storage.
(() => {
  const panels = {
    'clients-panel': ['用户', '搜索用户名或节点', ['运行中', '已暂停', '未绑定节点']],
    'admin-panel': ['租户', '搜索租户、账号、协议或入口端口', ['正常', '用量较高', '即将耗尽', '已耗尽', '已到期', '已停用']],
    'vless-panel': ['VLESS 节点', '搜索节点、端口或 SNI', ['运行中', '已暂停', '受保护']],
    'hy2-panel': ['Hysteria2 节点', '搜索节点、端口或 SNI', ['运行中', '待绑定用户', '已暂停', '受保护']]
  };
  const filters = new Map();
  let opened = null, serial = 0;

  function node(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function filter(panel) {
    const {query, status} = filters.get(panel.id);
    const needle = query.trim().toLowerCase();
    const rows = panel.querySelectorAll('tbody > tr');
    let shown = 0;
    for (const row of rows) {
      // Deliberately exclude action datasets (credentials), counters and live traffic.
      const match = !needle || [...row.cells].some(cell =>
        !cell.matches('.usage-cell,.tenant-usage,.row-state,:last-child') &&
        cell.textContent.toLowerCase().includes(needle));
      const passes = !status || (status === '受保护' ? !!row.querySelector('.list-protected') :
        status === '未绑定节点' ? !row.querySelector('.node-chip') :
        row.querySelector('.row-state .tag')?.textContent.trim() === status);
      row.hidden = !match || !passes;
      if (!row.hidden) shown++;
    }
    const count = panel.querySelector('.list-result-count');
    const summary = `显示 ${shown} / ${rows.length}`;
    if (count.textContent !== summary) count.textContent = summary;
    panel.querySelector('.list-filter-empty').hidden = !!shown;
    if (opened?.trigger.closest('[hidden]')) closeMenu();
  }

  function toolbar(panel, table) {
    const [name, placeholder, statuses] = panels[panel.id];
    if (!filters.has(panel.id)) filters.set(panel.id, {query:'', status:''});
    const state = filters.get(panel.id);
    const tools = node('div', 'list-tools');
    tools.setAttribute('role', 'search');
    tools.setAttribute('aria-label', name + '筛选');
    const label = node('label', 'list-search');
    const search = node('input', 'list-search-input');
    search.type = 'search';
    search.placeholder = placeholder;
    search.autocomplete = 'off';
    search.setAttribute('aria-label', '搜索' + name);
    search.value = state.query;
    search.oninput = () => { state.query = search.value; filter(panel); };
    label.append(search);
    const select = node('select', 'list-status-select');
    select.setAttribute('aria-label', name + '状态筛选');
    select.add(new Option('全部状态', ''));
    for (const status of statuses) select.add(new Option(status, status));
    select.value = state.status;
    select.onchange = () => { state.status = select.value; filter(panel); };
    const count = node('span', 'list-result-count');
    count.setAttribute('role', 'status');
    tools.append(label, select, count);
    const empty = node('div', 'list-filter-empty', '没有匹配项，请调整搜索或筛选条件。');
    empty.hidden = true;
    // Stay inside #admin-body when the tenant service is switched off.
    const anchor = table.closest('.admin-scroll') || table;
    anchor.before(tools);
    anchor.after(empty);
    if (panel.id === 'admin-panel') {
      // pollUsage changes the text of the status tags in place, independently of renderSection.
      const updates = new MutationObserver(changes => {
        if (state.status && panel.isConnected && changes.some(m => m.target.matches('.row-state .tag'))) filter(panel);
      });
      updates.observe(table, {subtree:true, childList:true});
    }
  }

  function closeMenu(restore = false) {
    if (!opened) return;
    const {trigger, menu} = opened;
    opened = null;
    if (menu.isConnected) menu.hidePopover?.();
    menu.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
    if (restore && trigger.isConnected) trigger.focus({preventScroll:true});
  }

  function positionMenu() {
    if (!opened) return;
    const {trigger, menu} = opened;
    const r = trigger.getBoundingClientRect();
    if (!r.width || r.top >= innerHeight || r.bottom <= 0 || r.left >= innerWidth || r.right <= 0) return closeMenu();
    const below = innerHeight - r.bottom - 14, above = r.top - 14;
    const up = below < menu.scrollHeight + 2 && above > below;
    menu.style.maxHeight = Math.max(0, up ? above : below) + 'px';
    menu.style.left = Math.max(8, Math.min(r.right, innerWidth - 8) - menu.offsetWidth) + 'px';
    menu.style.top = (up ? r.top - 6 - menu.offsetHeight : r.bottom + 6) + 'px';
  }

  function focusAction(key) {
    const items = [...opened.menu.querySelectorAll('button:enabled')];
    const index = items.indexOf(document.activeElement);
    const next = key === 'Home' ? 0 : key === 'End' ? items.length - 1 :
      (index + (key === 'ArrowUp' ? -1 : 1) + items.length) % items.length;
    items[next]?.focus();
  }

  function actionsFor(row, name) {
    const actions = row.querySelector('.row-actions');
    if (!actions || actions.querySelector('.list-more-trigger') || actions.children.length <= 3) return;
    const keep = row.hasAttribute('data-tenant') ? '[data-view-tenant],[data-gb]' :
      '[onclick^="openAddNodeModal"],[onclick^="openSubscription"]';
    const trigger = node('button', 'list-more-trigger', '更多');
    const menu = node('div', 'list-more-menu');
    trigger.type = 'button';
    trigger.setAttribute('aria-label', '更多操作 · ' + name);
    trigger.setAttribute('aria-haspopup', 'menu');
    trigger.setAttribute('aria-expanded', 'false');
    menu.id = 'list-menu-' + (++serial);
    trigger.setAttribute('aria-controls', menu.id);
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', name + '的更多操作');
    menu.hidden = true;
    // Top layer escapes scroll containers without moving the controls out of their tr.
    if (menu.showPopover) menu.setAttribute('popover', 'manual');
    for (const action of [...actions.children]) {
      if (action.matches(keep)) continue;
      const button = action.matches('button') ? action : action.querySelector('button');
      if (!button) continue;
      if (action !== button) action.setAttribute('role', 'none');
      button.setAttribute('role', 'menuitem');
      button.tabIndex = -1;
      menu.append(action);
    }
    actions.append(trigger, menu);
    function show(key) {
      closeMenu();
      opened = {menu, trigger};
      menu.hidden = false;
      menu.showPopover?.();
      trigger.setAttribute('aria-expanded', 'true');
      positionMenu();
      if (opened) focusAction(key);
    }
    trigger.onclick = () => opened?.menu === menu ? closeMenu(true) : show('Home');
    trigger.onkeydown = e => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      e.preventDefault();
      show(e.key === 'ArrowUp' ? 'End' : 'Home');
    };
    menu.onclick = e => {
      if (e.target.closest('button:enabled')) closeMenu(menu.contains(document.activeElement));
    };
    menu.onkeydown = e => {
      if (e.key === 'Tab') return closeMenu(true);
      if (!['ArrowDown','ArrowUp','Home','End'].includes(e.key)) return;
      e.preventDefault();
      focusAction(e.key);
    };
  }

  function enhanceRow(row) {
    const first = row.cells[0];
    const name = first.textContent.trim();
    if (row.matches('[data-cid],[data-tenant]')) {
      if (!first.querySelector('.list-avatar')) {
        const avatar = node('span', 'list-avatar');
        avatar.setAttribute('aria-hidden','true');
        // Pseudo-content keeps the original cell text unchanged for search and existing handlers.
        avatar.dataset.initial = (Array.from(name)[0] || '·').toUpperCase();
        avatar.dataset.tone = (name.codePointAt(0) || 0) % 3;
        first.prepend(avatar);
      }
      actionsFor(row, name);
    } else if (!first.querySelector('.list-protected') &&
        (row.dataset.protected === '1' || (row.dataset.protected == null && row.querySelector('.btn-sm-danger:disabled')))) {
      first.append(node('span', 'list-protected', '受保护'));
    }
    for (const chip of row.querySelectorAll('.tenant-grants span')) {
      chip.classList.toggle('list-restricted', /禁止新增|超限/.test(chip.textContent));
    }
  }

  function outside(e) {
    if (opened && !opened.trigger.contains(e.target) && !opened.menu.contains(e.target)) closeMenu();
  }
  document.addEventListener('click', outside, true);
  document.addEventListener('focusin', outside);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && opened) { e.preventDefault(); closeMenu(true); }
  });
  window.addEventListener('resize', positionMenu);
  window.addEventListener('scroll', e => { if (opened && e.target !== opened.menu) positionMenu(); }, true);

  window.enhanceLists = function enhanceLists() {
    if (opened && (!opened.trigger.isConnected || opened.trigger.closest('[hidden]'))) closeMenu();
    for (const id of Object.keys(panels)) {
      const panel = document.getElementById(id);
      const table = panel?.querySelector('table');
      if (!table) continue;
      if (!panel.querySelector('.list-tools')) toolbar(panel, table);
      for (const row of table.querySelectorAll('tbody > tr')) enhanceRow(row);
      filter(panel);
    }
  };
})();
