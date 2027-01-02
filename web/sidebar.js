// Only the management panel uses section navigation. Tenants have a single page.
const renderSection = (() => {
  const icons = {
    home: 'M3 3h7v8H3zM14 3h7v5h-7zM3 15h7v6H3zM14 12h7v9h-7z',
    nodes: 'M3 3h18v7H3zM3 14h18v7H3zM6 6.5h2M6 17.5h2',
    users: 'M16 21v-2a5 5 0 0 0-5-5H8a5 5 0 0 0-5 5v2M13.5 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M17 4a4 4 0 0 1 0 7m1 3a5 5 0 0 1 3 5v2',
    tenants: 'M4 21V4h11v17M15 10h5v11M2 21h20M8 8h3M8 12h3M8 16h3',
    tasks: 'M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9M12 7v5l4 2',
    billing: 'M4 19h16M5 15V9m7 6V5m7 10v-4',
    system: 'M5 4h14l3 10v5H2v-5zM2 14h20M6 16.5h1M10 16.5h1',
    security: 'M12 2 3 6v5c0 5 4 9 9 11 5-2 9-6 9-11V6zM8 12l3 3 5-6',
    performance: 'M4 19a8.5 8.5 0 1 1 15-6M12 13l4-4',
    'vps-test': 'M3 12h4l2-6 4 12 2-6h6',
    apps: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M2 12h20M12 2c3 3 3 17 0 20M12 2c-3 3-3 17 0 20',
    biz: 'M12 3 3 7v10l9 4 9-4V7zM3 7l9 4 9-4M12 11v10',
    ops: 'M4 19a8.5 8.5 0 1 1 15-6M12 13l4-4',
    tools: 'M4 7h16M4 12h16M4 17h10'
  };
  const menu = [
    ['home', '运行概览', 'sys-status'],
    ['biz', '业务管理', [
      ['create-node', '创建节点', 'create-node-page'],
      ['users', '用户管理', 'clients-panel'], ['tenants', '租户管理', 'admin-panel'],
      ['billing', '流量统计', 'billing-panel'],
      ['traffic-settings', '流量统计设置', 'traffic-settings-panel'],
      ['subscription', '订阅模板', 'subscription-panel'], ['nodepool', '节点域名池', 'nodepool-panel']
    ]],
    ['apps', '网站服务', [
      ['sites', '反向代理', 'sites-panel'], ['certs', '证书', 'certs-panel'],
      ['docker', 'Docker 服务', 'docker-panel']
    ]],
    ['security', '安全防护', [
      ['firewall', '防火墙', 'fw-panel'], ['fail2ban', 'Fail2ban', 'guard-panel'],
      ['logs', '访问日志', 'access-panel']
    ]],
    ['ops', '运维监控', [
      ['tasks', '计划任务', 'tasks-panel'], ['performance', '性能优化', 'performance-panel'],
      ['vps-test', 'VPS 性能测试', 'vps-test-panel'], ['resources', '资源占用', 'resources-panel']
    ]],
    ['tools', '系统工具', [
      ['files', '文件管理', 'files-panel'], ['terminal', '终端', 'terminal-panel'],
      ['disk', '磁盘清理', 'disk-panel'], ['retention', '日志设置', 'retention-panel']
    ]]
  ];
  const pages = new Map();
  const icon = key => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[key]}"/></svg>`;
  const link = ([key, title, id], group) => {
    pages.set(key, {title, id, group});
    return `<a href="#${key}" aria-label="${title}" title="${title}">${group ? '' : icon(key)}<span>${title}</span></a>`;
  };
  const side = document.getElementById('sidebar');
  side.querySelector('nav').innerHTML = menu.map(([key, title, target]) => {
    return Array.isArray(target)
      ? `<details><summary title="${title}" aria-label="${title}">${icon(key)}<span>${title}</span></summary>${target.map(p => link(p, title)).join('')}</details>`
      : link([key,title,target]);
  }).join('');
  const toggle = document.querySelector('.menu-toggle');
  const narrow = matchMedia('(max-width: 960px)');
  const collapse = document.getElementById('collapse-nav');
  const account = document.getElementById('account-menu');
  const version = document.getElementById('panel-version');
  account.querySelector('.version-entry').onclick = () => version.click();
  function mini(on) {
    document.body.classList.toggle('nav-mini', on);
    collapse.title = on ? '展开导航' : '收起导航';
    collapse.setAttribute('aria-label',collapse.title);
    collapse.setAttribute('aria-expanded',String(!on));
    if (!narrow.matches) for (const group of side.querySelectorAll('details')) {
      if (on) group.open = false;
      else if (group.classList.contains('current')) group.open = true;
    }
  }
  function saveMini(on) {
    mini(on);
    try { localStorage.setItem('huilang.nav', on ? 'mini' : 'full'); } catch (_) {}
  }
  try { mini(localStorage.getItem('huilang.nav') === 'mini'); } catch (_) { mini(false); }
  collapse.onclick = () => saveMini(!document.body.classList.contains('nav-mini'));
  function drawer(open) {
    document.body.classList.toggle('drawer-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    if (open) {
      const active = side.querySelector('a[aria-current]');
      if (active?.closest('details')) active.closest('details').open = true;
      active?.focus();
    } else if (narrow.matches && side.contains(document.activeElement)) toggle.focus();
  }
  toggle.onclick = () => drawer(true);
  document.getElementById('menu-shade').onclick = () => { drawer(false); toggle.focus(); };
  side.addEventListener('click', e => {
    const summary = e.target.closest('summary');
    if (summary) {
      const details = summary.closest('details');
      if (!details.open) {
        for (const other of side.querySelectorAll('details')) {
          if (other !== details) other.open = false;
        }
      }
      if (!narrow.matches && document.body.classList.contains('nav-mini')) {
        e.preventDefault();
        saveMini(false);
        details.open = true;
      }
    }
    if (e.target.closest('a,button')) drawer(false);
  }, true);
  document.addEventListener('click', e => {
    if (!e.target.closest('#account-menu summary')) account.open = false;
  });
  document.addEventListener('focusin', e => { if (!account.contains(e.target)) account.open = false; });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && account.open) {
      account.open = false; account.querySelector('summary').focus();
    }
    if (!document.body.classList.contains('drawer-open')) return;
    if (e.key === 'Escape') { drawer(false); toggle.focus(); }
    if (e.key === 'Tab') {
      const first = side.querySelector('a');
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); version.focus(); }
      else if (!e.shiftKey && document.activeElement === version) { e.preventDefault(); first.focus(); }
    }
  });
  narrow.addListener(() => { drawer(false); mini(document.body.classList.contains('nav-mini')); });

  const aliases = {vless: 'create-node', hy2: 'create-node'};
  function render() {
    const raw = location.hash.slice(1);
    const key = pages.has(raw) ? raw : (aliases[raw] || 'home');
    const current = pages.get(key);
    for (const [code, page] of pages) {
      const el = document.getElementById(page.id);
      if (el) el.hidden = code !== key;
      const item = side.querySelector(`nav a[href="#${code}"]`);
      if (page.group) {
        const group = item.closest('details');
        const active = current.group === page.group;
        group.classList.toggle('current', active);
        if (active && (narrow.matches || !document.body.classList.contains('nav-mini'))) group.open = true;
        else if (!active && !document.body.classList.contains('nav-mini')) group.open = false;
      }
      if (code === key) {
        item.setAttribute('aria-current','page');
      } else item.removeAttribute('aria-current');
    }
    document.getElementById('page-title').textContent = key === 'home' ? '工作台' : (current.group ? current.group + ' / ' : '') + current.title;
    document.title = current.title + ' · HuiLang';
    const hint = document.getElementById('allowlist-hint');
    if (hint) hint.hidden = key !== 'home';
    const error = document.getElementById('config-error');
    if (error) error.hidden = key !== 'home' && !!document.getElementById(current.id);
    const monitoring = key === 'home' || key === 'billing';
    document.getElementById('zone-open').hidden = !monitoring;
    enhanceLists();
    refreshOverview();
    if (monitoring) pollStatus();
    pollUsage();
    if (key === 'tenants') loadTenantAccess();
    if (key === 'firewall') loadFirewall();
    if (key === 'tasks') loadTasks();
    if (key === 'fail2ban') loadGuard();
    if (key === 'logs') loadAccessLogs();
    if (key === 'disk' || key === 'retention') loadDisk();
    if (key === 'subscription') loadSubscriptionTemplate();
    if (key === 'nodepool') loadNodePool();
    if (key === 'vps-test') loadVpsTests();
    if (key === 'files') loadFiles();
    if (key === 'terminal') hostTermStart();
    if (key === 'resources') loadResources();
    if (key === 'sites' || key === 'certs') loadSites();
    if (key === 'docker') loadDocker();
  }
  window.addEventListener('hashchange', () => {
    drawer(false);
    document.querySelectorAll('.modal-backdrop.open').forEach(m => m.classList.remove('open'));
    render(); window.scrollTo(0,0);
  });
  render();
  return render;
})();
