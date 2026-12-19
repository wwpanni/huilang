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
    security: 'M12 2 3 6v5c0 5 4 9 9 11 5-2 9-6 9-11V6zM8 12l3 3 5-6'
  };
  const menu = [
    ['home', '概览', 'sys-status'],
    ['nodes', '节点管理', [['vless','VLESS-REALITY','vless-panel'], ['hy2','Hysteria2','hy2-panel']]],
    ['users','用户管理','clients-panel'], ['tenants','租户','admin-panel'],
    ['billing','流量统计','billing-panel'],
    ['tasks','计划任务','tasks-panel'],
    ['security','安全', [['firewall','防火墙','fw-panel'], ['fail2ban','Fail2ban','guard-panel'],
      ['logs','访问日志','access-panel']]],
    ['system','系统管理', [['disk','磁盘清理','disk-panel'], ['retention','日志设置','retention-panel']]]
  ];
  const pages = new Map();
  const icon = key => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[key]}"/></svg>`;
  const link = ([key, title, id], group) => {
    pages.set(key, {title, id, group});
    return `<a href="#${key}">${group ? '' : icon(key)}${title}</a>`;
  };
  const links = menu.map(([key, title, target]) => Array.isArray(target)
    ? `<details open><summary>${icon(key)}${title}</summary>${target.map(p => link(p, title)).join('')}</details>`
    : link([key,title,target])).join('');
  document.body.insertAdjacentHTML('afterbegin', `
    <aside id="sidebar" aria-label="侧边栏">
      <a class="side-brand" href="#home"><span>H</span>HuiLang</a>
      <nav aria-label="功能导航">${links}</nav>
      <div class="side-footer">管理面板 <button type="button" class="version-entry" aria-haspopup="dialog" aria-controls="update-dialog" title="查看版本与更新日志"></button></div>
    </aside><button id="menu-shade" aria-label="关闭导航" tabindex="-1"></button>`);
  const side = document.getElementById('sidebar');
  const toggle = document.querySelector('.menu-toggle');
  const narrow = matchMedia('(max-width: 960px)');
  const version = side.querySelector('.version-entry');
  version.textContent = document.getElementById('panel-version').textContent;
  version.onclick = () => {
    drawer(false);
    if (narrow.matches) toggle.focus();
    document.getElementById('panel-version').click();
  };
  function drawer(open) {
    document.body.classList.toggle('drawer-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    if (open) side.querySelector('a[aria-current]')?.focus();
  }
  toggle.onclick = () => drawer(true);
  document.getElementById('menu-shade').onclick = () => drawer(false);
  side.addEventListener('click', e => { if (e.target.closest('a')) drawer(false); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && document.body.classList.contains('drawer-open')) {
      drawer(false); toggle.focus();
    }
  });
  narrow.addListener(() => drawer(false));

  function render() {
    const hash = location.hash.slice(1);
    const key = pages.has(hash) ? hash : 'home';
    const current = pages.get(key);
    for (const [code, page] of pages) {
      const el = document.getElementById(page.id);
      if (el) el.hidden = code !== key;
      const item = side.querySelector(`nav a[href="#${code}"]`);
      if (code === key) {
        item.setAttribute('aria-current','page');
        if (page.group) item.closest('details').open = true;
      } else item.removeAttribute('aria-current');
    }
    document.getElementById('page-title').textContent = (current.group ? current.group + ' / ' : '') + current.title;
    document.title = current.title + ' · HuiLang';
    const hint = document.getElementById('allowlist-hint');
    if (hint) hint.hidden = key !== 'home';
    const error = document.getElementById('config-error');
    if (error) error.hidden = key !== 'home' && !!document.getElementById(current.id);
    document.querySelector('.footer-note').hidden = key !== 'home';
    if (key === 'home') pollStatus();
    pollUsage();
    if (key === 'tenants') loadTenantAccess();
    if (key === 'firewall') loadFirewall();
    if (key === 'tasks') loadTasks();
    if (key === 'fail2ban') loadGuard();
    if (key === 'logs') loadAccessLogs();
    if (key === 'disk' || key === 'retention') loadDisk();
  }
  window.addEventListener('hashchange', () => {
    drawer(false);
    document.querySelectorAll('.modal-backdrop.open').forEach(m => m.classList.remove('open'));
    render(); window.scrollTo(0,0);
  });
  render();
  return render;
})();
