// Both panels supply their own authenticated API. Keep bearer URLs out of the DOM.
function subscriptionDialog(button, name, send, showError) {
  const $ = id => document.getElementById(id);
  const setT = (id, text) => { $(id).textContent = text; };
  function element(tag, text, cls) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  }
  const modal = $('subscription-modal'), form = $('sub-form'), options = $('sub-options');
  const list = $('sub-nodes'), copy = $('sub-copy'), history = $('sub-grants');
  const labels = new Map();
  const current = () => modal.classList.contains('open') && modal.onclick === dismiss;
  function dismiss(e) {
    if (e && e.target !== modal) return;
    modal.classList.remove('open');
    button.focus();
  }
  modal.onclick = dismiss;
  $('sub-close').onclick = () => dismiss();
  modal.onkeydown = e => {
    if (e.key === 'Escape') dismiss();
    if (e.key !== 'Tab') return;
    const controls = [...modal.querySelectorAll('button:enabled,input:enabled,select:enabled,summary')]
      .filter(el => el.getClientRects().length);
    if (e.shiftKey && e.target === controls[0]) { e.preventDefault(); controls.at(-1).focus(); }
    if (!e.shiftKey && e.target === controls.at(-1)) { e.preventDefault(); controls[0].focus(); }
  };
  form.reset();
  form.hidden = options.hidden = copy.disabled = true;
  history.open = false;
  setT('sub-title', `复制订阅 · ${name}`);
  setT('sub-status', '正在读取可用节点…');
  modal.classList.add('open');
  $('sub-close').focus();

  const selected = () => [...list.querySelectorAll('input:checked')].map(el => el.value);
  function updateSelection() {
    const all = form.elements.scope.value === 'all';
    const count = selected().length;
    setT('sub-scope-info', all ? `共 ${labels.size} 个，后续新增的可用节点会自动加入。` :
      `已选 ${count} / ${labels.size} 个。只订阅勾选的节点，不自动加入新节点。`);
    copy.disabled = options.hidden || options.disabled || !count;
  }
  form.onchange = e => {
    if (e.target.name === 'scope') {
      for (const box of list.querySelectorAll('input')) box.checked = e.target.value === 'all';
    } else if (e.target.type === 'checkbox') form.elements.scope.value = 'selected';
    updateSelection();
  };

  function renderGrants(grants) {
    history.hidden = !grants.length;
    history.querySelector('summary').textContent = `管理已生成的订阅（${grants.length}）`;
    const rows = $('sub-grant-list');
    rows.replaceChildren();
    for (const grant of grants) {
      const label = grant.nodes === 'all' ? '全部可用节点（自动更新）' :
        '指定：' + grant.nodes.map(key => labels.get(key) || key).join('、');
      const row = element('div', undefined, 'an-bound-item');
      const revoke = element('button', '撤销', 'btn-sm-danger');
      revoke.type = 'button';
      revoke.onclick = () => {
        if (confirm(`撤销「${label}」的订阅？通用和 Clash 格式的旧链接都会失效。`)) {
          request('revoke', {id:grant.id});
        }
      };
      row.append(element('span', label), revoke);
      rows.append(row);
    }
  }

  async function request(action, fields={}) {
    copy.disabled = options.disabled = true;
    for (const btn of history.querySelectorAll('button')) btn.disabled = true;
    try {
      const data = await send({action,...fields});
      if (!current()) return;
      if (action === 'list') {
        list.replaceChildren();
        for (const node of data.nodes) {
          const protocol = node.key.startsWith('vless:') ? 'VLESS-REALITY' : 'Hysteria2';
          labels.set(node.key, `${node.name} · ${protocol} :${node.port}`);
          const row = element('label', undefined, 'node-check-item');
          const check = element('input');
          check.type = 'checkbox'; check.value = node.key; check.checked = true;
          const text = element('span', node.name);
          text.append(element('small', `${protocol} · ${node.port}`));
          row.append(check, text);
          list.append(row);
        }
        form.hidden = false;
        options.hidden = !data.nodes.length;
        setT('sub-status', data.reason || (data.disabled ? '用户已暂停，订阅暂不可用。' :
          options.hidden ? '没有可订阅的节点，请先启用节点。' : ''));
      } else if (action === 'create') {
        const url = new URL(data.path, location.origin);
        if (url.origin !== location.origin || url.protocol !== 'https:') throw Error('请使用 HTTPS 登录面板后复制订阅');
        const format = $('sub-format').value;
        if (format === 'clash' || format === 'base64') url.searchParams.set('format', format);
        copyText(url.href,'已复制订阅链接');
      } else showToast('已撤销订阅');
      renderGrants(data.grants);
    } catch (err) {
      if (current()) showError(err.message);
      if (current() && action === 'list') setT('sub-status', '读取失败，请关闭后重试。');
    } finally {
      if (current()) {
        options.disabled = false;
        for (const btn of history.querySelectorAll('button')) btn.disabled = false;
        updateSelection();
      }
    }
  }
  form.onsubmit = e => {
    e.preventDefault();
    if (copy.disabled) return;
    if (location.protocol !== 'https:') return showError('请使用 HTTPS 登录面板后复制订阅');
    request('create', {nodes:form.elements.scope.value === 'all' ? 'all' : selected()});
  };
  request('list');
}
