// System tools: file manager, host terminal and process/resource monitor.
const toolsState = {
  filesPath: '/', filesRequest: 0, filesEntries: [], filesSelected: new Set(),
  filesSort: {key: 'name', order: 'asc'}, filesSearch: '', filesShowHidden: false,
  filesTruncated: false, filesTreeCache: new Map(), filesTreeExpanded: new Set(['/']),
  filesTreeRequest: 0, filesTreeGen: 0,
  editorPath: '', editorOverwrite: true,
  hostTerm: {session: '', since: 0, timer: null, polling: false, pollAgain: false, sending: false},
  res: {sort: 'cpu', order: 'desc', limit: 200, timer: null, request: 0},
};

function toolsJoin(dir, name) {
  return (dir === '/' ? '' : dir.replace(/\/+$/, '')) + '/' + name;
}
function toolsBytes(value) {
  let number = Number(value);
  if (!Number.isFinite(number) || number < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let index = 0;
  while (number >= 1024 && index < units.length - 1) {
    number /= 1024;
    index += 1;
  }
  return (index ? number.toFixed(1) : String(Math.round(number))) + ' ' + units[index];
}
function toolsTime(ts) {
  const value = Number(ts);
  if (!value) return '—';
  return new Date(value * 1000).toLocaleString('zh-CN', {hour12: false});
}

// ---------- File manager ----------

function fileSvg(type) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', type === 'dir'
    ? 'M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'
    : 'M6 2h7l5 5v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm7 0v6h6');
  svg.append(path);
  return svg;
}

function filesTreeReset() {
  toolsState.filesTreeCache = new Map();
}

async function filesTreeDirs(path) {
  if (toolsState.filesTreeCache.has(path)) return toolsState.filesTreeCache.get(path);
  const data = await adminRequest('files/tree', {path});
  const dirs = data.dirs || [];
  toolsState.filesTreeCache.set(path, dirs);
  return dirs;
}

function filesTreeRow(path, name, depth, generation, isRoot) {
  const wrapper = element('div', undefined, 'tree-node');
  const row = element('div', undefined, 'tree-row' + (path === toolsState.filesPath ? ' active' : ''));
  row.style.paddingLeft = (6 + depth * 13) + 'px';
  row.dataset.path = path;
  const expanded = toolsState.filesTreeExpanded.has(path);
  const toggle = element('button', expanded ? '▾' : '▸', 'tree-toggle');
  toggle.type = 'button';
  toggle.setAttribute('aria-label', expanded ? '收起目录' : '展开目录');
  toggle.onclick = async event => {
    event.stopPropagation();
    if (toolsState.filesTreeExpanded.has(path)) toolsState.filesTreeExpanded.delete(path);
    else toolsState.filesTreeExpanded.add(path);
    await renderFilesTree();
  };
  const icon = fileSvg('dir');
  const nameBtn = element('button', isRoot ? '/' : name, 'tree-name');
  nameBtn.type = 'button';
  nameBtn.title = path;
  nameBtn.onclick = () => loadFiles(path);
  row.append(toggle, icon, nameBtn);
  wrapper.append(row);
  return wrapper;
}

async function filesTreeBuild(parent, path, depth, generation) {
  let dirs;
  try {
    dirs = await filesTreeDirs(path);
  } catch (_) {
    return;
  }
  if (generation !== toolsState.filesTreeGen) return;
  for (const dir of dirs) {
    const node = filesTreeRow(dir.path, dir.name, depth, generation, false);
    if (toolsState.filesTreeExpanded.has(dir.path)) {
      const children = element('div', undefined, 'tree-children');
      node.append(children);
      await filesTreeBuild(children, dir.path, depth + 1, generation);
      if (generation !== toolsState.filesTreeGen) return;
    }
    parent.append(node);
  }
}

async function renderFilesTree() {
  const generation = ++toolsState.filesTreeGen;
  const box = $('files-tree');
  box.replaceChildren();
  const root = filesTreeRow('/', '/', 0, generation, true);
  const children = element('div', undefined, 'tree-children');
  root.append(children);
  box.append(root);
  if (!toolsState.filesTreeExpanded.has('/')) toolsState.filesTreeExpanded.add('/');
  await filesTreeBuild(children, '/', 1, generation);
}

async function filesTreeSync(path) {
  const request = ++toolsState.filesTreeRequest;
  const parts = path.split('/').filter(Boolean);
  const paths = ['/'];
  let acc = '';
  for (const part of parts) {
    acc += '/' + part;
    paths.push(acc);
    toolsState.filesTreeExpanded.add(acc);
  }
  for (const item of paths) {
    try {
      await filesTreeDirs(item);
    } catch (_) { /* permission denied etc. */ }
    if (request !== toolsState.filesTreeRequest) return;
  }
  toolsState.filesTreeExpanded.add('/');
  await renderFilesTree();
}

function renderFilesBreadcrumb(path) {
  const crumb = $('files-breadcrumb');
  crumb.replaceChildren();
  $('files-crumb-root').classList.toggle('active', path === '/');
  if (path === '/') return;
  let acc = '';
  const parts = path.split('/').filter(Boolean);
  parts.forEach((part, index) => {
    acc += '/' + part;
    crumb.append(element('span', '/', 'files-crumb-sep'));
    const button = element('button', part, 'files-crumb' + (index === parts.length - 1 ? ' current' : ''));
    button.type = 'button';
    const target = acc;
    button.title = target;
    button.onclick = () => loadFiles(target);
    crumb.append(button);
  });
}

function filesSortedVisible() {
  const query = toolsState.filesSearch.trim().toLowerCase();
  const entries = toolsState.filesEntries.filter(entry =>
    (toolsState.filesShowHidden || !entry.name.startsWith('.')) &&
    (!query || entry.name.toLowerCase().includes(query)));
  const {key, order} = toolsState.filesSort;
  entries.sort((left, right) => {
    if (left.type !== right.type) return left.type === 'dir' ? -1 : 1;
    let diff = 0;
    if (key === 'size') diff = (left.size || 0) - (right.size || 0);
    else if (key === 'mtime') diff = (left.mtime || 0) - (right.mtime || 0);
    else diff = left.name.localeCompare(right.name, 'zh-CN', {numeric: true, sensitivity: 'base'});
    if (order === 'desc') diff = -diff;
    return diff || left.name.localeCompare(right.name);
  });
  return entries;
}

function filesSelectionChanged() {
  const visible = filesSortedVisible();
  const count = toolsState.filesSelected.size;
  setT('files-selection', count ? `已选 ${count} 项` : '');
  $('files-delete-selected').hidden = !count;
  const all = $('files-check-all');
  if (all) {
    const selectedVisible = visible.filter(entry =>
      toolsState.filesSelected.has(toolsJoin(toolsState.filesPath, entry.name))).length;
    all.checked = visible.length > 0 && selectedVisible === visible.length;
    all.indeterminate = selectedVisible > 0 && selectedVisible < visible.length;
  }
}

function filesSortHeader(key, label) {
  const th = element('th');
  const button = element('button', label + (toolsState.filesSort.key === key
    ? (toolsState.filesSort.order === 'desc' ? ' ↓' : ' ↑') : ''), 'res-sort-btn');
  button.type = 'button';
  button.onclick = () => {
    if (toolsState.filesSort.key === key) {
      toolsState.filesSort.order = toolsState.filesSort.order === 'desc' ? 'asc' : 'desc';
    } else {
      toolsState.filesSort.key = key;
      toolsState.filesSort.order = key === 'name' ? 'asc' : 'desc';
    }
    renderFilesList();
  };
  th.append(button);
  return th;
}

function renderFilesList() {
  const box = $('files-list');
  const entries = filesSortedVisible();
  const table = element('table', undefined, 'ops-table files-table');
  const head = table.createTHead().insertRow();
  const checkHead = element('th', undefined, 'files-check-col');
  const all = document.createElement('input');
  all.type = 'checkbox';
  all.id = 'files-check-all';
  all.setAttribute('aria-label', '全选当前列表');
  all.onchange = () => {
    for (const entry of entries) {
      const full = toolsJoin(toolsState.filesPath, entry.name);
      if (all.checked) toolsState.filesSelected.add(full);
      else toolsState.filesSelected.delete(full);
    }
    renderFilesList();
  };
  checkHead.append(all);
  head.append(checkHead);
  head.append(filesSortHeader('name', '名称'));
  head.append(filesSortHeader('size', '大小'));
  head.append(filesSortHeader('mtime', '修改时间'));
  head.append(element('th', '权限'));
  head.append(element('th', '操作'));
  const body = table.createTBody();
  if (!entries.length) {
    const row = body.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 6;
    cell.append(element('div', toolsState.filesEntries.length ? '没有匹配的文件' : '空目录', 'empty-state'));
  }
  for (const entry of entries) {
    const full = toolsJoin(toolsState.filesPath, entry.name);
    const row = body.insertRow();
    const checkCell = row.insertCell();
    checkCell.className = 'files-check-col';
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = toolsState.filesSelected.has(full);
    check.setAttribute('aria-label', '选择 ' + entry.name);
    check.onchange = () => {
      if (check.checked) toolsState.filesSelected.add(full);
      else toolsState.filesSelected.delete(full);
      filesSelectionChanged();
    };
    checkCell.append(check);
    const nameCell = row.insertCell();
    const nameBox = element('div', undefined, 'files-name-cell');
    nameBox.append(fileSvg(entry.type));
    const nameBtn = element('button', entry.name + (entry.type === 'dir' ? '/' : '') +
      (entry.link ? ' ↗' : ''), 'files-name');
    nameBtn.type = 'button';
    nameBtn.title = full;
    nameBtn.onclick = () => entry.type === 'dir' ? loadFiles(full) : openFileEditor(full);
    nameBox.append(nameBtn);
    nameCell.append(nameBox);
    row.insertCell().textContent = entry.type === 'dir' ? '—' : toolsBytes(entry.size);
    row.insertCell().textContent = toolsTime(entry.mtime);
    row.insertCell().append(element('span', entry.mode || '—', 'files-mode'));
    const actionsCell = row.insertCell();
    const actions = element('div', undefined, 'ops-actions');
    if (entry.type === 'file') {
      actions.append(actionButton('编辑', () => openFileEditor(full)));
      actions.append(actionButton('下载', () => downloadFile(full)));
    }
    actions.append(actionButton('重命名', () => renameFile(full)));
    actions.append(actionButton('删除', () => deleteFile(full, entry.type === 'dir'), 'danger'));
    actionsCell.append(actions);
  }
  box.replaceChildren(table);
  filesSelectionChanged();
}

async function loadFiles(path) {
  if (path === undefined) {
    path = toolsState.filesPath;
    try {
      const pending = sessionStorage.getItem('huilang.filesTarget');
      if (pending) {
        path = pending;
        sessionStorage.removeItem('huilang.filesTarget');
      }
    } catch (_) { /* ignore */ }
  }
  const number = ++toolsState.filesRequest;
  setT('files-note', '正在读取目录…');
  try {
    const data = await adminRequest('files/list', {path});
    if (number !== toolsState.filesRequest) return;
    toolsState.filesPath = data.path;
    toolsState.filesEntries = data.entries || [];
    toolsState.filesTruncated = !!data.truncated;
    toolsState.filesSelected.clear();
    $('files-path').value = data.path;
    $('files-search').value = '';
    toolsState.filesSearch = '';
    $('files-up').disabled = data.path === '/';
    renderFilesBreadcrumb(data.path);
    setT('files-note', `${toolsState.filesEntries.length} 项` +
      (data.truncated ? '（内容较多，仅显示前 5000 项）' : '') +
      ` · 已选 ${toolsState.filesSelected.size} 项`);
    renderFilesList();
    filesTreeSync(data.path);
  } catch (e) {
    if (number !== toolsState.filesRequest) return;
    setT('files-note', '读取失败：' + e.message);
    $('files-list').replaceChildren(element('div', '读取失败：' + e.message, 'empty-state'));
    $('files-up').disabled = true;
  }
}

async function openFileEditor(path) {
  try {
    const data = await adminRequest('files/read', {path});
    if (data.binary) {
      showToastErr('二进制文件无法在线编辑，请下载后查看');
      return;
    }
    toolsState.editorPath = data.path || path;
    toolsState.editorOverwrite = true;
    setT('file-editor-title', '编辑文件');
    setT('file-editor-path', toolsState.editorPath);
    $('file-editor-content').value = data.content || '';
    $('file-editor-modal').classList.add('open');
    $('file-editor-content').focus();
  } catch (e) {
    showToastErr(e.message);
  }
}

function newFileEditor() {
  const name = prompt('文件名', 'new.txt');
  if (name === null) return;
  const clean = name.trim();
  if (!clean || clean.includes('/') || clean.includes('\\')) {
    showToastErr('请输入不含 / 的文件名');
    return;
  }
  const path = toolsJoin(toolsState.filesPath, clean);
  toolsState.editorPath = path;
  toolsState.editorOverwrite = false;
  setT('file-editor-title', '新建文件');
  setT('file-editor-path', path);
  $('file-editor-content').value = '';
  $('file-editor-modal').classList.add('open');
  $('file-editor-content').focus();
}

async function downloadFile(path) {
  try {
    const response = await fetch(APIBASE + 'files/download', {
      method: 'POST', credentials: 'same-origin',
      headers: {'X-HuiLang-Admin': '1', 'Content-Type': 'application/json'},
      body: JSON.stringify({path}),
    });
    if (!response.ok) {
      let message = '下载失败';
      try { message = (await response.json()).msg || message; } catch (_) { /* ignore */ }
      throw Error(message);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = path.split('/').pop() || 'download';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  } catch (e) {
    showToastErr(e.message);
  }
}

async function renameFile(path) {
  const target = prompt('新路径', path);
  if (target === null) return;
  const next = target.trim();
  if (!next || next === path) return;
  try {
    const data = await adminRequest('files/rename', {from: path, to: next});
    showToast(data.msg || '已重命名', false);
    filesTreeReset();
    await loadFiles();
  } catch (e) {
    showToastErr(e.message);
  }
}

async function deleteFile(path, isDir) {
  if (!confirm(`删除 ${path}？${isDir ? '\n这是目录，其下所有内容都会被递归删除，且不可恢复。' : '\n删除后不可恢复。'}`)) return;
  try {
    const data = await adminRequest('files/delete', {path});
    showToast(data.msg || '已删除', false);
    filesTreeReset();
    await loadFiles();
  } catch (e) {
    showToastErr(e.message);
  }
}

$('files-refresh').onclick = () => { filesTreeReset(); loadFiles(); };
$('files-go').onclick = () => loadFiles($('files-path').value.trim() || '/');
$('files-path').onkeydown = event => {
  if (event.key === 'Enter') {
    event.preventDefault();
    loadFiles($('files-path').value.trim() || '/');
  }
};
$('files-up').onclick = () => {
  const path = toolsState.filesPath || '/';
  if (path === '/') return;
  const parent = path.replace(/\/+$/, '').split('/').slice(0, -1).join('/') || '/';
  loadFiles(parent);
};
$('files-crumb-root').onclick = () => loadFiles('/');
$('files-tree-refresh').onclick = () => {
  filesTreeReset();
  filesTreeSync(toolsState.filesPath);
};
$('files-search').oninput = () => {
  toolsState.filesSearch = $('files-search').value;
  renderFilesList();
};
$('files-show-hidden').onchange = () => {
  toolsState.filesShowHidden = $('files-show-hidden').checked;
  renderFilesList();
};
$('files-delete-selected').onclick = async () => {
  const paths = [...toolsState.filesSelected];
  if (!paths.length) return;
  if (!confirm(`删除所选 ${paths.length} 项？目录会连同其中内容递归删除，且不可恢复。`)) return;
  let failed = 0;
  for (const path of paths) {
    try {
      await adminRequest('files/delete', {path});
    } catch (e) {
      failed += 1;
      showToastErr(path + '：' + e.message);
    }
  }
  if (!failed) showToast(`已删除 ${paths.length} 项`, false);
  toolsState.filesSelected.clear();
  filesTreeReset();
  await loadFiles();
};
$('files-new-dir').onclick = async () => {
  const name = prompt('目录名', '新建目录');
  if (name === null) return;
  const clean = name.trim();
  if (!clean || clean.includes('/') || clean.includes('\\')) {
    showToastErr('请输入不含 / 的目录名');
    return;
  }
  try {
    const data = await adminRequest('files/mkdir', {path: toolsJoin(toolsState.filesPath, clean)});
    showToast(data.msg || '目录已创建', false);
    filesTreeReset();
    await loadFiles();
  } catch (e) {
    showToastErr(e.message);
  }
};
$('files-new-file').onclick = newFileEditor;
$('files-upload-btn').onclick = () => $('files-upload-input').click();
$('files-upload-input').onchange = async event => {
  const files = [...event.target.files];
  event.target.value = '';
  if (!files.length) return;
  for (const file of files) {
    const form = new FormData();
    form.append('path', toolsState.filesPath);
    form.append('files', file);
    try {
      const data = await adminRequest('files/upload', form);
      showToast(data.msg || ('已上传 ' + file.name), false);
    } catch (e) {
      showToastErr(file.name + '：' + e.message);
    }
  }
  filesTreeReset();
  await loadFiles();
};
$('file-editor-save').onclick = async () => {
  const path = toolsState.editorPath;
  if (!path) return;
  const button = $('file-editor-save');
  if (button.disabled) return;
  button.disabled = true;
  try {
    const data = await adminRequest('files/write', {
      path, content: $('file-editor-content').value, overwrite: toolsState.editorOverwrite,
    });
    closeOpenModal();
    showToast(data.msg || '文件已保存', false);
    await loadFiles();
  } catch (e) {
    showToastErr(e.message);
  }
  button.disabled = false;
};

// ---------- Host terminal ----------

function hostTermAppend(text) {
  const output = $('host-term-output');
  if (!text) return;
  output.textContent += text;
  if (output.textContent.length > 200000) output.textContent = output.textContent.slice(-200000);
  output.scrollTop = output.scrollHeight;
}
function hostTermSetEnabled(enabled) {
  $('host-term-input').disabled = !enabled;
  $('host-term-send').disabled = !enabled;
}
async function hostTermStop(closeRemote) {
  const state = toolsState.hostTerm;
  if (state.timer) {
    clearTimeout(state.timer);
    state.timer = null;
  }
  const session = state.session;
  state.session = '';
  state.since = 0;
  hostTermSetEnabled(false);
  if (session && closeRemote) {
    try { await adminRequest('terminal/close', {session}); } catch (e) { /* 会话可能已结束 */ }
  }
}
async function hostTermPoll() {
  const state = toolsState.hostTerm;
  if (state.polling) {
    state.pollAgain = true;
    return;
  }
  const session = state.session;
  if (!session) return;
  if ($('terminal-panel').hidden) {
    hostTermStop(true);
    return;
  }
  state.polling = true;
  state.pollAgain = false;
  let schedule = false;
  try {
    const data = await adminRequest('terminal/poll', {session, since: state.since});
    if (state.session === session) {
      hostTermAppend(data.chunk || '');
      state.since = data.next || state.since;
      if (!data.alive) {
        hostTermAppend('\n[终端会话已结束]');
        state.session = '';
        hostTermSetEnabled(false);
        setT('host-term-status', '终端会话已结束，点击「重新连接」可重新打开。');
      } else if ($('terminal-panel').hidden) {
        hostTermStop(true);
      } else {
        schedule = true;
      }
    } else {
      schedule = !!state.session;
    }
  } catch (e) {
    if (state.session === session) {
      hostTermAppend('\n[读取终端失败：' + e.message + ']');
      state.session = '';
      hostTermSetEnabled(false);
      setT('host-term-status', '终端已断开：' + e.message);
    } else {
      schedule = !!state.session;
    }
  } finally {
    state.polling = false;
  }
  if (state.pollAgain) {
    state.pollAgain = false;
    if (state.session) {
      hostTermPoll();
      return;
    }
  }
  if (schedule && state.session === session) {
    state.timer = setTimeout(hostTermPoll, 350);
  }
}
async function hostTermStart() {
  if (!$('terminal-panel').hidden) {
    await hostTermStop(true);
    setT('host-term-status', '正在连接终端…');
    setT('host-term-output', '');
    hostTermSetEnabled(false);
    try {
      const data = await adminRequest('terminal/open', {});
      const state = toolsState.hostTerm;
      state.session = data.session;
      state.since = 0;
      setT('host-term-status', '已连接（root shell）。输入命令后回车；离开本页或 10 分钟无操作后会自动断开。');
      hostTermSetEnabled(true);
      $('host-term-input').focus();
      hostTermPoll();
    } catch (e) {
      setT('host-term-status', '连接失败：' + e.message);
    }
  }
}
async function hostTermSend(text, enter = true) {
  const state = toolsState.hostTerm;
  if (!state.session || state.sending) return;
  state.sending = true;
  try {
    await adminRequest('terminal/input', {session: state.session, text, enter});
    if (state.timer) {
      clearTimeout(state.timer);
      state.timer = null;
    }
    hostTermPoll();
  } catch (e) {
    hostTermAppend('\n[' + e.message + ']');
  } finally {
    state.sending = false;
  }
}
$('host-term-form').onsubmit = event => {
  event.preventDefault();
  const input = $('host-term-input');
  const text = input.value;
  input.value = '';
  input.focus();
  hostTermSend(text, true);
};
$('host-term-interrupt').onclick = () => hostTermSend('\u0003', false);
$('host-term-clear').onclick = () => { setT('host-term-output', ''); $('host-term-input').focus(); };
$('host-term-close').onclick = async () => {
  await hostTermStop(true);
  setT('host-term-status', '已断开。');
};
$('host-term-restart').onclick = () => hostTermStart();

// ---------- Resource monitor ----------

function resStateText(code) {
  const labels = {R: '运行', S: '睡眠', D: '等待 IO', Z: '僵尸', T: '停止',
    t: '跟踪停止', I: '空闲', X: '结束'};
  return labels[code] || code || '—';
}
function resUptime(seconds) {
  seconds = Number(seconds) || 0;
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return (days ? days + ' 天 ' : '') + (hours ? hours + ' 小时 ' : '') + minutes + ' 分钟';
}
async function loadResources() {
  if ($('resources-panel').hidden) return;
  const state = toolsState.res;
  if (state.timer) {
    clearTimeout(state.timer);
    state.timer = null;
  }
  const number = ++state.request;
  try {
    const data = await adminRequest('resources/status', {
      sort: state.sort, order: state.order, limit: state.limit,
    });
    if (number !== state.request) return;
    renderResources(data);
  } catch (e) {
    if (number !== state.request) return;
    setT('res-note', '读取失败：' + e.message);
  }
  if (!$('resources-panel').hidden && $('res-auto').checked && !document.hidden) {
    state.timer = setTimeout(loadResources, 3000);
  }
}
function renderResources(data) {
  const memory = data.memory || {};
  opsMetrics('res-metrics', [
    ['CPU 使用率', (Number(data.cpu_percent) || 0).toFixed(1) + '%'],
    ['内存使用', toolsBytes(memory.used) + ' / ' + toolsBytes(memory.total) + '（' + (memory.percent ?? 0) + '%）'],
    ['负载（1/5/15 分钟）', (data.load || []).map(value => Number(value).toFixed(2)).join(' / ')],
    ['进程数', data.process_count],
  ]);
  $('res-sort').value = data.sort;
  $('res-order').value = data.order;
  const swap = memory.swap_total ? ' · Swap ' + toolsBytes(memory.swap_used) + ' / ' + toolsBytes(memory.swap_total) : '';
  setT('res-note', `CPU 核心数 ${data.cpu_count} · 已运行 ${resUptime(data.uptime)}${swap} · 当前显示 ${data.processes.length} 个进程（共 ${data.process_count} 个）`);
  const box = $('res-table');
  const table = element('table', undefined, 'ops-table');
  const header = table.createTHead().insertRow();
  const columns = [
    ['pid', 'PID'], ['name', '进程'], ['user', '用户'], ['cpu', 'CPU %'],
    ['mem', '内存 %'], ['rss', '内存 (RSS)'], ['state', '状态'], ['cmd', '命令'],
  ];
  for (const [key, label] of columns) {
    const th = element('th');
    if (['pid', 'name', 'cpu', 'mem'].includes(key)) {
      const indicator = data.sort === key ? (data.order === 'desc' ? ' ↓' : ' ↑') : '';
      const button = element('button', label + indicator, 'res-sort-btn');
      button.type = 'button';
      button.onclick = () => {
        if (toolsState.res.sort === key) {
          toolsState.res.order = toolsState.res.order === 'desc' ? 'asc' : 'desc';
        } else {
          toolsState.res.sort = key;
          toolsState.res.order = (key === 'name' || key === 'pid') ? 'asc' : 'desc';
        }
        loadResources();
      };
      th.append(button);
    } else {
      th.textContent = label;
    }
    header.append(th);
  }
  if (!data.processes.length) {
    box.replaceChildren(element('div', '没有读取到进程', 'empty-state'));
    return;
  }
  const body = table.createTBody();
  for (const proc of data.processes) {
    const tr = body.insertRow();
    const values = [proc.pid, proc.name, proc.user || '—', Number(proc.cpu).toFixed(1),
      Number(proc.mem).toFixed(2), toolsBytes(proc.rss), resStateText(proc.state), proc.cmd || ''];
    values.forEach((value, index) => {
      const cell = tr.insertCell();
      cell.dataset.label = columns[index][1];
      cell.textContent = value;
      if (index === 7) {
        cell.className = 'res-cmd';
        cell.title = value;
      }
    });
  }
  box.replaceChildren(table);
}
$('res-refresh').onclick = () => loadResources();
$('res-sort').onchange = () => {
  toolsState.res.sort = $('res-sort').value;
  loadResources();
};
$('res-order').onchange = () => {
  toolsState.res.order = $('res-order').value;
  loadResources();
};
$('res-limit').onchange = () => {
  toolsState.res.limit = Number($('res-limit').value) || 200;
  loadResources();
};
$('res-auto').onchange = () => {
  if ($('res-auto').checked) loadResources();
  else if (toolsState.res.timer) {
    clearTimeout(toolsState.res.timer);
    toolsState.res.timer = null;
  }
};
