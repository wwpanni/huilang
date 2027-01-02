// System tools: file manager, host terminal and process/resource monitor.
const toolsState = {
  filesPath: '/', filesRequest: 0,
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
    $('files-path').value = data.path;
    $('files-up').disabled = data.path === '/';
    const entries = data.entries || [];
    setT('files-note', `${entries.length} 项${data.truncated ? '（内容较多，仅显示前 5000 项）' : ''}`);
    const rows = entries.map(entry => {
      const full = toolsJoin(data.path, entry.name);
      const nameBtn = element('button', entry.name + (entry.type === 'dir' ? '/' : '') + (entry.link ? ' ↗' : ''), 'files-name');
      nameBtn.type = 'button';
      nameBtn.title = full;
      nameBtn.onclick = () => entry.type === 'dir' ? loadFiles(full) : openFileEditor(full);
      const actions = [];
      if (entry.type === 'file') {
        actions.push(actionButton('编辑', () => openFileEditor(full)));
        actions.push(actionButton('下载', () => downloadFile(full)));
      }
      actions.push(actionButton('重命名', () => renameFile(full)));
      actions.push(actionButton('删除', () => deleteFile(full, entry.type === 'dir'), 'danger'));
      return [nameBtn, entry.type === 'dir' ? '—' : toolsBytes(entry.size), toolsTime(entry.mtime),
        element('span', entry.mode || '—', 'files-mode'), actions];
    });
    opsTable('files-list', ['名称', '大小', '修改时间', '权限', '操作'], rows, '空目录');
  } catch (e) {
    if (number !== toolsState.filesRequest) return;
    setT('files-note', '读取失败：' + e.message);
    $('files-list').replaceChildren(element('div', '读取失败：' + e.message, 'empty-state'));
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
    await loadFiles();
  } catch (e) {
    showToastErr(e.message);
  }
}

$('files-refresh').onclick = () => loadFiles();
$('files-go').onclick = () => loadFiles($('files-path').value.trim() || '/');
$('files-path').onkeydown = event => {
  if (event.key === 'Enter') {
    event.preventDefault();
    loadFiles($('files-path').value.trim() || '/');
  }
};
$('files-up').onclick = () => {
  const path = $('files-path').value.trim() || '/';
  if (path === '/') return;
  const parent = path.replace(/\/+$/, '').split('/').slice(0, -1).join('/') || '/';
  loadFiles(parent);
};
$('files-quick').onclick = event => {
  const button = event.target.closest('[data-path]');
  if (!button) return;
  loadFiles(button.dataset.path);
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
