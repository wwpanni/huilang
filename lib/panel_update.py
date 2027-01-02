"""Admin-only release checks and the independent HuiLang update worker."""

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path

# systemd runs this worker with ``python3 -I``, which omits the script directory
# from sys.path.  Make sibling modules (component_jobs) importable before use.
_APP_DIR = str(Path(__file__).resolve().parent)
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)
import component_jobs


MAIN = Path(__file__).resolve().parent
LIMIT = MAIN.parent / 'limit'
UNITS = Path('/etc/systemd/system')
REPO = 'wwpanni/huilang'
LATEST = f'https://api.github.com/repos/{REPO}/releases/latest'
MAX_PACKAGE = 16 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
BUSY = ('queued', 'running')


def _version(tag):
    if not isinstance(tag, str) or not re.fullmatch(r'v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}', tag):
        raise ValueError('无法识别正式版本号')
    return tuple(map(int, tag[1:].split('.')))


# The installer copies the project's version file into the root-owned main directory.
# Keep the loaded version stable while an upgrade replaces the files on disk.
def _current_version():
    for path in (MAIN / 'limit/VERSION', MAIN / 'VERSION', MAIN.parent / 'limit' / 'VERSION'):
        if path.is_file():
            return path.read_text(encoding='ascii').strip()
    return (MAIN / 'VERSION').read_text(encoding='ascii').strip()


CURRENT = _current_version()
_version(CURRENT)


def _download(url, maximum, *, package=False):
    # Only fixed GitHub endpoints. Ignore curlrc; never follow a redirect to plain HTTP.
    args = ['curl', '-q', '-fsS', '--proto', '=https', '--connect-timeout', '4',
            '--max-time', '120' if package else '9', '--max-filesize', str(maximum),
            '--user-agent', 'HuiLang-updater']
    if package:
        args.extend(['--location', '--max-redirs', '4', '--proto-redir', '=https'])
    try:
        result = subprocess.run([*args, url], check=True, capture_output=True,
                                timeout=130 if package else 12)
        if 0 < len(result.stdout) <= maximum:
            return result.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    if package:
        raise RuntimeError('无法下载正式版安装包，请检查服务器网络后重试')
    raise RuntimeError('暂时无法连接 GitHub，请检查服务器网络或稍后重试')


def _release():
    try:
        data = json.loads(_download(LATEST, 512 * 1024))
        tag = data['tag_name']
        _version(tag)
        notes = data.get('body') or ''
        if data['draft'] is not False or data['prerelease'] is not False or not isinstance(notes, str):
            raise ValueError
        name = f'HuiLang-{tag}.zip'
        assets = [a for a in data['assets'] if a['name'] == name and a['state'] == 'uploaded']
        digest = ''
        if len(assets) == 1:
            asset = assets[0]
            checksum = asset.get('digest')
            if (isinstance(checksum, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', checksum)
                    and type(asset.get('size')) is int and 0 < asset['size'] <= MAX_PACKAGE):
                digest = checksum[7:]
        # Bind the acknowledgement for installation to exactly what the admin reviewed.
        revision = hashlib.sha256(json.dumps([tag, notes, digest]).encode()).hexdigest()
        return dict(latest=tag, notes=notes, digest=digest, revision=revision)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise RuntimeError('GitHub 未返回有效的正式版信息，请稍后重试') from None


_cache = {}
_checking = threading.Lock()


def _latest(refresh):
    # Single gunicorn worker. Collapse concurrent lookups without holding the job lock.
    with _checking:
        age = time.monotonic() - _cache.get('checked', 0)
        ttl = 30 if refresh else (300 if _cache.get('error') else 3600)
        if not _cache or age >= ttl:
            try:
                _cache.update(release=_release(), error='')
            except RuntimeError as exc:
                _cache.update(release=None, error=str(exc))
            _cache['checked'] = time.monotonic()
        if _cache['error']:
            raise RuntimeError(_cache['error'])
        return _cache['release']


@contextmanager
def _state():
    path = MAIN / 'update.json'
    with (MAIN / 'update.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            original = path.read_text(encoding='utf-8')
            state = json.loads(original)
            if not isinstance(state, dict) or not isinstance(state.get('job', {}), dict):
                raise ValueError
        except FileNotFoundError:
            state, original = {}, '{}'
        except ValueError:
            raise RuntimeError('无法读取面板更新记录，请检查 update.json') from None
        job = state.get('job', {})
        if job.get('status') in BUSY:
            deadline = 120 if job['status'] == 'queued' else 2100
            if time.time() - job['started'] > deadline:
                job.update(status='failed', message='更新任务已超时或中断，请核对服务和版本后重试')
        yield state
        saved = json.dumps(state, ensure_ascii=False)
        if saved != original:
            with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=MAIN, delete=False) as tmp:
                tmp.write(saved)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, path)


def _progress(state):
    job = state.get('job', {})
    return dict(current=CURRENT, job=dict(status=job.get('status', 'idle'),
                target=job.get('target', ''), message=job.get('message', '')))


def status():
    with _state() as state:
        return _progress(state)


def check(refresh=False):
    info = status()
    if info['job']['status'] in BUSY:
        return info
    try:
        release = _latest(refresh)
    except RuntimeError as exc:
        return dict(info, warning=str(exc), available=False, unread=False)
    latest = release['latest']
    available = _version(latest) > _version(CURRENT)
    with _state() as state:
        unread = available and _version(latest) > _version(state.get('seen', 'v0.0.0'))
        return dict(_progress(state), latest=latest, notes=release['notes'], available=available,
                    unread=unread, revision=release['revision'], installable=available and bool(release['digest']),
                    warning='正式版缺少可校验的安装包，请稍后再检查。' if available and not release['digest'] else '')


def seen(version):
    if _version(version) <= _version(CURRENT) or version != _latest(False)['latest']:
        raise ValueError('版本已变化，请重新检查更新')
    with _state() as state:
        if _version(version) > _version(state.get('seen', 'v0.0.0')):
            state['seen'] = version


def start(version, revision, confirm):
    if confirm is not True or _version(version) <= _version(CURRENT):
        raise ValueError('请先确认要安装的新版本')
    release = _latest(False)
    if version != release['latest'] or revision != release['revision'] or not release['digest']:
        raise ValueError('版本或安装包已变化，请重新检查更新')
    with _state() as state:
        if state.get('job', {}).get('status') in BUSY:
            raise ValueError('已有更新正在执行，请勿重复提交')
        if state.get('seen') != version:
            raise ValueError('请先查看当前版本的更新日志')
        if (MAIN / 'VERSION').read_text().strip() != CURRENT:
            raise ValueError('本机版本已变化，请刷新页面')
        state['job'] = dict(status='queued', target=version, previous=CURRENT, revision=revision,
                            started=time.time(), message='正在启动后台更新服务…')
        # The worker waits for this lock, so it cannot consume a half-written request.
        try:
            subprocess.run(['systemctl', 'start', '--no-block', 'huilang-update.service'],
                           check=True, capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError('未能启动更新服务，请检查 huilang-update.service') from None
        return _progress(state)


def _unpack(release, directory):
    tag = release['latest']
    folder = 'HuiLang-' + tag
    url = f'https://github.com/{REPO}/releases/download/{tag}/{folder}.zip'
    data = _download(url, MAX_PACKAGE, package=True)
    if hashlib.sha256(data).hexdigest() != release['digest']:
        raise RuntimeError('安装包 SHA-256 校验失败，已取消安装')
    archive = directory / 'package.zip'
    archive.write_bytes(data)
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        if len(entries) > 2048 or sum(e.file_size for e in entries) > MAX_EXPANDED:
            raise RuntimeError('安装包超出大小限制')
        for entry in entries:
            if (not entry.filename.startswith(folder + '/') or '..' in Path(entry.filename).parts
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise RuntimeError('安装包目录结构异常')
        z.extractall(directory)
    src = directory / folder
    if not (src / 'install.sh').is_file() or (src / 'limit/VERSION').read_text().strip() != tag:
        raise RuntimeError('安装包与确认的版本不一致')
    return src


def panel_port(unit):
    """Read the binding preserved by the deployer. Never invent a port for a login URL."""
    path = UNITS / (unit + '.service')
    text = path.read_text(encoding='utf-8') if path.is_file() else ''
    ports = re.findall(r'-b 0\.0\.0\.0:([0-9]+)', text)
    if (len(ports) != 1 or not re.fullmatch(r'[1-9][0-9]{0,4}', ports[0])
            or int(ports[0]) > 65535 or not re.search(
                r'^ExecStart=.* -b 0\.0\.0\.0:[0-9]+(?:\s|$)', text, re.M)):
        raise RuntimeError(f'无法确认 {unit} 原端口，请通过 SSH 核对服务配置')
    return int(ports[0])


def _component_jobs_active():
    try:
        return bool(component_jobs.active_job())
    except (OSError, ValueError, TypeError):
        return False


def _preflight():
    # Both deployers generate a new port when they can't recover the existing one.
    # An unattended update must stop instead: the admin may have no other way in.
    files = [MAIN / 'panel_auth.json', MAIN / 'url_prefix', MAIN / 'app.py', LIMIT / 'app.py']
    if not all(path.is_file() and path.stat().st_size for path in files):
        raise RuntimeError('现有安装不完整，已取消更新，请先检查主面板和租户配置')
    for unit in ('huilang-main', 'huilang-limit'):
        panel_port(unit)


def _install(job):
    tag = job['target']
    if job['previous'] != CURRENT or _version(tag) <= _version(CURRENT):
        raise RuntimeError('本机版本已变化，请刷新后重试')
    release = _release()  # Never install from a cached response after confirmation.
    if not release['digest'] or release['latest'] != tag or release['revision'] != job['revision']:
        raise RuntimeError('正式版信息已变化，请重新检查并确认更新')
    with tempfile.TemporaryDirectory(prefix='huilang-release-') as tmp:
        src = _unpack(release, Path(tmp))
        with (MAIN / 'panel_tasks.sqlite3.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('计划任务正在执行，请稍后再更新') from None
            _preflight()
            if _component_jobs_active():
                raise RuntimeError('有组件安装、卸载或证书任务正在执行，请等待完成后再更新')
            # Never log installer output: it may contain private panel URLs and credentials.
            result = subprocess.run(['/bin/bash', str(src / 'install.sh'), '--from-release', tag, CURRENT],
                                    cwd=src, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=1500)
            if result.returncode:
                raise RuntimeError('安装未完成，请核对主面板和租户服务，必要时通过 SSH 重新更新')
    units = ['huilang-main', 'xray', 'huilang-limit-helper']
    if not (LIMIT / '.paused').exists():
        units.append('huilang-limit')
    if (any((base / 'VERSION').read_text().strip() != tag for base in (MAIN, LIMIT)) or
            any(subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=5).returncode
                for unit in units)):
        raise RuntimeError('更新脚本已结束，但版本或服务状态异常，请通过 SSH 核对')


def run():
    with _state() as state:
        job = state.get('job', {})
        if job.get('status') != 'queued':
            return True
        job.update(status='running', message='正在校验并更新，面板可能短暂断开。请勿重复操作。')
    try:
        _install(job)
        result, message = 'success', '更新完成，请刷新页面。'
    except RuntimeError as exc:
        result, message = 'failed', str(exc)
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile):
        result, message = 'failed', '更新中断或安装包无效，请检查服务和安装结果。'
    with _state() as state:
        if state['job']['started'] == job['started']:
            state['job'].update(status=result, message=message)
    return result == 'success'


if __name__ == '__main__':
    raise SystemExit(0 if run() else 1)
