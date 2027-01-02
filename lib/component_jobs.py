"""Background jobs for on-demand HuiLang components.

The main panel runs as a single gunicorn worker with a 60 second request
timeout, so package installation, ACME issuance, image pulls and compose
up/down must never run inside an HTTP request.  Jobs are tiny JSON files under
/opt/huilang/main/apps/jobs; the root oneshot huilang-apps.service drains the
queue under one exclusive flock.  A crashed worker leaves its job marked failed
instead of being retried silently.
"""
from contextlib import contextmanager
import fcntl
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path

STATE = Path('/opt/huilang/main/apps')
SERVICE = 'huilang-apps.service'
INSTALL_LOCK = '/run/huilang-install.lock'
MAX_JOBS = 40

LABELS = {
    'install_nginx': '安装 Nginx',
    'uninstall_nginx': '卸载 Nginx',
    'install_docker': '安装 Docker',
    'uninstall_docker': '卸载 Docker',
    'install_fail2ban': '安装 Fail2ban',
    'uninstall_fail2ban': '卸载 Fail2ban',
    'domain_cert_issue': '申请域名证书',
    'domain_cert_renew': '续期域名证书',
    'docker_pull': '拉取镜像',
    'docker_run': '创建容器',
    'docker_compose_up': '部署 Compose',
    'docker_compose_down': '停止 Compose',
}
KINDS = tuple(LABELS)
ACTIVE = threading.local()
MAX_LOG_BYTES = 512 * 1024
MAX_LOG_RESPONSE = 120000

_ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')


class JobError(RuntimeError):
    """A safe user-facing message with an optional private diagnostic tail."""

    def __init__(self, message, detail=''):
        super().__init__(message)
        self.detail = detail or ''


def clean_output(text, limit=2000):
    """Strip terminal escapes/control bytes and keep at most the last `limit` chars."""
    value = _ANSI.sub('', str(text or ''))
    value = ''.join(ch for ch in value if ch in '\n\t' or ord(ch) >= 32)
    value = value.strip()
    if limit and len(value) > limit:
        value = value[-limit:]
    return value


def _clean_log(text):
    value = _ANSI.sub('', str(text or ''))
    return ''.join(ch for ch in value if ch in '\n\t' or ord(ch) >= 32)


def current_job_id():
    return getattr(ACTIVE, 'id', None)


def _log_path(job_id):
    return _dirs()[1] / (job_id + '.log')


def _append_log(job_id, text):
    if not job_id:
        return
    value = _clean_log(text)
    if not value:
        return
    if not value.endswith('\n'):
        value += '\n'
    try:
        path = _log_path(job_id)
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write(value)
            size = handle.tell()
        if size > MAX_LOG_BYTES:
            keep = path.read_text(encoding='utf-8', errors='replace')[-(MAX_LOG_BYTES // 2):]
            _atomic_write(path, keep, 0o600)
    except OSError:
        pass


def log(text):
    """Append terminal output to the active job log (no-op outside a worker)."""
    _append_log(current_job_id(), text)


def report(message=None, progress=None):
    """Update the active job's message and progress (0-99; 100 is set on success)."""
    job_id = current_job_id()
    if not job_id:
        return
    with _queue_lock():
        job = _read_job(_job_path(job_id))
        if job is None or job['status'] != 'running':
            return
        changed = False
        if message is not None:
            job['message'] = clean_output(message, 500) or job.get('message', '')
            changed = True
        if progress is not None:
            try:
                value = max(0, min(99, int(progress)))
            except (TypeError, ValueError):
                value = None
            if value is not None:
                job['progress'] = value
                changed = True
        if changed:
            _write_job(job)


def run_logged(args, timeout=10, env=None, cwd=None):
    """Run a command while streaming merged stdout/stderr into the active job log."""
    args = [str(item) for item in args]
    job_id = current_job_id()
    _append_log(job_id, '$ ' + ' '.join(shlex.quote(item) for item in args))
    environment = dict(os.environ, LC_ALL='C')
    if env:
        environment.update(env)
    try:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, bufsize=0, env=environment, cwd=cwd)
    except OSError as exc:
        _append_log(job_id, '无法执行：%s' % exc)
        raise
    chunks = []

    def reader():
        # Read raw chunks so progress lines from apt / docker compose that use
        # carriage returns are streamed as they arrive, not only at a newline.
        buffer = ''
        fd = proc.stdout.fileno()
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            text = data.decode('utf-8', errors='replace')
            chunks.append(text)
            buffer += text
            parts = re.split(r'\r\n|\r|\n', buffer)
            buffer = parts.pop()
            for part in parts:
                _append_log(job_id, part)
        if buffer:
            _append_log(job_id, buffer)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    while True:
        try:
            code = proc.wait(timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            if time.monotonic() >= deadline:
                proc.kill()
                proc.wait()
                thread.join(timeout=2)
                try:
                    proc.stdout.close()
                except OSError:
                    pass
                _append_log(job_id, '命令超时（%s 秒），已终止' % timeout)
                raise
    thread.join(timeout=2)
    try:
        proc.stdout.close()
    except OSError:
        pass
    return subprocess.CompletedProcess(args, code, ''.join(chunks), '')


def job_log(job_id):
    """Return (public job, terminal log tail) for the log viewer."""
    path = _job_path(job_id)
    job = _read_job(path)
    if job is None:
        raise ValueError('任务不存在')
    try:
        text = _log_path(job_id).read_text(encoding='utf-8', errors='replace')
    except OSError:
        text = ''
    return public_job(job), text[-MAX_LOG_RESPONSE:]


def _atomic_write(path, text, mode=0o600):
    tmp = path.with_name('.tmp-' + path.name + '-' + secrets.token_hex(4))
    fd = os.open(os.fspath(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(text)
        os.replace(os.fspath(tmp), os.fspath(path))
        os.chmod(os.fspath(path), mode)
    except BaseException:
        try:
            os.unlink(os.fspath(tmp))
        except OSError:
            pass
        raise


def _dirs():
    state = Path(STATE)
    jobs = state / 'jobs'
    return state, jobs


def _ensure_state():
    state, jobs = _dirs()
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    jobs.mkdir(parents=True, mode=0o700, exist_ok=True)
    return state, jobs


@contextmanager
def _queue_lock():
    state, _ = _ensure_state()
    with open(state / '.queue.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _job_path(job_id):
    if not isinstance(job_id, str) or not re.fullmatch(r'[a-f0-9]{32}', job_id):
        raise ValueError('无效的任务 ID')
    return _dirs()[1] / (job_id + '.json')


def _read_job(path):
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if (not isinstance(data, dict) or not isinstance(data.get('id'), str)
            or data.get('kind') not in KINDS or data.get('status') not in (
                'queued', 'running', 'success', 'failed')):
        return None
    if not isinstance(data.get('payload'), dict):
        data['payload'] = {}
    return data


def _all_jobs():
    _, jobs = _dirs()
    try:
        names = sorted(jobs.glob('*.json'))
    except OSError:
        return []
    found = []
    for path in names:
        data = _read_job(path)
        if data is not None:
            found.append(data)
    return found


def _write_job(job):
    state, jobs = _ensure_state()
    _atomic_write(jobs / (job['id'] + '.json'), json.dumps(job, ensure_ascii=False), 0o600)


def _normalized(payload):
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _prune(jobs):
    _, folder = _dirs()
    keep = set()
    active = sorted([j for j in jobs if j['status'] in ('queued', 'running')],
                    key=lambda j: (j.get('created_at', 0), j['id']), reverse=True)
    finished = sorted([j for j in jobs if j['status'] not in ('queued', 'running')],
                      key=lambda j: (j.get('created_at', 0), j['id']), reverse=True)
    for job in active + finished[:MAX_JOBS]:
        keep.add(job['id'] + '.json')
    for path in folder.glob('*.json'):
        if path.name not in keep:
            try:
                path.unlink()
            except OSError:
                pass
            try:
                (folder / (path.stem + '.log')).unlink()
            except OSError:
                pass


def enqueue(kind, payload=None):
    """Queue a job, deduplicating the same kind+payload while it is still active."""
    if kind not in KINDS:
        raise ValueError('不支持的后台任务')
    payload = {} if payload is None else payload
    if not isinstance(payload, dict):
        raise ValueError('无效的任务参数')
    try:
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        raise ValueError('无效的任务参数') from None
    if len(encoded) > 4096:
        raise ValueError('任务参数过大')
    target = _normalized(payload)
    _ensure_state()
    with _queue_lock():
        existing = _all_jobs()
        for job in existing:
            if (job['status'] in ('queued', 'running') and job['kind'] == kind
                    and _normalized(job.get('payload') or {}) == target):
                return job
        job = dict(id=uuid.uuid4().hex, kind=kind, payload=json.loads(encoded), status='queued',
                   message=LABELS[kind] + '已排队', detail='', progress=0, created_at=time.time(),
                   started_at=0, ended_at=0)
        _write_job(job)
        _prune(existing + [job])
        return job


def _start_worker():
    try:
        result = subprocess.run(['systemctl', 'start', '--no-block', SERVICE],
                                capture_output=True, text=True, errors='replace', timeout=8)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('无法启动后台任务服务，请确认 huilang-apps.service 已安装') from None
    if result.returncode:
        raise RuntimeError('无法启动后台任务服务，请确认 huilang-apps.service 状态')


def _install_in_progress():
    try:
        with open(INSTALL_LOCK, 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(lock, fcntl.LOCK_UN)
    except OSError:
        return False
    return False


def submit(kind, payload=None):
    """Enqueue and wake the worker. Mirrors an active duplicate instead of queueing twice."""
    if _install_in_progress():
        raise RuntimeError('面板正在安装、更新或卸载，请稍后重试')
    job = enqueue(kind, payload)
    try:
        _start_worker()
    except RuntimeError as exc:
        with _queue_lock():
            current = _read_job(_job_path(job['id']))
            if current and current['status'] == 'queued':
                current.update(status='failed', message=str(exc)[:500],
                               ended_at=time.time())
                _write_job(current)
        raise
    return job


def public_job(job):
    result = {key: job.get(key) for key in ('id', 'kind', 'status', 'message', 'detail',
                                            'progress', 'created_at', 'started_at', 'ended_at')}
    result['progress'] = int(job.get('progress') or 0)
    result['label'] = LABELS.get(job.get('kind'), '后台任务')
    if job.get('kind') in ('domain_cert_issue', 'domain_cert_renew'):
        result['target'] = str((job.get('payload') or {}).get('id') or '')
    return result


def list_jobs(kinds=None, limit=30):
    jobs = _all_jobs()
    if kinds is not None:
        allowed = set(kinds)
        jobs = [job for job in jobs if job['kind'] in allowed]
    jobs.sort(key=lambda job: (job.get('created_at', 0), job['id']), reverse=True)
    if limit:
        jobs = jobs[:limit]
    return [public_job(job) for job in jobs]


def active_job(kinds=None):
    for job in list_jobs(kinds=kinds, limit=len(_all_jobs())):
        if job['status'] in ('queued', 'running'):
            return job
    return None


def _claim():
    with _queue_lock():
        queued = [job for job in _all_jobs() if job['status'] == 'queued']
        if not queued:
            return None
        queued.sort(key=lambda job: (job.get('created_at', 0), job['id']))
        job = queued[0]
        job.update(status='running', started_at=time.time(), progress=1,
                   message=LABELS[job['kind']] + '执行中…', detail='')
        _write_job(job)
        try:
            _log_path(job['id']).write_text('', encoding='utf-8')
            os.chmod(_log_path(job['id']), 0o600)
        except OSError:
            pass
        _append_log(job['id'], '[%s] %s 开始' % (time.strftime('%Y-%m-%d %H:%M:%S'), LABELS[job['kind']]))
        return job


def _finish(job_id, status, message, detail=''):
    with _queue_lock():
        job = _read_job(_job_path(job_id))
        if job is None:
            return
        job.update(status=status, message=clean_output(message, 500) or '任务结束',
                   detail=clean_output(detail, 3000), ended_at=time.time())
        if status == 'success':
            job['progress'] = 100
        _write_job(job)
        if status == 'success':
            _append_log(job_id, '[完成] ' + str(job['message']))
        else:
            _append_log(job_id, '[失败] ' + str(job['message']))
            if job.get('detail'):
                _append_log(job_id, job['detail'])


def _dispatch(kind, payload):
    if kind == 'install_nginx':
        import nginx_sites
        return nginx_sites.install_nginx()
    if kind == 'uninstall_nginx':
        import nginx_sites
        return nginx_sites.uninstall_nginx()
    if kind == 'install_docker':
        import docker_admin
        return docker_admin.install()
    if kind == 'uninstall_docker':
        import docker_admin
        return docker_admin.uninstall()
    if kind in ('install_fail2ban', 'uninstall_fail2ban'):
        import fail2ban_admin
        report(('准备安装 Fail2ban…' if kind == 'install_fail2ban' else '准备卸载 Fail2ban…'), 5)
        if kind == 'install_fail2ban':
            message = fail2ban_admin.install()
        else:
            message = fail2ban_admin.uninstall()
        report('检查结果…', 95)
        return message
    if kind in ('domain_cert_issue', 'domain_cert_renew'):
        import site_cert_admin
        message = (site_cert_admin.issue(payload.get('id')) if kind == 'domain_cert_issue'
                   else site_cert_admin.renew(payload.get('id')))
        if payload.get('site_id'):
            import nginx_sites
            try:
                extra = nginx_sites.apply_auto_certificate(payload.get('site_id'), payload.get('id'))
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                extra = '站点自动启用 HTTPS 失败：%s' % exc
            if extra:
                message = message + '；' + extra
        return message
    if kind == 'docker_pull':
        import docker_admin
        return docker_admin.pull_image(payload.get('image'))
    if kind == 'docker_run':
        import docker_admin
        return docker_admin.run_container(payload)
    if kind == 'docker_compose_up':
        import docker_admin
        return docker_admin.compose_up(payload.get('name'))
    if kind == 'docker_compose_down':
        import docker_admin
        return docker_admin.compose_down(payload.get('name'))
    raise ValueError('不支持的后台任务')


def _execute(job):
    try:
        message = _dispatch(job['kind'], job.get('payload') or {})
        if not isinstance(message, str) or not message.strip():
            message = LABELS.get(job['kind'], '任务') + '完成'
        _finish(job['id'], 'success', message)
    except ValueError as exc:
        _finish(job['id'], 'failed', str(exc) or '任务失败', getattr(exc, 'detail', ''))
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        _finish(job['id'], 'failed', str(exc) or '任务失败', getattr(exc, 'detail', ''))
    except Exception:  # noqa: BLE001 - a worker must survive one bad job
        traceback.print_exc()
        _finish(job['id'], 'failed', '任务执行失败，请查看服务器日志后重试', '')


def worker():
    """Drain queued jobs once. Returns True when this process held the lock."""
    state, _ = _ensure_state()
    with open(state / '.worker.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        for job in _all_jobs():
            if job['status'] == 'running':
                _finish(job['id'], 'failed', '上次任务被中断，请重试', '')
        while True:
            job = _claim()
            if job is None:
                # A submit may have queued work between the last check and exit.
                # Wait briefly and look again before letting the oneshot stop.
                time.sleep(0.3)
                job = _claim()
                if job is None:
                    break
            ACTIVE.id = job['id']
            try:
                _execute(job)
            finally:
                ACTIVE.id = None
    return True


def main(argv=None):
    args = sys.argv if argv is None else argv
    if len(args) < 2 or args[1] != 'worker':
        print('usage: component_jobs.py worker', file=sys.stderr)
        return 2
    worker()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
