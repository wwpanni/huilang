"""HuiLang maintenance: only panel-owned staging files, expired locks and certificate logs.

The browser never supplies a path, pattern, executable or shell expression.  System
logs, package caches, traffic ledgers, backups and security state are read-only.
"""
import contextlib
from datetime import datetime
import fcntl
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

import huilang_time as clock
import login_retention

MAIN = Path('/opt/huilang/main')
XRAY = Path('/usr/local/etc/xray')
TENANT = Path('/opt/huilang/limit/data')
LOG = Path('/var/log')
CERT = 'huilang-cert-issue.log'
MIB = 1024 ** 2
DAY = 86400
LABELS = {'locks': '过期登录记录', 'temp': '面板临时文件', 'cert': '证书申请日志'}
DEFAULTS = {'cert_mb': 1, 'cert_keep': 3, 'cert_days': 30, 'temp_hours': 24}
LIMITS = {'cert_mb': (1, 100), 'cert_keep': (1, 20), 'cert_days': (1, 365), 'temp_hours': (24, 720)}
LOG_DEFAULTS = {'retention_days': 30}
LOG_LIMITS = {'retention_days': (1, 3650)}
JOURNALD_FILE = Path('/etc/systemd/journald.conf.d/99-huilang-retention.conf')
STAGING = re.compile(r'\.huilang-(?:config|users|hy2_nodes|disabled_inbounds|disabled_clients|fwd|disk-policy|disk-history)\.json-[a-z0-9_]{8}\.tmp')
CERT_STAGING = re.compile(r'\.huilang-cert-[a-z0-9_]{8}\.tmp')
ARCHIVE = re.compile(re.escape(CERT) + r'\.hl-[0-9]{19}-[0-9a-f]{8}\.gz')


@contextlib.contextmanager
def staged_file(target):
    """Lock a unique same-directory file through publication; never reuse an old .tmp."""
    with tempfile.NamedTemporaryFile('w', dir=target.parent, prefix='.huilang-' + target.name + '-',
                                     suffix='.tmp', encoding='utf-8', delete=False) as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield f
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f.name)


@contextlib.contextmanager
def _mutex(name):
    fd = os.open(MAIN / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('维护或证书申请正在运行，请稍后重试') from None
        yield
    finally:
        os.close(fd)


def _read(name, default):
    try:
        with (MAIN / name).open(encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except ValueError:
        raise RuntimeError('面板维护数据格式异常，请检查设置与清理记录') from None


def _validate(data):
    if not isinstance(data, dict) or set(data) != set(LIMITS):
        raise ValueError('请填写完整的面板保留策略')
    for k, (low, high) in LIMITS.items():
        if type(data[k]) is not int or not low <= data[k] <= high:
            raise ValueError('保留策略超出允许范围')
    return data


def policy():
    return _validate(_read('disk-policy.json', DEFAULTS.copy()))


def save_policy(data):
    _validate(data)
    with _mutex('.disk.lock'), staged_file(MAIN / 'disk-policy.json') as f:
        json.dump(data, f)


def _validate_log_policy(data):
    if not isinstance(data, dict) or set(data) != set(LOG_LIMITS):
        raise ValueError('请填写完整的日志保留策略')
    for key, (low, high) in LOG_LIMITS.items():
        if type(data[key]) is not int or not low <= data[key] <= high:
            raise ValueError('日志保留时长必须在 1–3650 天之间')
    return data


def log_policy():
    return _validate_log_policy(_read('log-policy.json', LOG_DEFAULTS.copy()))


def save_log_policy(data):
    data = _validate_log_policy(data)
    days = data['retention_days']
    content = ('# Managed by HuiLang. Edit through the panel.\n'
               '[Journal]\nMaxRetentionSec=%dday\n' % days)
    with _mutex('.disk.lock'):
        JOURNALD_FILE.parent.mkdir(parents=True, exist_ok=True)
        with staged_file(JOURNALD_FILE) as handle:
            handle.write(content)
        with staged_file(MAIN / 'log-policy.json') as handle:
            json.dump(data, handle)
    try:
        subprocess.run(['systemctl', 'restart', 'systemd-journald'],
                       check=True, capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('日志保留配置已写入，但重启 journald 失败：%s' % exc) from exc
    return data


def validate_items(items):
    if (not isinstance(items, list) or not 1 <= len(items) <= len(LABELS) or
            not all(type(x) is str and x in LABELS for x in items) or len(set(items)) != len(items)):
        raise ValueError('请选择有效且不重复的面板清理项')


def volumes():
    """Cheap status poll: stat filesystems, never walk files or start a process."""
    result = {}
    for path in (Path('/'), MAIN, XRAY, TENANT, LOG, LOG / 'huilang'):
        try:
            dev = path.stat().st_dev
            if dev in result:
                result[dev]['paths'].append(str(path))
                continue
            fs = os.statvfs(path)
        except FileNotFoundError:
            continue
        except OSError:
            result[str(path)] = dict(paths=[str(path)], total=0, warning=f'{path} 无法读取磁盘状态', level=2)
            continue
        total = fs.f_blocks * fs.f_frsize
        free = max(0, fs.f_bavail * fs.f_frsize)
        used = max(0, total - fs.f_bfree * fs.f_frsize)
        # Match df: reserved blocks aren't files and aren't generally available.
        pct = 100 * used / (used + free) if used + free else 0
        inodes = 100 * (fs.f_files - max(fs.f_favail, 0)) / fs.f_files if fs.f_files else None
        level = sum(max(pct, inodes or 0) >= n for n in (70, 80, 90, 95))
        if free < 1024 * MIB:
            level = max(level, 3)
        notes = [f'空间已用 {pct:.1f}%']
        if inodes is not None and inodes >= 70:
            notes.append(f'inode 已用 {inodes:.1f}%')
        if free < 1024 * MIB:
            notes.append('可用不足 1 GiB')
        severity = ('正常', '注意', '空间不足', '严重警告', '紧急警告')[level]
        result[dev] = dict(paths=[str(path)], total=total, used=used, free=free, percent=round(pct, 1),
                           inode=None if inodes is None else round(inodes, 1), level=level, severity=severity,
                           warning=f'{path} {severity}：' + '，'.join(notes) if level else '')
    return list(result.values())


def _regular(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid():
        return info
    return None


def _directory(folder):
    info = folder.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            info.st_mode & 0o022 or folder.resolve() != folder):
        raise RuntimeError('目录所有者或权限异常，已跳过')


def _remove(path, info, clean):
    """Only remove the checked inode, and skip any file still locked by a writer."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        if os.fstat(fd) != info or _regular(path) != info:
            return False
        if clean:
            path.unlink()
        return True
    finally:
        os.close(fd)


def _locks(cfg, clean):
    counts = [login_retention.inspect_records(folder / 'login_lock.json', clean=clean)
              for folder in (XRAY, TENANT)]
    return {key: sum(r[key] for r in counts) for key in ('size', 'count', 'bytes')}


def _temporary(cfg, clean):
    size = count = amount = 0
    cutoff = time.time() - cfg['temp_hours'] * 3600
    for directory, pattern in ((XRAY, STAGING), (MAIN, STAGING), (LOG / 'huilang', CERT_STAGING)):
        _directory(directory)
        for path in directory.iterdir():
            if not pattern.fullmatch(path.name):
                continue
            info = _regular(path)
            if not info:
                continue
            size += info.st_size
            if info.st_mtime < cutoff and _remove(path, info, clean):
                count += 1
                amount += info.st_size
    return dict(size=size, count=count, bytes=amount)


def _compress(path, original):
    # tls/setup.sh holds the same mutex while writing. Publish the gzip only
    # after a complete, synced copy. On failure the original is never truncated.
    final = path.parent / f'{CERT}.hl-{time.time_ns():019d}-{uuid.uuid4().hex[:8]}.gz'
    with path.open('rb') as source, tempfile.NamedTemporaryFile(
            dir=path.parent, prefix='.huilang-cert-', suffix='.tmp', delete=False) as dest:
        tmp = Path(dest.name)
        try:
            fcntl.flock(dest, fcntl.LOCK_EX)
            with gzip.GzipFile(filename='', fileobj=dest, mode='wb', compresslevel=3) as out:
                shutil.copyfileobj(source, out, 256 * 1024)
            dest.flush()
            os.fsync(dest.fileno())
            # atime can legitimately have changed during the read.
            current = _regular(path)
            if not current or (current.st_ino, current.st_size, current.st_mtime_ns) != (
                    original.st_ino, original.st_size, original.st_mtime_ns):
                raise RuntimeError('证书日志仍在写入，请稍后重试')
            os.replace(tmp, final)
            # Ensure the new archive has a durable directory entry before removal.
            folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
            path.unlink()
        finally:
            tmp.unlink(missing_ok=True)


def _cert(cfg, clean):
    folder = LOG / 'huilang'
    _directory(folder)
    with _mutex('.cert-issue.lock') if clean else contextlib.nullcontext():
        live = folder / CERT
        active = _regular(live)
        if active is None and os.path.lexists(live):
            raise RuntimeError('证书日志类型或所有者异常')
        rotation = bool(active and active.st_size >= cfg['cert_mb'] * MIB)
        archive = sorted(((p, s) for p in folder.iterdir() if ARCHIVE.fullmatch(p.name)
                          and (s := _regular(p))), reverse=True)
        size = (active.st_size if active else 0) + sum(s.st_size for _, s in archive)
        count = amount = 0
        if rotation and clean:
            _compress(live, active)
        cutoff = time.time() - cfg['cert_days'] * DAY
        for index, (path, info) in enumerate(archive):
            if index + int(rotation) >= cfg['cert_keep'] or info.st_mtime < cutoff:
                if _remove(path, info, clean):
                    count += 1
                    amount += info.st_size
        return dict(size=size, count=count, bytes=amount, rotate=rotation)


HANDLERS = {'locks': _locks, 'temp': _temporary, 'cert': _cert}


def _meter(folder, pattern, depth=0):
    """Bounded metadata-only walk. Unreadable is distinct from zero bytes."""
    budget = 12000

    def visit(parent, remaining):
        nonlocal budget
        total = 0
        with os.scandir(parent) as entries:
            for entry in entries:
                budget -= 1
                if budget < 0:
                    raise OSError('too many entries')
                if remaining and entry.is_dir(follow_symlinks=False):
                    total += visit(entry.path, remaining - 1)
                elif entry.is_file(follow_symlinks=False) and re.fullmatch(pattern, entry.name):
                    total += entry.stat(follow_symlinks=False).st_size
        return total

    try:
        if folder.resolve() != folder:
            return None
        return visit(folder, depth)
    except FileNotFoundError:
        return 0
    except OSError:
        return None


def _unit(unit):
    try:
        proc = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, timeout=2)
        return '运行中' if not proc.returncode else '未运行或未安装'
    except (OSError, subprocess.SubprocessError):
        return '状态未知'


def _rotation(name):
    try:
        with (Path('/etc/logrotate.d') / name).open(encoding='utf-8', errors='replace') as f:
            lines = [line.split('#')[0].strip() for line in f.read(32768).splitlines()]
        if not any('/var/log/' + name + '.log' in line for line in lines):
            return '未识别独立日志规则'
        rules = [line for line in lines if re.fullmatch(r'(daily|weekly|monthly|hourly|compress|(?:rotate|size|maxsize|minsize)\s+\d+[kKMG]?)', line)]
        return '检测到规则：' + (' · '.join(rules[:5]) or '请核对系统配置')
    except OSError:
        return '未检测到标准规则，可能使用系统日志'


def _journal_policy():
    # Only surface recognized limits, never the full host configuration.
    status = 'journald ' + _unit('systemd-journald.service')
    try:
        output = subprocess.run(['systemd-analyze', 'cat-config', 'systemd/journald.conf'],
                                check=True, capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return status + ' · 无法读取轮转策略'
    keys = {'SystemMaxUse': '持久容量', 'RuntimeMaxUse': '运行容量',
            'MaxRetentionSec': '保留时间', 'MaxFileSec': '轮转周期'}
    values, journal = {}, False
    for line in output.splitlines():
        line = line.strip()
        if line.startswith('['):
            journal = line == '[Journal]'
        key, sep, value = (part.strip() for part in line.partition('='))
        if journal and sep and key in keys:
            values[key] = value if re.fullmatch(r'[0-9][0-9a-zA-Z. ]{0,39}', value) else ''
    limits = '、'.join(keys[k] + ' ' + v for k, v in values.items() if v)
    return status + ' · ' + (limits or '未识别自定义轮转限制')


def _readonly():
    def total(*sizes):
        return None if None in sizes else sum(sizes)

    journal = total(*(_meter(p, r'.*\.journal~?', 1) for p in (LOG / 'journal', Path('/run/log/journal'))))
    rows = [
        ('面板业务与账本', total(_meter(XRAY, r'(?!login_lock).*\.json'), _meter(MAIN, r'.*\.sqlite3(?:-wal|-shm)?'),
                                  _meter(TENANT, r'tenants\.json')), '主配置、用户、租户、流量与任务库，受保护'),
        ('配置备份与快照', total(_meter(XRAY, r'.*\.bak\.\d+'), _meter(MAIN, r'traffic_totals\.pre-billing\.json'),
                                 _meter(Path('/var/lib/huilang-firewall'), '.*', 2)), '不清理备份、迁移账本和防火墙快照'),
        ('系统日志', journal, _journal_policy()),
        ('UFW 日志', _meter(LOG, r'ufw\.log(?:\.\d+(?:\.gz)?)?'), _rotation('ufw')),
        ('Fail2ban 日志', _meter(LOG, r'fail2ban\.log(?:\.\d+(?:\.gz)?)?'), _rotation('fail2ban')),
        ('Fail2ban 数据库', _meter(Path('/var/lib/fail2ban'), r'fail2ban\.sqlite3(?:-.*)?'), '不修改封禁记录与保留策略'),
        ('APT 下载缓存', _meter(Path('/var/cache/apt/archives'), r'.*\.deb'), '由系统包管理器管理'),
    ]
    legacy = _meter(LOG, re.escape(CERT))
    if legacy:
        rows.append(('旧版证书申请日志', legacy, '原位置只读，新申请日志改用面板专用目录'))
    return rows


def _history():
    rows = _read('disk-history.json', [])
    if not isinstance(rows, list):
        raise RuntimeError('清理历史格式异常')
    rows = rows[:100]
    for record in rows:
        if type(record.get('at')) is int:
            record['time'] = clock.stamp(record['at'])
    return rows


def anchor_history():
    """Older releases only stored wall time. Anchor it before the zone changes."""
    with _mutex('.disk.lock'):
        rows = _history()
        changed = False
        for record in rows:
            if 'at' not in record and isinstance(record.get('time'), str):
                try:
                    dt = datetime.strptime(record['time'], '%Y-%m-%d %H:%M:%S')
                    record.update(at=clock.wall(dt, strict=True), inferred=True)
                    changed = True
                except (ValueError, OSError, OverflowError):
                    continue  # Never discard an unparseable historical entry.
        if changed:
            with staged_file(MAIN / 'disk-history.json') as f:
                json.dump(rows, f, ensure_ascii=False)


def scan():
    cfg = policy()
    rows = []
    for key, handler in HANDLERS.items():
        try:
            row = handler(cfg, False)
        except (OSError, ValueError, RuntimeError):
            row = dict(size=None, count=0, bytes=0, error='无法安全检查，请核对文件、权限与格式')
        rows.append(dict(key=key, name=LABELS[key], **row))
    readonly = _readonly()
    log_rows = [dict(name=title, size=size, note=note)
                for title, size, note in readonly if '日志' in title]
    cert = next((row for row in rows if row['key'] == 'cert'), None)
    if cert is not None:
        log_rows.append(dict(name='证书申请日志', size=cert.get('size'),
                             note='面板专用日志，按证书日志策略轮转'))
    log_total = None if any(row['size'] is None for row in log_rows) else sum(
        row['size'] for row in log_rows)
    journald = next((note for title, _, note in readonly if title == '系统日志'), '')
    return dict(volumes=volumes(), items=rows, readonly=readonly, policy=cfg, history=_history(),
                timer=_unit('huilang-maintenance.timer'), logrotate=_unit('logrotate.timer'),
                log_policy=dict(log_policy(), journald=journald),
                log_usage=dict(rows=log_rows, total=log_total),
                now=clock.stamp(time.time()), timezone=clock.zone_name())


def _run(items, source, expected=None):
    validate_items(items)
    with _mutex('.disk.lock'):
        cfg = policy()
        if expected is not None and _validate(expected) != cfg:
            raise ValueError('保留策略已经改变，请重新扫描后确认')
        history = _history()
        before = {v['paths'][0]: v['free'] for v in volumes() if v['total']}
        details, failed, changed = [], False, False
        for key in items:
            try:
                r = HANDLERS[key](cfg, True)
                rotated = r.get('rotate', False)
                changed |= bool(r['count'] or rotated)
                details.append(f"{LABELS[key]} {r['count']}" + ('，已轮转' if rotated else ''))
            except (OSError, RuntimeError, ValueError):
                details.append(LABELS[key] + '未完成，请检查权限、格式或稍后重试')
                failed = True
        after = {v['paths'][0]: v['free'] for v in volumes() if v['total']}
        delta = sum(after[k] - before[k] for k in before) if after.keys() == before.keys() and before else None
        note = '不可用' if delta is None else f'{delta / MIB:+.2f} MiB'
        message = '；'.join(details) + '。分区可用空间变化 ' + note
        ts = int(time.time())
        entry = dict(time=clock.stamp(ts), at=ts, source=source, message=message,
                     before=sum(before.values()), after=sum(after.values()), delta=delta, failed=failed)
        if changed or failed or source != '自动维护':
            with staged_file(MAIN / 'disk-history.json') as f:
                json.dump([entry] + history[:99], f, ensure_ascii=False)
        return entry


def run_manual(data):
    if not isinstance(data, dict) or set(data) != {'items', 'confirm', 'policy'} or data['confirm'] is not True:
        raise ValueError('请先扫描并确认清理项目')
    return _run(data['items'], '手动清理', _validate(data['policy']))


def run_scheduled(items):
    entry = _run(items, '计划任务')
    if entry['failed']:
        raise RuntimeError(entry['message'])
    return entry['message']


if __name__ == '__main__':
    result = _run(list(LABELS), '自动维护')
    if result['failed']:
        raise SystemExit(result['message'])
