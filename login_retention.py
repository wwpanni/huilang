"""Shared, file-backed login throttling for both HuiLang panels (Linux).

Only an absent store is empty. Malformed records raise ValueError; unsafe
paths, lock failures and I/O errors raise OSError. Callers must fail closed.
"""

import fcntl
import json
import math
import os
from pathlib import Path
import secrets
import stat
import time
from contextlib import contextmanager


FAIL_TTL = 24 * 3600
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


@contextmanager
def _directory(path):
    # Pin every component, including the limitpanel-owned ancestors. Never
    # re-resolve a path string for lock, data, temporary file or rename.
    if not path.name or '..' in path.parts:
        raise ValueError('登录记录路径无效')
    fd = os.open(path.anchor or '.', _READ | os.O_DIRECTORY)
    try:
        for part in path.parent.parts:
            if part == path.anchor:
                continue
            try:
                child = os.open(part, _READ | os.O_DIRECTORY, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            os.close(fd)
            fd = child
        directory = os.fstat(fd)
        if directory.st_mode & (0o022 if directory.st_uid == 0 else 0o002):
            raise PermissionError('登录记录目录权限不安全')
        yield fd
    finally:
        os.close(fd)


def _info(directory, name):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.fstat(directory).st_uid or info.st_mode & 0o7000):
        raise PermissionError('登录记录或锁文件不安全')
    return info


def _check(directory, name, expected):
    current = _info(directory, name)
    if expected is None and current is None:
        return
    if (current is None or expected is None or not os.path.samestat(current, expected)
            or current.st_ctime_ns != expected.st_ctime_ns):
        raise OSError('登录记录或锁文件已变更，请重试')


@contextmanager
def _lock(directory, name, write):
    flags = _READ
    if _info(directory, name) is None:
        if not write:
            yield None  # Read-only scans of legacy files create no sidecar.
            return
        if os.fstat(directory).st_uid != os.geteuid():
            # The tenant service (or deployment as limitpanel) must create it.
            raise PermissionError('请先由登录记录目录所有者创建锁文件')
        flags |= os.O_CREAT
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=directory), 'rb') as lock:
        fd = lock.fileno()
        _check(directory, name, os.fstat(fd))
        fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        info = os.fstat(fd)
        _check(directory, name, info)
        yield info


def _unique_object(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError('登录记录含重复字段')
    return data


def _invalid_constant(_):
    raise ValueError('登录记录含无效数字')


def _load(directory, name, info):
    if info is None:
        return {}
    with os.fdopen(os.open(name, _READ, dir_fd=directory), 'rb') as src:
        if not os.path.samestat(info, os.fstat(src.fileno())):
            raise OSError('登录记录文件已变更，请重试')
        _check(directory, name, info)
        raw = src.read()
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                          parse_constant=_invalid_constant)
        if not isinstance(data, dict):
            raise ValueError('登录记录格式错误')
        for rec in data.values():
            if not isinstance(rec, dict) or rec.keys().isdisjoint(('fails', 'locked_until', 'until')):
                raise ValueError('登录记录格式错误')
            fails = rec.get('fails', 0)
            if type(fails) is not int or fails < 0:
                raise ValueError('登录失败次数无效')
            for field in ('locked_until', 'until', 'last_fail'):
                ts = rec.get(field, 0)
                if type(ts) not in (float, int) or ts < 0 or not math.isfinite(ts):
                    raise ValueError('登录记录时间无效')
        return data
    except (RecursionError, OverflowError):
        raise ValueError('登录记录格式错误') from None


def _save(directory, name, info, lock, payload):
    if info is None and os.fstat(directory).st_uid != os.geteuid():
        raise PermissionError('请先由目录所有者创建登录记录')
    tmp = '.login-' + secrets.token_hex(16)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, 'wb') as dst:
        created = os.fstat(fd)
        try:
            dst.write(payload)
            dst.flush()
            if info is not None:
                if (created.st_uid, created.st_gid) != (info.st_uid, info.st_gid):
                    os.fchown(fd, info.st_uid, info.st_gid)
                os.fchmod(fd, stat.S_IMODE(info.st_mode))
            os.fsync(fd)
            _check(directory, name + '.lock', lock)
            _check(directory, name, info)
            _check(directory, tmp, os.fstat(fd))
            os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            try:
                current = os.stat(tmp, dir_fd=directory, follow_symlinks=False)
                if os.path.samestat(current, created):
                    os.unlink(tmp, dir_fd=directory)
            except FileNotFoundError:
                pass
            raise


@contextmanager
def _store(path, *, write=False, optional=False):
    path = Path(path)
    name = path.name
    with _directory(path) as directory:
        if directory is None or (optional and _info(directory, name) is None):
            if write and not optional:
                raise FileNotFoundError('登录记录目录不存在')
            yield {}, None, None
            return
        with _lock(directory, name + '.lock', write) as lock:
            info = _info(directory, name)
            data = _load(directory, name, info)

            def save():
                payload = json.dumps(data, ensure_ascii=False, allow_nan=False,
                                     separators=(',', ':')).encode('utf-8')
                if write:
                    _save(directory, name, info, lock, payload)
                return len(payload)

            yield data, info, save


def _until(rec):
    return max(rec.get('locked_until', 0), rec.get('until', 0))


def _prune(data, info, now, removed_tenant=None):
    before = len(data)
    for key, rec in list(data.items()):
        until = _until(rec)
        if until > now:
            continue
        if removed_tenant and key.startswith(removed_tenant + '|'):
            del data[key]
        elif rec.get('fails', 0):
            # Both old writers left an expired deadline in place after a NEW
            # failure. File mtime bounds the last such failure conservatively.
            # Preserve that bound on the next actual write, not on every scan.
            last = rec.setdefault('last_fail', max(info.st_mtime, until))
            if now - last >= FAIL_TTL:
                del data[key]
        else:
            del data[key]
    return before - len(data)


def left(path, key):
    """Seconds still locked, including a positive fractional last second."""
    with _store(path) as (data, _, _):
        return max(0, math.ceil(_until(data.get(key, {})) - time.time()))


def fail(path, key, threshold, seconds, *, tenant=False):
    """Count one failure unless already locked. Return seconds still locked."""
    if threshold <= 0 or seconds <= 0:
        raise ValueError('登录锁定参数无效')
    with _store(path, write=True) as (data, info, save):
        now = time.time()
        pruned = _prune(data, info, now)
        rec = data.setdefault(key, {})
        if _until(rec) <= now:
            fails = rec.get('fails', 0) + 1
            rec['fails'] = 0 if fails >= threshold else fails
            rec['last_fail'] = now
            rec['until' if tenant else 'locked_until'] = now + seconds if fails >= threshold else 0
            save()
        elif pruned:
            save()
        return max(0, math.ceil(_until(rec) - now))


def clear(path, key):
    """Clear after authentication. False means a concurrent lock denies login."""
    with _store(path, write=True) as (data, info, save):
        now = time.time()
        pruned = _prune(data, info, now)
        allowed = _until(data.get(key, {})) <= now
        if allowed and key in data:
            del data[key]
            save()
        elif pruned:
            save()
        return allowed


def inspect_records(path, *, clean=False, removed_tenant=None):
    """Preview or prune. Size is the original byte size, bytes the reduction."""
    if removed_tenant is not None and (not isinstance(removed_tenant, str) or '|' in removed_tenant):
        raise ValueError('租户标识无效')
    with _store(path, write=clean, optional=True) as (data, info, save):
        size = info.st_size if info else 0
        count = _prune(data, info, time.time(), removed_tenant)
        return {'size': size, 'count': count, 'bytes': max(0, size - save()) if count else 0}
