"""Server calendar shared by both panels and background services.

Read the host's TZif rather than the worker's cached libc timezone or the
browser's location. Only calendar arithmetic uses wall time; durations and
persisted instants remain Unix seconds.
"""
from datetime import datetime
from functools import lru_cache
import os
from pathlib import Path
import stat
import time

try:
    from zoneinfo import ZoneInfo
except ImportError:  # Ubuntu 20.04 / Python 3.8
    from backports.zoneinfo import ZoneInfo


LOCALTIME = Path('/etc/localtime')
ZONE_ROOT = Path('/usr/share/zoneinfo')


@lru_cache(maxsize=4)
def _load(path, identity, is_link):
    # timedatectl replaces the symlink, tzdata may replace its target. Re-open
    # the rules in either case, without modifying global TZ in threaded workers.
    link = Path(os.path.abspath(path.parent / os.readlink(path))) if is_link else path
    try:
        name = str(link.relative_to(ZONE_ROOT))
    except ValueError:
        name = 'localtime'
        # Some older images copy the file. Do not trust stale /etc/timezone.
        try:
            hint = Path('/etc/timezone').read_text().strip()
            target = (ZONE_ROOT / hint).resolve()
            target.relative_to(ZONE_ROOT)
            if hint and not hint.startswith('/') and '..' not in hint and target.is_file() and target.read_bytes() == link.read_bytes():
                name = hint
        except (ValueError, OSError):
            pass
    with link.open('rb') as file:
        return ZoneInfo.from_file(file, key=name)


def _identity():
    source = LOCALTIME.lstat()
    is_link = stat.S_ISLNK(source.st_mode)
    target = LOCALTIME.stat() if is_link else source
    return (source.st_ino, target.st_ino, target.st_mtime_ns), is_link


def zone():
    try:
        return _load(LOCALTIME, *_identity())
    except (OSError, ValueError, RuntimeError):
        return ZoneInfo('UTC')


def revision(tz=None):
    try:
        identity, _ = _identity()
    except OSError:
        identity = ()
    return ':'.join([(tz or zone()).key, *map(str, identity)])


def zone_name():
    return zone().key


def label(ts=None, tz=None):
    tz = tz or zone()
    offset = datetime.fromtimestamp(time.time() if ts is None else ts, tz).strftime('%z')
    return f'{tz.key}（UTC{offset[:3]}:{offset[3:5]}）'


def stamp(ts):
    return datetime.fromtimestamp(ts, zone()).strftime('%Y-%m-%d %H:%M:%S')


def wall(dt, strict=False):
    """Use the first occurrence of a fold. Reject explicit times in a gap;
    recurring schedules move forward by the gap, not to the previous day.
    """
    local = dt.replace(tzinfo=dt.tzinfo or zone(), fold=0, microsecond=0)
    ts = int(local.timestamp())
    if strict and datetime.fromtimestamp(ts, local.tzinfo) != local:
        raise ValueError('该时间在当前时区不存在，请避开夏令时跳转时段')
    return ts
