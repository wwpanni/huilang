"""Main-panel-only host timezone management via systemd-timedated."""
from datetime import datetime
import re
import subprocess
import time

import huilang_time as clock


def _timedate(*args):
    try:
        return subprocess.run(['/usr/bin/timedatectl', '--no-pager', '--no-ask-password', *args],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=6, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise RuntimeError('无法完成时区操作，请检查 systemd-timedated 服务、权限和 tzdata') from None


def _zones():
    names = {s for s in _timedate('list-timezones').splitlines()
             if re.fullmatch(r'[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+)*', s)}
    if not names:
        raise RuntimeError('服务器没有返回可用时区，请检查 tzdata')
    return sorted(names | {'UTC'})


def _target(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 100 or name not in _zones():
        raise ValueError('请选择服务器支持的时区')
    try:
        return clock.ZoneInfo.no_cache(name)
    except (KeyError, OSError, ValueError):
        raise ValueError('时区数据不可用，请重新选择') from None


_sync_cache = (0, None)


def _synchronized():
    global _sync_cache
    now = time.monotonic()
    if now >= _sync_cache[0]:
        try:
            result = _timedate('show', '--property=NTPSynchronized', '--value')
        except RuntimeError:
            result = ''
        _sync_cache = now + 60, {'yes': True, 'no': False}.get(result)
    return _sync_cache[1]


def _view(tz, ts):
    dt = datetime.fromtimestamp(ts, tz)
    return dict(zone=tz.key, label=clock.label(ts, tz), now=dt.strftime('%Y-%m-%d %H:%M:%S'))


def status():
    synced = _synchronized()
    return dict(_view(clock.zone(), time.time()), synced=synced)


def options():
    return dict(zones=_zones(), current=status())


def preview(name):
    target = _target(name)
    ts = time.time()
    return dict(current=_view(clock.zone(), ts), target=_view(target, ts))


def change(data, prepare, refresh):
    """Caller serializes changes with tenant writes. Never retry an ambiguous write."""
    if set(data) != {'zone', 'previous', 'confirm'} or data['confirm'] is not True:
        raise ValueError('请先预览并确认修改服务器时区')
    target = _target(data['zone']).key
    previous = clock.zone_name()
    if previous != data['previous']:
        raise ValueError('服务器时区已变化，请重新预览')
    if target == previous:
        raise ValueError('已在使用该时区')
    prepare()
    if previous != clock.zone_name():
        raise ValueError('服务器时区已变化，请重新预览')
    try:
        _timedate('set-timezone', target)
        reported = _timedate('show', '--property=Timezone', '--value')
    except RuntimeError:
        raise RuntimeError('未能确认修改结果，请刷新核对实际时区和计划任务，检查系统权限后再操作') from None
    # Some systems normalize the UTC link to Etc/UTC.
    utc = {'Etc/UTC', 'UTC'}
    for observed in (reported, clock.zone_name()):
        if observed != target and not {observed, target} <= utc:
            raise RuntimeError('系统与面板读取的时区不一致，请刷新核对时间和计划任务')
    refresh()
    return status()
