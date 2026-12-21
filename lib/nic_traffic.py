"""Admin dashboard only. The NIC sampler and settings API share _speed_lock."""
import calendar
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
import secrets

from disk_admin import staged_file
import huilang_time as clock

# Leave room for display in any server time zone, including after a switch.
_TIME_LIMIT = 253402300800 - 86400  # 9999-12-31 00:00:00 UTC


def _rule(data, tz, now):
    """Store one-off deadlines as instants, recurring rules as local calendar fields."""
    mode = data.get('mode')
    if mode == 'boot' and set(data) == {'mode'}:
        return data
    at = data.get('at')
    if mode == 'once' and set(data) == {'mode', 'at'}:
        if now is None:  # Reading a saved, possibly completed, schedule.
            if type(at) is int and 0 < at < _TIME_LIMIT:
                return data
        elif isinstance(at, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}', at):
            try:
                target = datetime.strptime(at, '%Y-%m-%dT%H:%M').replace(tzinfo=tz)
            except ValueError:
                raise ValueError('请选择有效的日期和时间') from None
            stamp = clock.wall(target, strict=True)
            if now < stamp < _TIME_LIMIT:
                return dict(mode=mode, at=stamp)
        raise ValueError('请选择服务器当前时间之后的日期和时间')
    if mode not in ('daily', 'weekly', 'monthly'):
        raise ValueError('无效的网卡统计周期')
    fields = {'mode', 'at'} if mode == 'daily' else {'mode', 'at', 'day'}
    if set(data) != fields or not isinstance(at, str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', at):
        raise ValueError('请使用 24 小时制时间（HH:MM）')
    if 'day' in fields and (type(data['day']) is not int or not 1 <= data['day'] <= (7 if mode == 'weekly' else 31)):
        raise ValueError('请选择有效的星期或每月日期')
    return data


def _next(rule, now, tz):
    mode, at = rule['mode'], rule['at']
    if mode == 'once':
        return at if at > now else 0
    local = datetime.fromtimestamp(now, tz)
    target = local.replace(hour=int(at[:2]), minute=int(at[3:]), second=0, microsecond=0, fold=0)
    if mode == 'weekly':
        target += timedelta(days=(rule['day'] - local.isoweekday()) % 7)
    while True:
        if mode == 'monthly':
            last = calendar.monthrange(target.year, target.month)[1]
            target = target.replace(day=min(rule['day'], last))
        due = clock.wall(target)
        if due > now:
            return due
        if mode == 'monthly':
            target = target.replace(day=last) + timedelta(days=1)
        else:
            target += timedelta(days=7 if mode == 'weekly' else 1)


def _totals(nic):
    return dict(recv=sum(rx for rx, _ in nic.values()), sent=sum(tx for _, tx in nic.values()))


def _read(path):
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None
    rule = _rule(state['rule'], None, None)
    if rule['mode'] == 'boot':
        return None
    if not all(type(state[k]) is int and state[k] >= 0 for k in ('recv', 'sent', 'since', 'next')):
        raise ValueError
    if max(state['next'], state['since']) >= _TIME_LIMIT:
        raise ValueError
    if rule['mode'] == 'once' and state['next'] not in (0, rule['at']):
        raise ValueError
    if not all(isinstance(state[k], str) for k in ('boot', 'revision')) or not isinstance(state['nic'], dict):
        raise ValueError
    if not state['nic'] or not all(isinstance(pair, list) and len(pair) == 2 and
                                    all(type(n) is int and n >= 0 for n in pair) for pair in state['nic'].values()):
        raise ValueError
    if not state['next'] and (rule['mode'] != 'once' or not state['since']):
        raise ValueError
    return state


class Meter:
    def __init__(self, path):
        self.path = Path(path)
        self.saved = 0
        self.warning = ''
        self.state = None
        try:
            self.state = _read(self.path)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.warning = '网卡统计记录无法读取，请检查存档后重启主面板'
        try:
            self.boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        except OSError:
            self.boot = ''

    def _write(self, state, now):
        with staged_file(self.path) as f:
            json.dump(state or {'rule': {'mode': 'boot'}}, f, separators=(',', ':'))
        self.saved = now
        self.warning = ''

    def sample(self, nic, now):
        s = self.state
        if not nic or not s:
            return
        reboot = bool(self.boot and s['boot'] and self.boot != s['boot'])
        due = bool(s['next'] and now >= s['next'])
        checkpoint = due or reboot or s['nic'].keys() != nic.keys()
        if due:
            # Never assign an unsplittable gap to the new period. Catch up in
            # one step, even if the collector was down across many deadlines.
            s.update(recv=0, sent=0, since=now, next=_next(s['rule'], now, clock.zone()),
                     revision=secrets.token_hex(12))
        elif reboot:
            for key, value in _totals(nic).items():
                s[key] += value
        else:
            for name, (rx, tx) in nic.items():
                old_rx, old_tx = s['nic'].get(name, (rx, tx))
                checkpoint |= rx < old_rx or tx < old_tx
                s['recv'] += max(0, rx - old_rx)
                s['sent'] += max(0, tx - old_tx)
        s.update(nic=nic, boot=self.boot)
        # A worker restart on the same boot recovers the unflushed delta
        # directly from /proc/net/dev; no need to fsync every second.
        if checkpoint or abs(now - self.saved) >= 60 or self.warning:
            try:
                self._write(s, now)
            except OSError:
                self.warning = '网卡统计暂未写入磁盘，正在重试'

    def _revision(self, tz):
        return (self.state['revision'] if self.state else 'boot') + ':' + tz.key

    def change(self, data, nic, now):
        if data == {'action': 'get'}:
            return
        if data.get('action') != 'save':
            raise ValueError('无效的网卡统计操作')
        tz = clock.zone()
        if data.get('revision') != self._revision(tz):
            raise ValueError('统计周期或时区已变化，请重新打开设置')
        rule = _rule({k: v for k, v in data.items() if k not in ('action', 'revision')}, tz, now)
        s = self.state
        if not s and self.warning:
            raise RuntimeError(self.warning)
        if rule['mode'] == 'boot':
            if s:
                self._write(None, now)
                self.state = None
            return
        if not nic or (s and s['next'] and now >= s['next']):
            raise RuntimeError('正在等待有效网卡采样，请稍后重试')
        if s and rule == s['rule']:
            return
        # Changing a future plan must not zero the current card.
        base = s or dict(nic=nic, boot=self.boot, since=0, **_totals(nic))
        new = dict(base, rule=rule, next=_next(rule, now, tz), revision=secrets.token_hex(12))
        self._write(new, now)
        self.state = new

    def snapshot(self, nic, now):
        s, tz = self.state, clock.zone()
        def stamp(ts):
            return datetime.fromtimestamp(ts, tz).strftime('%Y-%m-%d %H:%M:%S') if ts else ''
        info = dict(mode='boot', since='', next='', warning=self.warning,
                    revision=self._revision(tz), timezone=tz.key, now=stamp(now))
        totals = dict(sent=None, recv=None)
        if s:
            info.update(s['rule'], since=stamp(s['since']), next=stamp(s['next']))
            if info['mode'] == 'once':
                info['at'] = stamp(info['at'])[:16].replace(' ', 'T')
            if s['next'] and now >= s['next']:
                info['warning'] = '已到重算时间，等待有效网卡采样'
            elif nic:
                totals = dict(sent=s['sent'], recv=s['recv'])
        elif nic and not self.warning:
            totals = _totals(nic)
        return dict(netTraffic=totals, nicPeriod=info)
