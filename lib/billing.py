"""Shared collection interval, tenant quotas, deadlines and paid renewals."""
import calendar
import hashlib
import json
import os
import tempfile
import time
from datetime import datetime
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path

import huilang_time as clock


# The tenant service cannot read the main panel directory. This file is public
# policy only, atomically written by the administrator in the root-owned parent.
CONFIG = Path('/opt/huilang/billing.json')
GIB = 1 << 30
TERMS = ('1m', '3m', '6m', '12m')
LEGACY_ZONE = 'Asia/Shanghai'  # Pre-timezone ledgers recorded +08 calendar days.
MAX_TIME = 253402300799  # Last representable UTC second, independent of host zone.


def _policy(seconds, sample_interval=1, show_tenant_totals=False):
    for value in (seconds, sample_interval):
        if not str(value).isascii() or not str(value).isdigit() or not 1 <= int(value) <= 30:
            raise ValueError('采集和计费间隔必须为 1–30 秒的整数')
    if int(seconds) < int(sample_interval):
        raise ValueError('统计/计费时间间隔不能小于实时流量采集间隔')
    # Legacy settings and non-boolean values must never opt tenants in.
    return dict(interval=int(seconds), sample_interval=int(sample_interval),
                show_tenant_totals=show_tenant_totals is True)


def settings():
    try:
        data = json.loads(CONFIG.read_text(encoding='utf-8'))
        return _policy(data['interval'], data.get('sample_interval', 1), data.get('show_tenant_totals'))
    except (OSError, ValueError, KeyError, TypeError):
        return _policy(5)


def save(seconds, sample_interval=1, *, show_tenant_totals=False):
    data = _policy(seconds, sample_interval, show_tenant_totals)
    with tempfile.NamedTemporaryFile('w', dir=CONFIG.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            json.dump(data, f)
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
            os.replace(tmp, CONFIG)
        finally:
            tmp.unlink(missing_ok=True)


def interval():
    return settings()['interval']


def quota_bytes(text):
    try:
        if not text or len(text) > 64:
            raise ValueError
        with localcontext() as ctx:
            ctx.prec = 80
            gb = Decimal(text)
            if not gb.is_finite() or not Decimal('0.01') <= gb < 2**33:
                raise ValueError
            return int(gb * GIB)
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError('请填写有效的流量配额（至少 0.01 GB）') from None


def used_bytes(item):
    return int(item.get('used_up', 0)) + int(item.get('used_down', 0))


def retire_legacy_nodes(t):
    """Retire old forwarding rules once, even if the admin resets usage first."""
    grants = t.get('allowed_protocols')
    if isinstance(grants, list) and 'fwd' in grants:
        t['allowed_protocols'] = [k for k in grants if k != 'fwd']
    rules = t.pop('fwd', [])
    if not rules:
        return
    # The tenant total already includes these bytes. Move only their breakdown
    # to the deleted-node ledger; never read the archived rules as live usage.
    t.setdefault('retired_fwd', []).extend(rules)
    for direction in ('up', 'down'):
        key = 'retired_' + direction
        t[key] = int(t.get(key, 0)) + sum(int(r.get('used_' + direction, 0)) for r in rules)


def _at_limit(t):
    quota = int(t.get('quota_bytes') or 0)
    return quota > 0 and used_bytes(t) >= quota


def exhausted(t):
    return bool(t.get('exhausted')) or _at_limit(t)


def _deadline(t):
    # Existing accounts have no deadline. Never treat malformed data as unlimited.
    stamp = t.get('expires_at', 0)
    return stamp if type(stamp) is int and 0 <= stamp <= MAX_TIME else -1


def expired(t):
    stamp = _deadline(t)
    return bool(t.get('expired')) or (stamp != 0 and stamp <= time.time())


def validity(mode, until):
    """Validate the admin's choice. Relative terms are applied under the tenant lock."""
    if mode == 'unlimited':
        return 0
    if mode in TERMS:
        return mode
    if mode == 'custom':
        try:
            stamp = clock.wall(datetime.strptime(until, '%Y-%m-%dT%H:%M'), strict=True)
        except (TypeError, ValueError, OverflowError, OSError):
            raise ValueError('请填写有效的到期日期和时间（%s），避开夏令时跳过的时段' % clock.zone_name()) from None
        if stamp > MAX_TIME:
            raise ValueError('到期时间超出范围，请指定日期')
        if stamp <= time.time():
            raise ValueError('到期时间必须晚于当前时间')
        return stamp
    raise ValueError('请选择有效的租户有效期')


def renewal_time(text):
    """Parse the optional future reset instant chosen during a renewal."""
    try:
        stamp = clock.wall(datetime.strptime(text, '%Y-%m-%dT%H:%M'), strict=True)
    except (TypeError, ValueError, OverflowError, OSError):
        raise ValueError('请填写有效的流量重置日期和时间（%s），避开夏令时跳过的时段' % clock.zone_name()) from None
    if stamp > MAX_TIME:
        raise ValueError('流量重置时间超出范围，请指定日期')
    if stamp <= time.time():
        raise ValueError('流量重置时间必须晚于当前时间')
    return stamp


def monthly_reset_rule(day_text, time_text):
    """Validate the recurring monthly reset day (1-31) and HH:MM clock."""
    try:
        if isinstance(day_text, bool):
            raise ValueError
        day = int(str(day_text).strip())
    except (TypeError, ValueError):
        raise ValueError('请选择 1–31 之间的每月重置日') from None
    if not 1 <= day <= 31:
        raise ValueError('请选择 1–31 之间的每月重置日')
    try:
        rule = datetime.strptime(str(time_text).strip(), '%H:%M')
    except (TypeError, ValueError):
        raise ValueError('请填写有效的重置时间（HH:MM）') from None
    return day, rule.strftime('%H:%M:00')


def _next_monthly_reset(day, time_text, now):
    """First occurrence of the selected day/time strictly after now."""
    zone = clock.zone()
    try:
        hour, minute, _ = map(int, time_text.split(':'))
        current = datetime.fromtimestamp(int(now), zone)
    except (ValueError, OverflowError, OSError):
        raise ValueError('流量重置时间超出显示范围，请指定日期') from None
    for add in (0, 1):
        years, month0 = divmod(current.month - 1 + add, 12)
        year = current.year + years
        month = month0 + 1
        if year > 9999:
            break
        target_day = min(day, calendar.monthrange(year, month)[1])
        try:
            local = current.replace(year=year, month=month, day=target_day,
                                    hour=hour, minute=minute, second=0, microsecond=0)
            stamp = clock.wall(local)
        except (ValueError, OverflowError, OSError):
            raise ValueError('流量重置时间超出显示范围，请指定日期') from None
        if stamp > now:
            return stamp, dict(zone=zone.key, day=day,
                               time='%02d:%02d:00' % (hour, minute))
    raise ValueError('流量重置时间超出显示范围，请指定日期')


def _month_at(base, months, day):
    """Clamp only this occurrence; the nominal wall clock survives a DST gap."""
    years, month = divmod(base.month - 1 + months, 12)
    year, month = base.year + years, month + 1
    if year > 9999:
        return MAX_TIME + 1  # No representable deadline after this month.
    day = min(day, calendar.monthrange(year, month)[1])
    return clock.wall(base.replace(year=year, month=month, day=day))


def _months(base, local):
    return (local.year - base.year) * 12 + local.month - base.month


def _after(base, day, now):
    """First anniversary strictly after now, even after several months offline."""
    local = datetime.fromtimestamp(int(now), base.tzinfo)
    months = _months(base, local)
    at = _month_at(base, months, day)
    return at if at > now else _month_at(base, months + 1, day)


def _calendar(base, day):
    return dict(zone=base.tzinfo.key, day=day, time=base.strftime('%H:%M:%S'))


def _current_calendar(t):
    return dict(zone=t.get('quota_zone', LEGACY_ZONE), day=t.get('quota_day'), time=t.get('quota_time'))


def _anchor(stamp, schedule, zone):
    """Reuse a matching anniversary; never force a foreign day onto a new date."""
    base = datetime.fromtimestamp(stamp, zone)
    day = schedule.get('day')
    if type(day) is int and 1 <= day <= 31:
        nominal = base
        if schedule.get('time') and schedule.get('zone', LEGACY_ZONE) == zone.key:
            try:
                h, m, s = map(int, schedule['time'].split(':'))
                nominal = base.replace(hour=h, minute=m, second=s)
            except (AttributeError, TypeError, ValueError, OverflowError):
                pass
        if _month_at(nominal, 0, day) == stamp:
            return nominal, day
    return base, base.day


def _schedule(t, base, day, at):
    t.update(quota_zone=base.tzinfo.key, quota_day=day, quota_time=base.strftime('%H:%M:%S'), quota_next=at)


def ensure_monthly(t, *, now=None):
    """Migrate old timed accounts under lock without retroactively clearing usage."""
    end = _deadline(t)
    if end <= 0 or 'quota_next' in t or not t.get('quota_bytes'):
        return False
    now = int(time.time()) if now is None else now
    if end <= now:
        return False
    queue = _resets(t)
    anchor = queue[0]['at'] if queue else end
    # The first inferred boundary belongs to the old ledger. Change zones only
    # when it actually falls due, just as for an explicitly stored quota_next.
    try:
        base = datetime.fromtimestamp(anchor, clock.ZoneInfo(LEGACY_ZONE))
    except OverflowError:
        # Such an instant could not have belonged to the original +08 range.
        # Do not invent a schedule or fail the entire collector on that row.
        return False
    _schedule(t, base, base.day, _after(base, base.day, now))
    return True


def _renewal_anchor(t, end, zone):
    schedule = t.get('expiry_calendar')
    if not isinstance(schedule, dict):
        queue = _resets(t)
        schedule = queue[-1] if queue else _current_calendar(t)
    return _anchor(end, schedule, zone)


def set_validity(t, term, *, now=None):
    if now is None:
        now = int(time.time())
    end = _deadline(t)
    zone = clock.zone()
    start = datetime.fromtimestamp(now, zone)
    if isinstance(term, str):
        try:
            base, day = _renewal_anchor(t, end, zone) if end > now else (start, start.day)
        except OverflowError:
            raise ValueError('到期时间超出范围，请指定日期') from None
        term = _month_at(base, int(term[:-1]), day)
        expiry_calendar = _calendar(base, day)
    elif term:
        try:
            deadline = datetime.fromtimestamp(term, zone)
        except (OverflowError, ValueError, OSError):
            raise ValueError('到期时间超出范围，请指定日期') from None
        expiry_calendar = _calendar(deadline, deadline.day)
    if term > MAX_TIME:
        raise ValueError('到期时间超出范围，请指定日期')
    if term and term <= now:
        raise ValueError('到期时间必须晚于当前时间')
    if not term:
        for key in ('quota_next', 'quota_day', 'quota_zone', 'quota_time', 'quota_resets',
                    'quota_bridge', 'expiry_calendar'):
            t.pop(key, None)
    else:
        if end <= now:
            t.pop('quota_bridge', None)
            _schedule(t, start, start.day, _month_at(start, 1, start.day))
        else:
            ensure_monthly(t, now=now)
        t['expiry_calendar'] = expiry_calendar
    t['expires_at'] = term


def reset_usage(t):
    # Keep raw process baselines: only the ledger is period-specific. Reject
    # any sample that was already in flight when the period changed.
    t.update(used_up=0, used_down=0, retired_up=0, retired_down=0,
             meter_epoch=t.get('meter_epoch', 0) + 1)
    for kind in ('vless', 'hy2'):
        for node in t.get(kind, []):
            node.update(used_up=0, used_down=0)
            for client in node.get('clients', []):
                client.update(used_up=0, used_down=0)
    reconcile(t, allow_restore=True)


def _resets(t):
    """Only honor ordered quota changes strictly before the final expiry."""
    queue = t.get('quota_resets')
    if not queue or not isinstance(queue, list):
        return []
    end, last = _deadline(t), 0
    for item in queue:
        if not isinstance(item, dict):
            return []
        at, quota = item.get('at'), item.get('quota_bytes')
        if 'day' in item and not (type(item['day']) is int and 1 <= item['day'] <= 31):
            return []
        if not (type(at) is int and last < at < end and type(quota) is int and 0 < quota < 2**63):
            return []
        last = at
    return queue


def next_reset(t):
    """Monthly refills reuse the current quota. A prepaid change wins at a tie."""
    queue = _resets(t)
    paid = queue[0] if queue else None
    at, day = t.get('quota_next'), t.get('quota_day')
    if (type(at) is int and 0 < at < _deadline(t) and type(day) is int and 1 <= day <= 31
            and (not paid or at < paid['at'])):
        return dict(at=at, quota_bytes=int(t.get('quota_bytes') or 0))
    return paid


def reset_due(t):
    item = next_reset(t)
    return bool(item and item['at'] <= time.time())


def _set_next_quota(t, quota):
    """Edit the nearest reset without moving its day or any later prepaid change."""
    item = next_reset(t)
    if not item or expired(t):
        raise ValueError('没有可调整的下次重置，请先续期')
    if not (type(quota) is int and GIB // 100 <= quota < 2**63):
        raise ValueError('重置后流量必须至少为 0.01 GB')
    if abs(item['quota_bytes'] - quota) <= 1:
        return
    queue = _resets(t)
    if queue and queue[0]['at'] == item['at']:
        # This may be a prepaid plan with a different billing day.
        queue[0]['quota_bytes'] = quota
    else:
        change = dict(at=item['at'], quota_bytes=quota, **_current_calendar(t))
        t['quota_resets'] = [change, *queue]


def _set_monthly_schedule(t, day, time_text, now):
    """Reschedule recurring refills without touching quota, expiry or usage."""
    if _deadline(t) <= now:
        raise ValueError('已到期的租户请先续期，再调整每月重置日和时间')
    first, schedule = _next_monthly_reset(day, time_text, now)
    queue = _resets(t)
    for item in queue:
        item.update({key: schedule[key] for key in ('zone', 'day', 'time')})
        item['reanchor'] = True
    t.update(quota_zone=schedule['zone'], quota_day=schedule['day'],
             quota_time=schedule['time'], quota_next=first)
    t.pop('quota_bridge', None)
    return first


def _advance(t, stamp, schedule, now):
    """Switch calendars at a real reset, without creating a second last month."""
    zone = clock.zone()
    if schedule.get('reanchor'):
        # An explicitly chosen monthly rule survives a paid switch even when
        # its day does not match the switch instant itself.
        try:
            day = schedule.get('day')
            if type(day) is not int or not 1 <= day <= 31:
                raise ValueError
            hour, minute, second = map(int, str(schedule.get('time', '')).split(':'))
            base = datetime.fromtimestamp(stamp, zone).replace(
                hour=hour, minute=minute, second=second, microsecond=0)
        except (TypeError, ValueError, OverflowError, OSError):
            base, day = _anchor(stamp, schedule, zone)
    else:
        base, day = _anchor(stamp, schedule, zone)
    at = _after(base, day, now)
    queue = _resets(t)
    stop = queue[0]['at'] if queue else _deadline(t)
    bridge = t.pop('quota_bridge', None)
    anniversary = bridge.get('anniversary') if isinstance(bridge, dict) and bridge.get('stop') == stop else None
    if type(anniversary) is not int or not stamp < anniversary <= MAX_TIME:
        anniversary = stop
    if schedule.get('zone', LEGACY_ZONE) != zone.key:
        # A fixed prepaid switch / expiry may be the Nth old anniversary.
        # In the new zone that same anniversary can arrive hours or even days
        # earlier (DST, month end). Use the fixed instant, not both. Never
        # suppress an intentionally different custom date based on proximity.
        try:
            old_zone = clock.ZoneInfo(schedule.get('zone', LEGACY_ZONE))
            old, old_day = _anchor(stamp, schedule, old_zone)
            months = _months(old, datetime.fromtimestamp(anniversary, old_zone))
            if months > 0 and _month_at(old, months, old_day) == anniversary:
                anniversary = _month_at(base, months, day)
        except (KeyError, TypeError, ValueError, OverflowError):
            anniversary = stop  # Old timezone no longer installed or representable.
    if at == anniversary and at < stop:
        at = stop
    elif at < stop and anniversary != stop:
        # Keep the translated anniversary even if it lands later than the fixed
        # date: another timezone change could move it earlier again.
        t['quota_bridge'] = dict(stop=stop, anniversary=anniversary)
    _schedule(t, base, day, at)


def apply_due(t, *, now=None):
    """Advance the monthly cursor and any paid changes in one locked ledger reset."""
    if now is None:
        now = time.time()
    item = next_reset(t)
    if not item or item['at'] > now:
        return False
    queue = _resets(t)
    due = 0
    while due < len(queue) and queue[due]['at'] <= now:
        due += 1
    schedule = _current_calendar(t)
    if due:
        item = queue[due - 1]
        t['quota_bytes'] = item['quota_bytes']
        schedule = item
        if due == len(queue):
            t.pop('quota_resets')
        else:
            t['quota_resets'] = queue[due:]
    _advance(t, item['at'], schedule, now)
    reset_usage(t)
    return True


def _stamp(at):
    try:
        return clock.stamp(at)
    except (ValueError, OverflowError, OSError):
        # Changing zones can push a valid stored instant past local year 9999.
        return '超出显示范围'


def _gb(quota):
    return round(quota / GIB, 9)


def _revision(t):
    # A second submission of the same form must not buy another term. Ordinary
    # traffic samples do not invalidate an open dialog.
    state = [_deadline(t), expired(t), t.get('quota_bytes'), t.get('meter_epoch'),
             t.get('quota_next'), _current_calendar(t), _resets(t), t.get('expiry_calendar'),
             t.get('quota_bridge'), clock.zone_name()]
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()[:24]


def adjust_quota(t, quota, term, renewal, expected=None, *, next_quota=None, renewal_at=None,
                 monthly_day=None, monthly_time=None):
    """Apply one admin edit. Missing renewal choice on older clients means keep."""
    now = int(time.time())
    apply_due(t, now=now)
    if expected is not None and expected != _revision(t):
        raise ValueError('配额或有效期已变化，请刷新后核对，勿重复续期')
    if renewal not in ('reset', 'immediate', 'date', 'keep') or (renewal != 'keep' and term in (None, 0)):
        raise ValueError('请在续期时选择有效的流量处理方式')
    if renewal == 'immediate' and not expected:
        raise ValueError('请刷新后核对当前套餐，再选择流量立刻重置')
    monthly = monthly_day is not None or monthly_time is not None
    if monthly:
        day, hhmm = monthly_reset_rule(monthly_day, monthly_time)
    if monthly and term == 0:
        raise ValueError('改为不限时后不再按月重置，不能设置每月重置日和时间')
    if renewal == 'date' and not expected:
        raise ValueError('请刷新后核对当前套餐，再选择指定日期重置')
    if renewal == 'date' and not monthly and (renewal_at is None or type(renewal_at) is not int):
        raise ValueError('请选择每月重置日和时间')
    if next_quota is not None and (not expected or term is not None):
        raise ValueError('请刷新后选择「保持原有效期」调整下次重置后的流量')
    end, old = _deadline(t), int(t.get('quota_bytes') or 0)
    if renewal == 'immediate' or (renewal == 'reset' and end <= now):
        # Use a fresh calendar, not the old expiry, anniversary or prepaid queue.
        # Validate the new term before replacing any pending changes.
        plan = {}
        set_validity(plan, term, now=now)
        t.pop('quota_resets', None)
        t.pop('quota_bridge', None)
        t.update(plan, quota_bytes=quota)
        if monthly:
            _set_monthly_schedule(t, day, hhmm, now)
        reset_usage(t)
        reconcile(t, renew=True)
        return '已清零用量，每月 %s GB。有效期：%s 至 %s（%s）。' % (
            _gb(quota), _stamp(now), _stamp(_deadline(t)), clock.zone_name())

    queue = _resets(t)
    ensure_monthly(t, now=now)
    if renewal == 'date':
        if end <= now:
            raise ValueError('已到期的租户请在续期时选择流量立刻重置')
        plan = dict(t)
        set_validity(plan, term, now=now)
        new_end = _deadline(plan)
        if new_end <= end:
            raise ValueError('提前续期的新到期时间必须晚于原到期时间')
        if monthly:
            first, schedule = _next_monthly_reset(day, hhmm, now)
            if first >= new_end:
                raise ValueError('指定的每月重置日和时间必须早于续期后的到期时间')
        else:
            first, schedule = renewal_at, None
            if not (now < renewal_at < new_end):
                raise ValueError('流量重置时间必须晚于当前时间且早于续期后的到期时间')
        if any(item['at'] == first for item in queue):
            raise ValueError('流量重置时间与已安排的重置时间重合，请选择其他日期')
        if not monthly:
            zone = clock.zone()
            try:
                selected = datetime.fromtimestamp(renewal_at, zone)
            except (OverflowError, OSError, ValueError):
                raise ValueError('流量重置时间超出显示范围，请指定日期') from None
            schedule = _calendar(selected, selected.day)
        set_validity(t, term, now=now)
        t['quota_resets'] = sorted(
            queue + [dict(at=first, quota_bytes=quota, **schedule)],
            key=lambda item: item['at'],
        )
        reconcile(t, renew=True)
        if monthly:
            return '已续期至 %s，下次 %s 起每月 %s GB，每月 %s 日 %s 重置（%s）。' % (
                _stamp(_deadline(t)), _stamp(first), _gb(quota), day, hhmm[:5], clock.zone_name())
        return '已续期至 %s，%s 起清零并每月 %s GB（%s）。' % (
            _stamp(_deadline(t)), _stamp(first), _gb(quota), clock.zone_name())
    if renewal == 'reset':
        if monthly:
            _first, schedule = _next_monthly_reset(day, hhmm, now)
            schedule = {**schedule, 'reanchor': True}
        else:
            try:
                schedule = _calendar(*_renewal_anchor(t, end, clock.zone()))
            except OverflowError:
                raise ValueError('到期时间超出范围，请指定日期') from None
    if term is not None:
        set_validity(t, term, now=now)
    if renewal == 'reset':
        if _deadline(t) <= end:
            raise ValueError('提前续期的新到期时间必须晚于原到期时间')
        # Store only the paid change, not one record per month. Current monthly
        # refills continue unchanged until the new rate takes effect.
        t['quota_resets'] = queue + [dict(at=end, quota_bytes=quota, **schedule)]
        reconcile(t, renew=True)
        return '已续期至 %s，本期不变，%s 起每月 %s GB（%s）。' % (
            _stamp(_deadline(t)), _stamp(end), _gb(quota), clock.zone_name())

    # A shorter absolute deadline can cancel future periods but cannot create
    # a reset at the new final expiry. Removing the deadline removes all dates.
    if term is not None and queue:
        remaining = [item for item in queue if item['at'] < _deadline(t)]
        if remaining:
            t['quota_resets'] = remaining
        else:
            t.pop('quota_resets', None)
    schedule_changed = False
    if monthly and (t.get('quota_day') != day or t.get('quota_time') != hhmm):
        _set_monthly_schedule(t, day, hhmm, now)
        schedule_changed = True
    if abs(quota - old) > 1:  # Ignore one-byte rounding from displaying GB.
        t['quota_bytes'] = quota
    if next_quota is not None:
        # Resolve the reset after applying the current quota: a one-month
        # top-up should not silently become the next month's allowance too.
        _set_next_quota(t, next_quota)
    reconcile(t, allow_restore=quota > old, renew=term is not None)
    if next_quota is not None:
        item = next_reset(t)
        note = ('；每月重置日和时间已设为每月 %d 日 %s' % (day, hhmm[:5])) if schedule_changed else ''
        return '已保存，本期已用流量不变。%s（%s）重置后流量：%s GB%s。' % (
            _stamp(item['at']), clock.zone_name(), _gb(item['quota_bytes']), note)
    note = ('；每月重置日和时间已设为每月 %d 日 %s' % (day, hhmm[:5])) if schedule_changed else ''
    return '已保存配额和有效期，保留已用流量' + note + '。'


def admin_usage(t, human):
    queue = _resets(t)
    view = usage(t, human)
    day, dates = None, {}
    end = _deadline(t)
    if end > 0 and not view['expired']:
        try:
            base, day = _renewal_anchor(t, end, clock.zone())
            for term in TERMS:
                at = _month_at(base, int(term[:-1]), day)
                dates[term] = _stamp(at) if at <= MAX_TIME else ''
        except OverflowError:
            dates = dict.fromkeys(TERMS, '')
    calendar = _current_calendar(t)
    reset_day = calendar.get('day')
    reset_time = calendar.get('time')
    if not (type(reset_day) is int and 1 <= reset_day <= 31):
        item = next_reset(t)
        reset_day = item.get('day') if item else None
        reset_time = item.get('time') if item else None
    if type(reset_day) is not int or not 1 <= reset_day <= 31:
        reset_day = reset_time = None
    elif not isinstance(reset_time, str) or len(reset_time) < 5:
        reset_time = None
    else:
        reset_time = reset_time[:5]
    if reset_day is None or reset_time is None:
        try:
            local = datetime.fromtimestamp(int(time.time()), clock.zone())
        except (OverflowError, OSError, TypeError, ValueError):
            pass
        else:
            reset_day = reset_day or local.day
            reset_time = reset_time or local.strftime('%H:%M')
    return dict(view, revision=_revision(t), renewal_day=day, renewal_dates=dates,
                reset_count=len(queue), last_reset=_stamp(queue[-1]['at']) if queue else '',
                renewal_gb=_gb(queue[-1]['quota_bytes']) if queue else None,
                reset_day=reset_day, reset_time=reset_time)


def usage(t, human):
    """Shared, non-sensitive values for the tenant dashboard and the admin list."""
    used, quota = used_bytes(t), int(t.get('quota_bytes') or 0)
    up, down = int(t.get('used_up', 0)), int(t.get('used_down', 0))
    pct = min(100, used * 100 // quota) if quota else 0
    full, late = exhausted(t), expired(t)
    enabled = t.get('enabled', True) and not late
    stamp = _deadline(t)
    expiry = _stamp(stamp) if stamp > 0 else '时间异常' if stamp < 0 else '不限时'
    refill = None if late else next_reset(t)
    next_at = _stamp(refill['at']) if refill else ''
    next_gb = _gb(refill['quota_bytes']) if refill else None
    if next_gb is not None and next_gb.is_integer():
        next_gb = int(next_gb)
    reset_note = '下次重置：%s · 重置后流量：%s GB/月' % (next_at, next_gb) if refill else ''
    return dict(up_h=human(up), down_h=human(down),
                used_h=human(used), quota_h=human(quota) if quota else '不限',
                remaining_h=human(max(0, quota - used)) if quota else '不限',
                used_gb=used / GIB, quota_gb=_gb(quota), pct=pct,
                next_reset=next_at, next_quota_gb=next_gb, reset_note=reset_note,
                exhausted=full, enabled=enabled, expired=late, expiry=expiry,
                level='expired' if late else 'full' if full else 'high' if pct >= 90 else 'warn' if pct >= 80 else 'normal',
                status='已到期' if late else '已耗尽' if full else '已停用' if not enabled else
                       '即将耗尽' if pct >= 90 else '用量较高' if pct >= 80 else '正常')


def reconcile(t, *, allow_restore=False, renew=False):
    """Release quota and expiry holds independently. Preserve a prior manual stop."""
    was_full, was_late = bool(t.get('exhausted')), bool(t.get('expired'))
    was_enabled = t.get('enabled', True)
    full = _at_limit(t) or (was_full and not allow_restore)
    # A time correction or traffic reset must not silently renew a suspended tenant.
    if renew:
        t.pop('expired', None)
    late = expired(t)
    if late:
        t['expired'] = True
    if full or late:
        if not (was_full or was_late or was_enabled):
            t['disabled_before_quota'] = True
        t.update(exhausted=full, enabled=False)
    elif was_full or was_late:
        t.update(exhausted=False, enabled=not t.pop('disabled_before_quota', False))
    return (was_full, was_late, was_enabled) != (full, late, t.get('enabled', True))
