"""Shared collection interval and tenant quotas. Count upload and download once."""
import json
import os
import tempfile
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path


# The tenant service cannot read the main panel directory. This file is public
# policy only, atomically written by the administrator in the root-owned parent.
CONFIG = Path('/opt/huilang/billing.json')
GIB = 1 << 30


def _policy(seconds):
    if not str(seconds).isascii() or not str(seconds).isdigit() or not 1 <= int(seconds) <= 30:
        raise ValueError('采集间隔必须为 1–30 秒的整数')
    return dict(interval=int(seconds))


def settings():
    try:
        data = json.loads(CONFIG.read_text(encoding='utf-8'))
        return _policy(data['interval'])
    except (OSError, ValueError, KeyError, TypeError):
        return _policy(5)


def save(seconds):
    data = _policy(seconds)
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
        raise ValueError('请填写有效的总配额（至少 0.01 GB）') from None


def used_bytes(item):
    return int(item.get('used_up', 0)) + int(item.get('used_down', 0))


def _at_limit(t):
    quota = int(t.get('quota_bytes') or 0)
    return quota > 0 and used_bytes(t) >= quota


def exhausted(t):
    return bool(t.get('exhausted')) or _at_limit(t)


def usage(t, human):
    """Shared, non-sensitive values for the tenant dashboard and the admin list."""
    used, quota = used_bytes(t), int(t.get('quota_bytes') or 0)
    up, down = int(t.get('used_up', 0)), int(t.get('used_down', 0))
    pct = min(100, used * 100 // quota) if quota else 0
    full, enabled = exhausted(t), t.get('enabled', True)
    return dict(up_h=human(up), down_h=human(down),
                used_h=human(used), quota_h=human(quota) if quota else '不限',
                remaining_h=human(max(0, quota - used)) if quota else '不限',
                used_gb=used / GIB, quota_gb=round(quota / GIB, 9), pct=pct,
                exhausted=full, enabled=enabled,
                level='full' if full else 'high' if pct >= 90 else 'warn' if pct >= 80 else 'normal',
                status='已耗尽' if full else '已停用' if not enabled else
                       '即将耗尽' if pct >= 90 else '用量较高' if pct >= 80 else '正常')


def reconcile(t, *, allow_restore=False):
    """Only the administrator may release a quota hold. Leave individual switches intact."""
    before = (bool(t.get('exhausted')), t.get('enabled', True))
    if _at_limit(t) or (before[0] and not allow_restore):
        if not before[0] and not before[1]:
            t['disabled_before_quota'] = True
        t.update(exhausted=True, enabled=False)
    elif before[0] and allow_restore:
        t.update(exhausted=False, enabled=not t.pop('disabled_before_quota', False))
    return before != (bool(t.get('exhausted')), t.get('enabled', True))
