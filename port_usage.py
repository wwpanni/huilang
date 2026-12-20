"""Shared pure port accounting and tenant-only, read-only runtime frames."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time


UNAVAILABLE = '节点端口流量统计暂不可用，未将缺失数据记为零。'
_ID = re.compile(r'[0-9a-f]{32}')


def identity(*parts):
    encoded = json.dumps(parts, separators=(',', ':'), ensure_ascii=False).encode()
    return hashlib.sha256(encoded).hexdigest()[:32]


def tenant_nodes(t):
    """Exclude disabled listeners. A service restart does not reset kernel counters."""
    for kind in ('vless', 'hy2'):
        for node in t.get(kind, []):
            if not node.get('enabled', True):
                continue
            port = int(node['port'])
            key = str(port if kind == 'vless' else node['id'])
            owner = identity('tenant', t['id'], t.get('meter_epoch', 0), kind, key,
                             port, node.get('uuid') if kind == 'vless' else None)
            yield node, kind, key, port, owner


def valid_sample(row):
    return (isinstance(row, (list, tuple)) and len(row) == 3
            and isinstance(row[0], str) and _ID.fullmatch(row[0])
            and all(type(n) is int and 0 <= n < 2**64 for n in row[1:]))


def advance(entry, owner, sample):
    """Advance the raw baseline and totals in the SAME ledger transaction.

    Only absolute counts survive a missed frame. A missing read is not a zero;
    a changed assignment, generation or rollback is never retroactively billed.
    """
    if not valid_sample(sample):
        return 0, 0, False
    new = [owner, *sample]
    old = entry.get('port_meter')
    if old == new:
        return 0, 0, False
    entry['port_meter'] = new
    if (not isinstance(old, list) or not valid_sample(old[1:]) or old[:2] != new[:2]
            or new[2] < old[2] or new[3] < old[3]):
        return 0, 0, True
    return new[2] - old[2], new[3] - old[3], True


def publish(path, group, live, settled):
    """Replace one tmpfs file. Only the panel group can read the opaque tenant rows."""
    with tempfile.NamedTemporaryFile('w', dir=Path(path).parent, delete=False) as f:
        try:
            json.dump({'live': live, 'settled': settled}, f, separators=(',', ':'), allow_nan=False)
            f.flush()
            os.fchown(f.fileno(), -1, group)
            os.fchmod(f.fileno(), 0o640)
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def _read(path, interval, field):
    try:
        at, samples, failed = json.loads(Path(path).read_text())[field]
        if (type(at) not in (int, float) or not math.isfinite(at)
                or not 0 <= time.monotonic() - at < 3 * interval
                or not isinstance(samples, dict) or type(failed) is not bool
                or not all(_ID.fullmatch(k) and valid_sample(v) for k, v in samples.items())):
            raise ValueError('invalid or stale meter frame')
        return at, samples, UNAVAILABLE if failed else ''
    except (OSError, KeyError, TypeError, ValueError, OverflowError):
        # Use one stable timestamp per missing interval so a 250 ms cache poll
        # never generates four new historical points per second.
        return (time.monotonic() // interval) * interval, {}, UNAVAILABLE


def read_frame(path, interval):
    return _read(path, interval, 'live')


def read_settlement(path, interval):
    return _read(path, interval, 'settled')


class Cadence:
    """Absolute counters accumulate without a disk write between settlements."""
    def __init__(self):
        self.previous = {}
        self.settled = None
        self.had_tenants = False

    def due(self, at, samples, interval):
        # Checkpoint a new assignment or a reset immediately, even between bills.
        # Otherwise a counter could reset and pass its old value before the next bill.
        if (self.settled is None or at - self.settled[0] >= interval - .001
                or samples.keys() != self.previous.keys()):
            return True
        for owner, (gen, up, down) in samples.items():
            old_gen, old_up, old_down = self.previous[owner]
            if gen != old_gen or up < old_up or down < old_down:
                return True
        return False

    def commit(self, live, samples, due):
        self.previous = samples
        self.had_tenants = bool(live[1])
        if due:
            self.settled = live
