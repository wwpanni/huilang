"""One short live cache per stream, one asynchronous archive per panel worker.

Only the administrator replaces the shared, non-secret policy. Each worker
opens its own database as its own service user; it never opens the other one.
"""
import atexit
from collections import deque
from datetime import datetime
import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tempfile
import threading
import time
import weakref

import huilang_time as clock
import speed_store


DURATIONS = (300, 1800, 3600, 10800, 21600, 43200, 86400, 259200, 604800)
_DEFAULT = dict(background=True, retention=86400, generation='initial', floor=0)
_STORAGE_ERRORS = (OSError, sqlite3.Error, ValueError)


def _validate(background, retention):
    if type(background) is not bool or type(retention) is not int or retention not in DURATIONS:
        raise ValueError('请选择有效的后台采集开关和历史保留时长')


def _write_policy(path, data):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            json.dump(data, out)
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _cutoff(policy, now_ms):
    return max(policy['floor'], now_ms - policy['retention'] * 1000)


def _field(args, name, default, low, high):
    value = str(args.get(name, default))
    if not (1 <= len(value) <= 15 and value.isascii() and value.isdecimal() and low <= int(value) <= high):
        raise ValueError('网速查询范围或精度无效')
    return int(value)


def _label(ms, zone):
    return datetime.fromtimestamp(ms / 1000, zone).strftime('%Y-%m-%d %H:%M:%S')


class Archive:
    def __init__(self, path, config):
        self.path = Path(path)
        self.config = Path(config)
        self.store = speed_store.Store(self.path)
        self._lock = threading.RLock()
        self._writing = threading.Lock()
        self._streams = weakref.WeakValueDictionary()
        self._recent = {}
        self._leases = {}
        self._pending = {}
        self._policy = _DEFAULT
        self._identity = None
        self._check_at = 0
        self._policy_warning = self._storage_warning = ''
        self._saved_policy = None
        self._next_write = 0

    def _refresh(self, force=False):
        # Caller holds _lock. Avoid a stat per tenant per round; queries and
        # writes always check the atomically replaced file before proceeding.
        now = time.monotonic()
        if not force and now < self._check_at <= now + .25:
            return self._policy
        self._check_at = now + .25
        try:
            try:
                info = self.config.lstat()
            except FileNotFoundError:
                if self._identity is not None:
                    raise ValueError('missing policy')
                return self._policy
            identity = (info.st_ino, info.st_mtime_ns)
            if identity == self._identity and not self._policy_warning:
                return self._policy
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096 or info.st_mode & 0o022:
                raise ValueError('unsafe policy')
            data = json.loads(self.config.read_text(encoding='utf-8'))
            _validate(data['background'], data['retention'])
            if not (type(data['floor']) is int and data['floor'] >= 0 and
                    isinstance(data['generation'], str) and 0 < len(data['generation']) <= 64):
                raise ValueError('invalid policy')
        except (OSError, ValueError, TypeError, KeyError):
            self._policy_warning = '无法读取网速设置，暂时仅按需采集，请重新保存设置。'
            self._policy = dict(self._policy, background=False)
            return self._policy
        self._apply(data, identity)
        return self._policy

    def _apply(self, data, identity):
        clear = data['generation'] != self._policy['generation']
        self._policy = data
        self._identity = identity
        self._policy_warning = ''
        if clear:
            self._pending.clear()
        for stream in list(self._streams.values()):
            stream._invalidate(clear)

    @property
    def background(self):
        with self._lock:
            return self._refresh()['background']

    def watch(self, key, now):
        # Live authenticated polls renew one short lease for the whole stream.
        # Leaving one tab cannot cancel a second viewer's lease.
        with self._lock:
            self._leases[key] = now + 4

    def wanted(self, key, now):
        with self._lock:
            return self._refresh()['background'] or now < self._leases.get(key, 0)

    def active(self, now):
        with self._lock:
            return self._refresh()['background'] or any(until > now for until in self._leases.values())

    def history(self, key):
        with self._lock:
            stream = self._streams.get(key)
            if stream is None:
                stream = History(self, key)
                self._streams[key] = stream
            self._recent[key] = stream
            return stream

    def _stage(self, key, point):
        # Keep a bounded retry buffer even on a full or read-only disk. Each
        # tuple is shared with the five-minute cache until it is acknowledged.
        if key not in self._pending:
            self._pending[key] = deque(maxlen=360)
        self._pending[key].append(point)
        self._recent[key] = self._streams[key]

    def change(self, data):
        action = data.get('action')
        with self._lock:
            policy = self._refresh(True)
            now = round(time.time() * 1000)
            if action == 'save' and set(data) == {'action', 'background', 'retention'}:
                _validate(data['background'], data['retention'])
                new = dict(policy, background=data['background'], retention=data['retention'])
                # A later extension must not resurrect expired records, even if
                # the tenant service was paused for the entire shorter policy.
                new['floor'] = max(_cutoff(policy, now), _cutoff(new, now))
            elif action == 'clear' and set(data) == {'action'}:
                new = dict(policy, generation=secrets.token_hex(16), floor=now)
            elif action == 'get' and set(data) == {'action'}:
                return
            else:
                raise ValueError('无效的网速设置操作')
            _write_policy(self.config, new)
            info = self.config.stat()
            self._apply(new, (info.st_ino, info.st_mtime_ns))

    def status(self, other_path):
        # Never open an SQLite file belonging to another service (in particular
        # never load a tenant-controlled database as root).
        size = 0
        for path in (self.path, other_path):
            for suffix in ('', '-wal', '-shm', '-journal'):
                try:
                    info = os.lstat(str(path) + suffix)
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    size += info.st_size
        with self._lock:
            policy = self._refresh(True)
            return dict(background=policy['background'], retention=policy['retention'], bytes=size,
                        warning=self._policy_warning or self._storage_warning)

    def flush(self, force=True):
        # Never hold the sampler lock while compressing, reading or committing.
        with self._writing:
            with self._lock:
                policy = self._refresh(True)
                tick = time.monotonic()
                # A damaged policy must not reset an existing database to a
                # different clear generation. Keep live readings available.
                if self._policy_warning:
                    return
                if not force and self._saved_policy == policy and tick < self._next_write:
                    return
                self._leases = {k: v for k, v in self._leases.items() if v > tick}
                for key, stream in list(self._recent.items()):
                    stream._expire(round(tick * 1000))
                    if not stream._points:
                        del self._recent[key]
                cutoff = _cutoff(policy, round(time.time() * 1000))
                rows = {k: list(q) for k, q in self._pending.items() if q}
            try:
                if rows or self.path.exists():
                    self.store.batch(rows, cutoff, policy['generation'])
            except _STORAGE_ERRORS:
                self._storage_warning = '网速历史写入失败，暂用最近 5 分钟内存缓存，请检查磁盘。'
                logging.getLogger(__name__).exception('Speed archive write failed')
                self._next_write = tick + 15
            else:
                self._storage_warning = ''
                with self._lock:
                    if self._policy['generation'] == policy['generation']:
                        for key, saved in rows.items():
                            queue = self._pending.get(key)
                            while queue and queue[0][0] <= saved[-1][0]:
                                queue.popleft()
                            if not queue:
                                self._pending.pop(key, None)
                self._next_write = tick + 60
            self._saved_policy = policy

    def start(self):
        stop = threading.Event()

        def persist():
            while not stop.is_set():
                self.flush(False)
                stop.wait(1)

        def finish():
            stop.set()
            self.flush()

        worker = threading.Thread(target=persist, name='speed-archive', daemon=True)
        worker.start()
        if worker.is_alive():
            atexit.register(finish)


class History:
    def __init__(self, archive=None, key=None):
        self._archive = archive
        self._key = key
        self._lock = archive._lock if archive else threading.RLock()
        self._points = deque(maxlen=360)
        self._generation = secrets.token_hex(8)
        self._zone = None
        self._offset = None

    def _invalidate(self, clear):
        self._generation = secrets.token_hex(8)
        if clear:
            self._points.clear()
            self._offset = None

    def reset_live(self):
        with self._lock:
            self._invalidate(True)

    def _expire(self, now_ms):
        while self._points and self._points[0][0] < now_ms - 300000:
            self._points.popleft()

    def _wall(self, at):
        # Keep the wall/monotonic mapping stable within one run; the archive
        # stores absolute milliseconds, never boot-relative timestamps.
        if self._offset is None:
            self._offset = time.time() - at
        return round((at + self._offset) * 1000)

    def append(self, at, up, down):
        ms = round(at * 1000)
        with self._lock:
            archive = self._archive
            if archive:
                archive._refresh()
            if self._points and ms <= self._points[-1][0]:
                return
            self._expire(ms)
            wall = self._wall(at) if archive else round(time.time() * 1000)
            point = (wall, up, down)
            self._points.append((ms, point))
            if archive:
                archive._stage(self._key, point)

    def _meta(self, now, zone):
        archive = self._archive
        policy = archive._refresh(True) if archive else _DEFAULT
        if self._zone is not zone:
            self._invalidate(False)
            self._zone = zone
        self._expire(round(now * 1000))
        return dict(now_ms=self._wall(now) if archive else round(now * 1000),
                    retention=policy['retention'] if archive else 300,
                    background=policy['background'], generation=self._generation,
                    timezone=getattr(zone, 'key', 'UTC'),
                    warning=(archive._policy_warning or archive._storage_warning) if archive else '')

    def payload(self, now, since=None):
        """Copy only the suffix after an authorized, stream-local live cursor."""
        zone = clock.zone()
        with self._lock:
            meta = self._meta(now, zone)
            prefix = self._generation + ':'
            cursor = prefix + str(self._points[-1][0]) if self._points else None
            reset = True
            points = []
            for tick, (wall, up, down) in reversed(self._points):
                if since and since == prefix + str(tick):
                    reset = False
                    break
                points.append((tick, wall, up, down))
        history = [[wall if self._archive else tick, _label(wall, zone), up, down]
                   for tick, wall, up, down in reversed(points)]
        return dict(meta, cursor=cursor, reset=reset, history=history)

    def window(self, now, args):
        """Return bounded real peaks, or exact samples at sufficiently close zoom."""
        archive = self._archive
        zone = clock.zone()
        with self._lock:
            meta = self._meta(now, zone)
            policy = archive._policy
            now_ms = meta['now_ms']
            points = _field(args, 'points', 500, 100, 1000)
            span = min(policy['retention'], _field(args, 'span', policy['retention'], 10, DURATIONS[-1]))
            end = min(now_ms, _field(args, 'end', now_ms, 0, 253402300799999))
            end = max(end, now_ms - (policy['retention'] - span) * 1000)
            start = end - span * 1000
            floor = max(start, policy['floor'])
            tail = list(archive._pending.get(self._key, ())) + [row for _, row in self._points]
            tail = sorted({r[0]: r for r in tail if floor <= r[0] <= end}.values())
        try:
            if floor > end:
                rows, step = [], 1000
            else:
                rows, step = archive.store.window(self._key, floor, end, points, policy['generation'], tail)
        except _STORAGE_ERRORS:
            rows, step = speed_store.reduce_rows(tail, floor, end, points)
            meta['warning'] = '无法读取历史存档，暂时仅显示内存中的网速。'
        with self._lock:
            archive._refresh(True)
            if meta['generation'] != self._generation:
                raise ValueError('网速设置已更改，请刷新历史')
        history = [[ms, _label(ms, zone), up, down] for ms, up, down in rows]
        return dict(meta, history=history, step_ms=step, start_ms=start, end_ms=end)
