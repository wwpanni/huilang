"""Shared tenant speed probes, independent of the usage ledger."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import threading
import time

import speed_history

if __package__:
    from . import speed_sources
else:
    import speed_sources


def empty():
    return dict(sample=None, up=None, down=None, rows=dict(vless={}, hy2={}))


def _key(tid):
    # The random tenant ID, not a port, service credential or runtime epoch,
    # identifies the same account across edits, billing ticks and restarts.
    return hashlib.sha256(('tenant:' + tid).encode()).hexdigest()


def _fingerprint(spec):
    # In memory only. An idle tenant needs no retained probe or credentials.
    return hashlib.sha256(repr(spec).encode()).digest()


def rates(keys, before, after, at):
    result = empty()
    result['sample'] = at
    totals = [0., 0.]
    complete = True
    for key in keys:
        old, new = before.get(key), after.get(key)
        if old and new and .25 <= new[0] - old[0] <= 2.5 and new[1] >= old[1] and new[2] >= old[2]:
            dt = new[0] - old[0]
            up, down = (new[1] - old[1]) / dt, (new[2] - old[2]) / dt
            totals[0] += up
            totals[1] += down
        else:
            # Missing, reset and first samples break continuity, never imply idle.
            up = down = None
            complete = False
        result['rows'][key[0]][key[1]] = dict(up=up, down=down)
    if complete and keys:
        result['up'], result['down'] = totals
    return result


class _Stream:
    def __init__(self, spec, history):
        self.spec = spec
        _, port, self.vless, self.hy2 = spec
        self.xray = speed_sources.Xray(port) if port and self.vless else None
        self.keys = [('vless', k) for k, *_ in self.vless] + [('hy2', k) for k, *_ in self.hy2]
        self.previous = {}
        self.lock = threading.Lock()
        self.latest = empty()
        self.history = history
        self.retired = False

    def retire(self):
        with self.lock:
            self.retired = True

    def close(self, _future=None):
        if self.xray:
            self.xray.close()

    def read(self):
        # Only one job per tenant. Never hold either snapshot lock during I/O.
        try:
            counters = speed_sources.collect(self.xray, self.vless, self.hy2)
            at = time.monotonic()
            result = rates(self.keys, self.previous, counters, at)
            self.previous = counters
        except Exception:
            # No endpoint addresses, tokens or raw counter data in error responses.
            at = time.monotonic()
            self.previous = {}
            result = empty()
        with self.lock:
            if self.retired:  # A late RPC must not write into a replacement's history.
                return
            self.history.append(at, result['up'], result['down'])
            self.latest = result

    def snapshot(self, since):
        with self.lock:
            now = time.monotonic()
            sample = self.latest['sample']
            result = empty()
            if sample is not None and now - sample <= 1.5:
                result = dict(self.latest, age=now - sample)
            # A stale latest reading must not hide the rest of the window.
            result.update(self.history.payload(now, since))
            return result


class Monitor:
    """One polling thread owns scheduling; HTTP readers never probe services."""

    def __init__(self, workers=6, archive=None):
        self.lock = threading.Lock()
        self.streams = {}
        self.archive = archive
        self._idle = {}
        self.workers = workers
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='tenant-speed')
        self.running = {}
        self.next_tid = None

    def poll(self, specs, deadline):
        """Read at most once per active tenant; None pauses without a ledger read."""
        self.running = {tid: f for tid, f in self.running.items() if not f.done()}
        active = specs or {}
        if active and self.archive and not self.archive.background:
            now = time.monotonic()
            active = {tid: spec for tid, spec in specs.items() if self.archive.wanted(_key(tid), now)}

        # Expiring a viewer lease closes the channel and breaks the baseline,
        # not the chart. Only a source or eligibility change resets its cursor.
        changed = [] if specs is None else [
            tid for tid, signature in self._idle.items()
            if tid not in specs or signature != _fingerprint(specs[tid])]
        with self.lock:
            retired = [(tid, self.streams.pop(tid)) for tid, stream in list(self.streams.items())
                       if stream.spec != active.get(tid)]
            for tid in changed:
                del self._idle[tid]
        for tid in changed:
            self.archive.history(_key(tid)).reset_live()
        for tid, stream in retired:
            stream.retire()
            if self.archive and (specs is None or specs.get(tid) == stream.spec):
                with self.lock:
                    self._idle[tid] = _fingerprint(stream.spec)
            elif self.archive:
                stream.history.reset_live()
            # A late job may still be using this channel.
            if tid in self.running:
                self.running[tid].add_done_callback(stream.close)
            else:
                stream.close()

        # Fill slots as they free up, not in batches gated by the slowest RPC.
        # On saturation keep only the first unserved ID, never a queue of jobs.
        tids = list(active)
        start = tids.index(self.next_tid) if self.next_tid in active else 0
        self.next_tid = None
        for tid in tids[start:] + tids[:start]:
            if tid in self.running and not self.running[tid].done():
                continue
            if len(self.running) == self.workers:
                done, _ = wait(self.running.values(), timeout=max(0., deadline - time.monotonic()),
                               return_when=FIRST_COMPLETED)
                self.running = {key: f for key, f in self.running.items() if f not in done}
            if len(self.running) == self.workers or time.monotonic() >= deadline:
                self.next_tid = tid
                break
            stream = self.streams.get(tid)
            if not stream:
                history = self.archive.history(_key(tid)) if self.archive else speed_history.History()
                stream = _Stream(active[tid], history)
                with self.lock:
                    self._idle.pop(tid, None)
                    self.streams[tid] = stream
            self.running[tid] = self.pool.submit(stream.read)

    def window(self, tid, args):
        # A historical read needs neither a running probe nor a viewer lease.
        return self.archive.history(_key(tid)).window(time.monotonic(), args)

    def snapshot(self, tid, spec, since=None):
        if not spec:
            return empty()
        if self.archive:
            self.archive.watch(_key(tid), time.monotonic())
        with self.lock:
            stream = self.streams.get(tid)
            idle = self._idle.get(tid)
        if idle and idle == _fingerprint(spec):
            result = empty()
            result.update(self.archive.history(_key(tid)).payload(time.monotonic(), since))
            with self.lock:
                return result if self._idle.get(tid) == idle else empty()
        if not stream or stream.spec != spec:
            return empty()
        result = stream.snapshot(since)
        with self.lock:
            return result if self.streams.get(tid) is stream else empty()
