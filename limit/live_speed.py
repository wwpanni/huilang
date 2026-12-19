"""Single-worker, request-driven speed snapshots, independent of the usage ledger."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError
import threading
import time

if __package__:
    from . import speed_sources
else:
    import speed_sources


def empty():
    return dict(sample=None, up=None, down=None, rows=dict(vless={}, hy2={}))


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
    def __init__(self, spec):
        self.spec = spec
        _, port, self.vless, self.hy2 = spec
        self.xray = speed_sources.Xray(port) if port and self.vless else None
        self.keys = [('vless', k) for k, *_ in self.vless] + [('hy2', k) for k, *_ in self.hy2]
        self.started = float('-inf')
        self.future = None
        self.finished = None
        self.previous = {}

    def close(self):
        if self.xray:
            self.xray.close()

    def read(self):
        try:
            counters = speed_sources.collect(self.xray, self.vless, self.hy2)
            result = rates(self.keys, self.previous, counters, time.monotonic())
            self.previous = counters
            return result
        except Exception:
            # No endpoint addresses, tokens or raw counter data in error responses.
            self.previous = {}
            return empty()


class Monitor:
    """Coalesce parallel tabs, bound expensive work and never queue a backlog."""

    def __init__(self, workers=6):
        self.lock = threading.Lock()
        self.streams = {}
        self.slots = threading.BoundedSemaphore(workers)
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='tenant-speed')

    def prune(self):
        # Called by the existing maintenance loop, even when all viewers have left.
        idle = []
        with self.lock:
            cutoff = time.monotonic() - 5
            for tid, stream in list(self.streams.items()):
                if stream.started < cutoff and stream.future.done():
                    idle.append(self.streams.pop(tid))
        for stream in idle:
            stream.close()

    def snapshot(self, tid, spec):
        with self.lock:
            now = time.monotonic()
            stream = self.streams.get(tid)
            if stream and stream.spec != spec:
                if not stream.future.done():
                    return empty()
                self.streams.pop(tid).close()
                stream = None
            if not spec:
                return empty()
            if not stream or (stream.future.done() and now - stream.started >= .9):
                if not self.slots.acquire(blocking=False):
                    return empty()
                try:
                    if not stream:
                        stream = _Stream(spec)
                    future = self.pool.submit(stream.read)
                except Exception:
                    self.slots.release()
                    raise
                future.add_done_callback(lambda _: self.slots.release())
                stream.finished = stream.future
                stream.started, stream.future = now, future
                self.streams[tid] = stream
            future, finished = stream.future, stream.finished
        # Local RPCs normally complete within this budget. Avoid monopolising
        # the two Flask request threads when a node is slow or unavailable.
        try:
            result = future.result(timeout=.08)
        except TimeoutError:
            # A slow source may outlast the HTTP budget every round. Return
            # the completed round with its original timestamp, never a new tick.
            if not finished:
                return empty()
            result = finished.result()
        if result['sample'] is None:
            return empty()
        age = time.monotonic() - result['sample']
        if age > 1.5:
            return empty()
        return dict(result, age=age)
