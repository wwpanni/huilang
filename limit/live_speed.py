"""Tenant speed cache fed only by the shared port-counter collector."""

import hashlib
import threading
import time

import speed_history


def empty():
    return dict(sample=None, up=None, down=None, rows=dict(vless={}, hy2={}))


def _key(tid):
    # The random tenant ID, not a port, service credential or runtime epoch,
    # identifies the same account across edits, billing ticks and restarts.
    return hashlib.sha256(('tenant:' + tid).encode()).hexdigest()


class _Stream:
    def __init__(self, spec, history):
        self.spec = spec
        self.history = history
        self.previous = {}
        self.latest = None

    def publish(self, samples, at, interval, warning):
        # The sampling period can change. Use the actual elapsed time, but do
        # not draw an average across a prolonged outage or a missing batch.
        elapsed = at - self.latest['sample'] if self.latest else 0
        result = empty()
        result.update(sample=at, sample_interval=interval, warning=warning)
        current = {}
        total_up = total_down = 0
        nodes = self.spec[1]
        complete = bool(nodes)
        for kind, key, _, owner in nodes:
            old, new = self.previous.get(owner), samples.get(owner)
            if new is not None:
                current[owner] = new
            if (old and new and 0 < elapsed < 3 * interval and old[0] == new[0]
                    and new[1] >= old[1] and new[2] >= old[2]):
                sent, received = new[1] - old[1], new[2] - old[2]
                total_up += sent
                total_down += received
                up, down = sent / elapsed, received / elapsed
            else:
                # Keep other valid rows, but never present a partial total as
                # the whole tenant's speed. A missing sample is not zero bytes.
                complete = False
                up = down = None
            result['rows'][kind][key] = dict(up=up, down=down)
        if complete:
            result.update(up=total_up / elapsed, down=total_down / elapsed)
        self.history.append(at, result['up'], result['down'])
        self.previous = current
        self.latest = result


class Monitor:
    """Publish one complete batch at a time; HTTP readers never collect counters."""

    def __init__(self, archive=None):
        self.archive = archive
        self.streams = {}
        self._lock = threading.Lock()
        self._last_ms = None
        self._interval = 1

    def publish(self, specs, samples, at, interval, warning=''):
        """Accept a single monotonic tick with cumulative (generation, up, down) by owner."""
        tick = round(at * 1000)
        with self._lock:
            # Match History's millisecond cursor resolution. A replay must not
            # change the next baseline or resurrect a superseded tenant spec.
            if self._last_ms is not None and tick <= self._last_ms:
                return
            self._last_ms = tick
            self._interval = interval
            for tid, stream in list(self.streams.items()):
                if stream.spec != specs.get(tid):
                    stream.history.reset_live()  # Keep the tenant's archived totals.
                    del self.streams[tid]
            for tid, spec in specs.items():
                stream = self.streams.get(tid)
                if stream is None:
                    history = self.archive.history(_key(tid)) if self.archive else speed_history.History()
                    stream = self.streams[tid] = _Stream(spec, history)
                stream.publish(samples, at, interval, warning)

    def window(self, tid, args):
        # No monitor lock during SQLite queries. A cold worker can serve a
        # tenant's archived readings before the first counter batch arrives.
        result = self.archive.history(_key(tid)).window(time.monotonic(), args)
        result['sample_interval'] = self._interval
        return result

    def snapshot(self, tid, spec, since=None):
        while True:
            with self._lock:
                stream = self.streams.get(tid)
                if not stream or stream.spec != spec:
                    return empty()
                latest = stream.latest
                now = time.monotonic()
            # Policy refresh and label formatting should not block publication.
            history = stream.history.payload(now, since)
            with self._lock:
                if self.streams.get(tid) is not stream:
                    return empty()
                if stream.latest is latest:
                    break  # Else retry so the cursor and live rows refer to the same tick.
        interval = latest['sample_interval']
        age = now - latest['sample']
        result = dict(latest, age=age) if age < 3 * interval else empty()
        result.update(history, sample_interval=interval)
        if latest['warning']:
            result['warning'] = ' '.join(filter(None, (latest['warning'], history.get('warning'))))
        return result
