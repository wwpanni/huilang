"""Minute blocks of lossless speed samples, shared by both panels.

Each service owns a separate database. Only the collector writes; readers
use independent connections and a snapshot spanning both metadata and data.
The collector orders changes of the opaque clear generation.
"""

from contextlib import closing
from heapq import merge
from itertools import groupby
import os
from pathlib import Path
import sqlite3
import stat
import struct
import zlib


_MINUTE = 60000
# Offset in minute, null mask, original binary64 rates (including signed zero).
_SAMPLE = struct.Struct('<HBdd')


def _step(start, end, points):
    if points <= 0:
        raise ValueError('Invalid point count')
    span = end - start
    if span <= 2000 * points:
        return 1000
    # Epoch alignment lets us combine whole minute summaries without ever
    # assigning a peak to the wrong bucket, even while the window is moving.
    unit = _MINUTE if span >= _MINUTE * points else 1000
    return (span + points * unit - 1) // (points * unit) * unit


def _peaks(rows):
    """At most three real samples: both directional peaks and one gap."""
    up = down = gap = None
    for row in rows:
        if row[1] is not None and (up is None or row[1] > up[1]):
            up = row
        if row[2] is not None and (down is None or row[2] > down[2]):
            down = row
        if gap is None and (row[1] is None or row[2] is None):
            gap = row
    return sorted({r[0]: r for r in (up, down, gap) if r is not None}.values())


def reduce_rows(rows, start, end, points):
    """Reduce chronologically sorted samples over an inclusive wall-time range."""
    step = _step(start, end, points)
    visible = (row for row in rows if start <= row[0] <= end)
    if step == 1000:
        return list(visible), step
    result = []
    for _, bucket in groupby(visible, key=lambda row: row[0] // step):
        result.extend(_peaks(bucket))
    return result, step


def _minute(row):
    return row[0] // _MINUTE


def _pack(rows):
    return b''.join(_SAMPLE.pack(ms % _MINUTE, (up is None) + 2 * (down is None),
                                 0 if up is None else up, 0 if down is None else down)
                    for ms, up, down in rows)


def _unpack(minute, data, compressed=True):
    if not isinstance(data, bytes):
        raise ValueError('Invalid speed block')
    if compressed:
        # Timestamps are unique at millisecond resolution. Bound even a
        # damaged block before materializing it, and surface codec failures
        # through the same fallback path as an unreadable database.
        decoder = zlib.decompressobj()
        try:
            data = decoder.decompress(data, _SAMPLE.size * _MINUTE)
        except zlib.error as exc:
            raise ValueError('Invalid compressed speed block') from exc
        if not decoder.eof or decoder.unused_data:
            raise ValueError('Incomplete or oversized speed block')
    if not data or len(data) % _SAMPLE.size:
        raise ValueError('Invalid speed block size')
    previous = -1
    for offset, flags, up, down in _SAMPLE.iter_unpack(data):
        if not previous < offset < _MINUTE or flags > 3:
            raise ValueError('Invalid speed sample')
        previous = offset
        yield minute * _MINUTE + offset, None if flags & 1 else up, None if flags & 2 else down


def _save(db, stream, minute, rows):
    if rows:
        db.execute('INSERT OR REPLACE INTO blocks(minute,stream,raw,peaks) VALUES(?,?,?,?)',
                   (minute, stream, zlib.compress(_pack(rows), 3), _pack(_peaks(rows))))
    else:
        db.execute('DELETE FROM blocks WHERE minute=? AND stream=?', (minute, stream))


def _load(db, stream, minute):
    row = db.execute('SELECT raw FROM blocks WHERE minute=? AND stream=?',
                     (minute, stream)).fetchone()
    return _unpack(minute, row[0]) if row else ()


def _expire(db, cutoff):
    minute, offset = divmod(cutoff, _MINUTE)
    db.execute('DELETE FROM blocks WHERE minute<?', (minute,))
    if offset:
        # Only one minute across all streams can straddle the retention edge.
        edge = db.execute('SELECT stream,raw FROM blocks WHERE minute=?', (minute,)).fetchall()
        for stream, raw in edge:
            rows = list(_unpack(minute, raw))
            if rows[0][0] < cutoff:
                _save(db, stream, minute, [r for r in rows if r[0] >= cutoff])


def _read(db, stream, start, end, step, overlap):
    lo, hi = start // _MINUTE, end // _MINUTE
    if step < _MINUTE:
        for minute, raw in db.execute('SELECT minute,raw FROM blocks WHERE stream=? '
                                      'AND minute BETWEEN ? AND ? ORDER BY minute', (stream, lo, hi)):
            yield from _unpack(minute, raw)
        return
    # Covering index: no raw BLOB I/O for whole minutes. Tail replacements
    # can invalidate a stored maximum, so re-evaluate those few blocks too.
    for minute, peaks in db.execute('SELECT minute,peaks FROM blocks WHERE stream=? '
                                    'AND minute BETWEEN ? AND ? ORDER BY minute', (stream, lo, hi)):
        if minute in overlap or minute * _MINUTE < start or (minute + 1) * _MINUTE - 1 > end:
            yield from _load(db, stream, minute)
        else:
            yield from _unpack(minute, peaks, compressed=False)


def _safe_path(path, write):
    """SQLite reopens paths itself; only accept service-controlled locations."""
    if not path.name or '..' in path.parts:
        raise ValueError('Invalid speed store path')
    uid = os.geteuid()
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            if not write:
                return False
            parent.mkdir(mode=0o700, exist_ok=True)
            info = parent.lstat()
        # Allow sticky ancestors (e.g. /tmp) but never as the database's
        # immediate parent. Tenant data has a private service group, 02770.
        sticky = parent != path.parent and info.st_mode & stat.S_ISVTX
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid)
                or (not sticky and info.st_mode & (0o022 if info.st_uid == 0 else 0o002))):
            raise PermissionError('Unsafe speed store directory')
    for suffix in ('', '-wal', '-shm', '-journal'):
        name = str(path) + suffix
        try:
            info = os.lstat(name)
        except FileNotFoundError:
            if not suffix and not write:
                return False
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
                or info.st_mode & 0o7022):
            raise PermissionError('Unsafe speed store file')
    if write:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
    return True


class Store:
    def __init__(self, path):
        self.path = Path(path).absolute()

    def batch(self, rows, cutoff, generation):
        """Merge a collector flush, or just clear/expire on an empty flush."""
        _safe_path(self.path, True)
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            if not db.execute('PRAGMA page_count').fetchone()[0]:
                # Set before creating tables. FULL truncates free pages at
                # commit without a periodic whole-database VACUUM copy.
                db.execute('PRAGMA auto_vacuum=FULL')
                db.execute('PRAGMA journal_mode=WAL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS state(generation TEXT NOT NULL, cutoff INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS blocks('
                       'minute INTEGER NOT NULL, stream TEXT NOT NULL, raw BLOB NOT NULL, '
                       'peaks BLOB NOT NULL, PRIMARY KEY(minute,stream))')
            db.execute('CREATE INDEX IF NOT EXISTS overview ON blocks(stream,minute,peaks)')
            state = db.execute('SELECT generation,cutoff FROM state').fetchone()
            if not state or state[0] != generation:
                db.execute('DELETE FROM blocks')
                db.execute('DELETE FROM state')
                db.execute('INSERT INTO state VALUES(?,?)', (generation, cutoff))
            else:
                # A later retention increase must not resurrect expired
                # samples, including retries of overlapping flushes.
                cutoff = max(state[1], cutoff)
                if cutoff > state[1]:
                    _expire(db, cutoff)
                    db.execute('UPDATE state SET cutoff=?', (cutoff,))
            for stream, samples in rows.items():
                for minute, group in groupby((r for r in samples if r[0] >= cutoff), _minute):
                    block = {r[0]: r for r in _load(db, stream, minute)}
                    block.update((r[0], r) for r in group)
                    _save(db, stream, minute, sorted(block.values()))

    def window(self, stream, start, end, points, generation, tail):
        """Read one stream plus its newer in-memory samples, preferring tail."""
        step = _step(start, end, points)
        if not _safe_path(self.path, False):
            return reduce_rows(tail, start, end, points)
        with closing(sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
            db.execute('BEGIN')
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='state'").fetchone():
                return reduce_rows(tail, start, end, points)
            state = db.execute('SELECT generation,cutoff FROM state').fetchone()
            if not state or state[0] != generation:
                return reduce_rows(tail, start, end, points)
            floor = max(start, state[1])
            if floor > end:
                return [], step
            recent = {r[0]: r for r in tail if floor <= r[0] <= end}
            overlap = {ms // _MINUTE for ms in recent}
            disk = _read(db, stream, floor, end, step, overlap)
            rows = merge((r for r in disk if r[0] >= floor and r[0] not in recent),
                         recent.values(), key=lambda r: r[0])
            return reduce_rows(rows, start, end, points)
