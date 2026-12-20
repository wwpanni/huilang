"""Offline speed history tests. All SQLite files live in temporary directories."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import speed_store as store


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / 'test ?#' / 'speed.sqlite3'
        self.db = store.Store(self.path)

    def test_lazy_read_and_lossless_reconstruction_across_restarts(self):
        rows = [(59000, -0., 1.2345678901234567), (59999, 0., None), (60000, None, 5e-324),
                (60001, None, None), (61111, 0., 0.), (100000, 9999., 1.01)]
        self.assertEqual(self.db.window('a', 59999, 60000, 100, 'g', rows), (rows[1:3], 1000))
        self.assertFalse(self.path.parent.exists())
        self.db.batch({'a': rows[:4], 'a?': [(60000, 91., 98.)]}, 0, 'g')
        self.db.batch({'a': rows[2:]}, 0, 'g')
        new = store.Store(str(self.path))
        result, step = new.window('a', 0, 100000, 50, 'g', [])
        self.assertEqual(step, 1000)
        self.assertEqual(result, rows)
        self.assertEqual(struct.pack('dd', *result[0][1:]), struct.pack('dd', *rows[0][1:]))
        self.assertEqual(new.window('a?', 0, 100000, 50, 'g', [])[0], [(60000, 91., 98.)])
        self.assertEqual(new.window('missing', 0, 100000, 50, 'g', [])[0], [])
        self.assertEqual(new.window('a', 59999, 60000, 50, 'old', rows[:2])[0], [rows[1]])

    def test_independent_directional_peaks_gaps_edges_and_tail_replacements(self):
        data = [(n * 1000 + 75, float(n % 17), float(n % 13)) for n in range(360)]
        data[1] = (1075, 9999., 9999.)       # outside left edge
        data[57] = (57075, 101., 1.)
        data[59] = (59075, 2., 102.)
        data[61] = (61075, None, None)
        data[112] = (112075, 103., 3.)
        data[203] = (203075, 201., 4.)
        data[204] = (204075, 202., 9.)       # overridden by a lower tail sample
        data[205] = (205075, None, None)    # overridden by a valid sample
        data[350] = (350075, 8888., 8888.)  # outside right edge
        tail = [(204075, 3., 4.), (205075, 7., 7.), (205101, 1., 301.), (350300, 9999., 9999.)]
        self.db.batch({'s': data}, 0, 'g')
        all_rows = {r[0]: r for r in data + tail}
        for points in (1, 3, 5, 6, 50, 180):
            with self.subTest(points=points):
                visible = sorted(all_rows.values())
                result = self.db.window('s', 2000, 350074, points, 'g', tail)
                self.assertEqual(result, store.reduce_rows(visible, 2000, 350074, points))
        result, step = self.db.window('s', 2000, 350074, 5, 'g', tail)
        self.assertEqual(step, 120000)
        self.assertEqual(result[:5], [data[59], data[61], data[112], data[203], tail[2]])
        self.assertNotIn(data[205], result)
        self.assertEqual(store.reduce_rows([], 0, 200001, 100), ([], 3000))

    def test_empty_cleanup_trims_edge_including_unwritten_streams_and_blocks_replay(self):
        data = [(0, 9., 9.), (60001, 8., 8.), (69999, None, None), (70000, 1., 1.), (121001, 0., 1.)]
        self.db.batch({'a': data, 'b': data, 'expired': data[:3]}, 0, 'x')
        self.db.batch({}, 70000, 'x')
        self.db.batch({'a': data}, 1, 'x')  # larger retention, overlapping flush
        for stream in ('a', 'b'):
            self.assertEqual(self.db.window(stream, 0, 200000, 500, 'x', data[:3])[0], data[3:])
            self.assertEqual(self.db.window(stream, 0, 69999, 500, 'x', data)[0], [])
        self.assertEqual(self.db.window('expired', 0, 200000, 500, 'x', [])[0], [])
        with closing(sqlite3.connect(self.path)) as db:
            blocks = db.execute('SELECT minute,raw FROM blocks ORDER BY minute').fetchall()
        self.assertEqual([m for m, _ in blocks], [1, 1, 2, 2])
        self.assertEqual(list(store._unpack(*blocks[0])), [data[3]])

    def test_clear_and_new_generation_publish_atomically(self):
        sample = [(1000, 10., 11.)]
        self.db.batch({'a': sample}, 900, 'one')
        with patch.object(store, '_save', side_effect=sqlite3.OperationalError('disk full')):
            with self.assertRaises(sqlite3.OperationalError):
                self.db.batch({'a': [(20, 0., 0.)]}, 0, 'two')
        self.assertEqual(self.db.window('a', 0, 2000, 1, 'one', [])[0], sample)
        self.db.batch({}, 0, 'two')
        self.assertEqual(self.db.window('a', 0, 2000, 1, 'one', [])[0], [])
        self.assertEqual(self.db.window('a', 0, 2000, 1, 'two', [])[0], [])
        self.db.batch({'a': [(20, 0., 0.)]}, 0, 'two')
        self.assertEqual(self.db.window('a', 0, 2000, 1, 'two', [])[0], [(20, 0., 0.)])

    def test_concurrent_snapshot_survives_generation_change(self):
        self.db.batch({'s': [(123, 1., 2.)]}, 0, 'first')
        with ThreadPoolExecutor(max_workers=1) as pool:
            old_read = store._read

            def clear_after_state_check(*args):
                future = pool.submit(self.db.batch, {'s': [(123, 9., 8.)]}, 0, 'next')
                future.result(timeout=5)
                return old_read(*args)

            with patch.object(store, '_read', side_effect=clear_after_state_check):
                self.assertEqual(self.db.window('s', 0, 1000, 1, 'first', [])[0], [(123, 1., 2.)])
        self.assertEqual(self.db.window('s', 0, 1000, 1, 'first', [])[0], [])
        self.assertEqual(self.db.window('s', 0, 1000, 1, 'next', [])[0], [(123, 9., 8.)])

    def test_no_symlink_or_hardlink_targets_touched(self):
        target = self.root / 'unrelated'
        target.write_bytes(b'leave me alone')
        self.path.parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(PermissionError):
            self.db.batch({}, 0, 'g')
        self.path.parent.unlink()
        self.path.parent.mkdir()
        for suffix in ('', '-wal', '-shm', '-journal'):
            with self.subTest(suffix=suffix):
                link = Path(str(self.path) + suffix)
                link.symlink_to(target)
                with self.assertRaises(PermissionError):
                    self.db.batch({}, 0, 'g')
                with self.assertRaises(PermissionError):
                    self.db.window('a', 0, 10, 1, 'g', [])
                link.unlink()
                self.assertEqual(target.read_bytes(), b'leave me alone')
                if not suffix:
                    self.db.batch({}, 0, 'g')
        linked = self.root / 'hardlink'
        os.link(target, linked)
        with self.assertRaises(PermissionError):
            store.Store(linked).batch({}, 0, 'g')

    def test_damaged_block_surfaces_as_value_error(self):
        self.db.batch({'s': [(5, 1., 0.)]}, 0, 'x')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE blocks SET raw=?', (b'invalid',))
        with self.assertRaises(ValueError):
            self.db.window('s', 1, 10, 1, 'x', [])

    def test_day_and_week_use_summaries_and_clear_reclaims_disk_space(self):
        # Deterministic busy stream, with jitter and distinct, narrow peaks.
        # Use an iterator so the fixture itself needn't hold 604800 samples.
        day = 86400
        week = 7 * day

        def samples():
            for n in range(week):
                ms = n * 1000 + n % 11
                if n == week - 500:
                    yield ms, None, None
                else:
                    yield ms, 1e12 if n == week - 300 else n % 21 / 3., 1e13 if n == week - 299 else n % 37 / 7.

        self.db.batch({'s': samples()}, 0, 'g')
        size = self.path.stat().st_size
        self.assertLess(size, week * 24)
        for seconds in (day, week):
            with self.subTest(seconds=seconds), patch.object(store.zlib, 'decompressobj',
                                                            wraps=store.zlib.decompressobj) as decoder:
                start, end = (week - seconds) * 1000 + 6, week * 1000 - 12
                before = time.perf_counter()
                result, step = self.db.window('s', start, end, 500, 'g', [])
                elapsed = time.perf_counter() - before
                self.assertEqual(decoder.call_count, 2)  # raw only at the two partial edges
                self.assertLess(elapsed, 5., 'overview should not scan every raw sample')
                self.assertEqual(step % 60000, 0)
                self.assertLessEqual(len(result), 3 * 501)
                self.assertEqual(result, sorted(result))
                by_ms = {r[0]: r[1:] for r in result}
                self.assertEqual(by_ms[(week - 300) * 1000 + (week - 300) % 11][0], 1e12)
                self.assertEqual(by_ms[(week - 299) * 1000 + (week - 299) % 11][1], 1e13)
                self.assertEqual(by_ms[(week - 500) * 1000 + (week - 500) % 11], (None, None))
        self.db.batch({}, (week - day) * 1000, 'g')
        self.assertLess(self.path.stat().st_size, size // 2)
        self.db.batch({}, 0, 'new')
        self.assertLess(self.path.stat().st_size, 65536)
