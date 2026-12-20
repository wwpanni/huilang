"""Offline tenant speed tests using synthetic cumulative port counters."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from limit import live_speed as live


V, H = 'owner-vless', 'owner-hy2'
NODES = (('vless', '21001', 21001, V), ('hy2', 'node', 21001, H))
SPEC = ((0, 0), NODES)
OTHER = ((0, 0), (('vless', '21002', 21002, 'other-owner'),))


class MonitorTests(unittest.TestCase):
    def setUp(self):
        clock = patch.object(live, 'time')
        self.now = clock.start().monotonic
        self.now.return_value = 10
        self.addCleanup(clock.stop)
        self.monitor = live.Monitor()

    def use_archive(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        archive = live.speed_history.Archive(base / 'history.db', base / 'policy.json')
        clock = patch.object(live.speed_history, 'time', monotonic=self.now)
        clock.start().time.side_effect = lambda: 1700000000 + self.now()
        self.addCleanup(clock.stop)
        self.monitor = live.Monitor(archive=archive)
        return archive

    def publish(self, at, samples, interval=1, spec=SPEC, warning=''):
        self.now.return_value = at
        self.monitor.publish({'a': spec}, samples, at, interval, warning)
        return self.monitor.snapshot('a', spec)

    def test_actual_elapsed_time_and_distinct_owners_even_on_same_port(self):
        self.assertEqual(self.monitor.snapshot('a', SPEC), live.empty())
        first = self.publish(10, {V: ('v', 100, 500), H: ('h', 50, 60)}, interval=5)
        self.assertIsNone(first['up'])
        self.assertIsNone(first['rows']['hy2']['node']['down'])
        result = self.publish(15.25, {V: ('v', 205, 920), H: ('h', 113, 144),
                                      'other-owner': ('foreign', 90000, 80000)}, interval=5)
        self.assertEqual(result['sample_interval'], 5)
        self.assertEqual((result['up'], result['down']), (32, 96))
        self.assertEqual(result['rows'], {'vless': {'21001': dict(up=20, down=80)},
                                          'hy2': {'node': dict(up=12, down=16)}})
        self.assertEqual([row[2:] for row in result['history']], [[None, None], [32, 96]])
        for private in (V, H, 'other-owner', 'foreign'):
            self.assertNotIn(private, json.dumps(result))

    def test_missing_resets_and_generation_changes_invalidate_only_affected_row(self):
        for bad in (None, ('h', 1, 70), ('h', 90, 1), ('new', 500, 600)):
            with self.subTest(sample=bad):
                self.monitor = live.Monitor()
                self.publish(10, {V: ('v', 100, 500), H: ('h', 50, 60)})
                samples = {V: ('v', 120, 580)}
                if bad:
                    samples[H] = bad
                result = self.publish(11, samples)
                self.assertEqual(result['rows']['vless']['21001'], dict(up=20, down=80))
                self.assertEqual(result['rows']['hy2']['node'], dict(up=None, down=None))
                self.assertIsNone(result['up'])
                self.assertIsNone(result['down'])
                self.assertEqual(result['history'][-1][2:], [None, None])
                samples[H] = bad or ('h', 50, 60)
                resumed = self.publish(12, samples)
                self.assertEqual(resumed['up'], 0 if bad else None)
                idle = self.publish(13, samples)
                self.assertEqual((idle['up'], idle['down']), (0, 0))

    def test_duplicate_tick_or_delayed_batch_cannot_rewrite_baseline_or_specs(self):
        first = self.publish(10, {V: ('v', 100, 500), H: ('h', 50, 60)})
        self.monitor.publish({'a': SPEC}, {V: ('v', 999, 999)}, 10, 30, '重复')
        self.monitor.publish({}, {}, 10.0001, 1)
        self.monitor.publish({'a': OTHER}, {}, 9, 1)
        self.assertEqual(self.monitor.snapshot('a', SPEC), first)
        result = self.publish(11, {V: ('v', 120, 580), H: ('h', 50, 60)})
        self.assertEqual((result['up'], result['down']), (20, 80))
        self.assertEqual(len(result['history']), 2)
        delta = self.monitor.snapshot('a', SPEC, first['cursor'])
        self.assertFalse(delta['reset'])
        self.assertEqual(delta['history'], result['history'][1:])
        self.assertEqual(self.monitor.snapshot('a', SPEC, delta['cursor'])['history'], [])

    def test_interval_changes_and_three_period_expiry_leave_history(self):
        self.publish(10, {V: ('v', 0, 0), H: ('h', 0, 0)})
        samples = {V: ('v', 60, 90), H: ('h', 0, 0)}
        result = self.publish(40, samples, interval=30)
        self.assertEqual((result['up'], result['down']), (2, 3))
        self.now.return_value = 129.5
        fresh = self.monitor.snapshot('a', SPEC)
        self.assertEqual((fresh['sample'], fresh['age']), (40, 89.5))
        self.now.return_value = 130
        expired = self.monitor.snapshot('a', SPEC)
        self.assertIsNone(expired['sample'])
        self.assertIsNone(expired['up'])
        self.assertEqual(expired['sample_interval'], 30)
        self.assertEqual(expired['history'], result['history'])
        self.assertIsNone(self.publish(130, samples, interval=30)['down'])
        self.assertEqual(self.publish(131, samples, interval=1)['down'], 0)

    def test_warning_is_preserved_alongside_archive_warning_and_clears_on_recovery(self):
        archive = self.use_archive()
        archive._storage_warning = '存档不可用'
        failed = self.publish(10, {}, warning='计数不可用')
        self.assertIn('计数不可用', failed['warning'])
        self.assertIn('存档不可用', failed['warning'])
        self.assertEqual(failed['history'][-1][2:], [None, None])
        self.assertEqual(self.publish(11, {})['warning'], '存档不可用')

    def test_multitab_shared_reads_and_archive_are_scoped_per_tenant(self):
        self.use_archive()
        for at in range(10, 20):
            self.now.return_value = at
            self.monitor.publish({'a': SPEC, 'b': OTHER}, {
                V: ('v', at * 10, at * 20), H: ('h', at * 20, at * 20),
                'other-owner': ('foreign', at * 1000, 0)}, at, 1)
        self.now.return_value = 19.5
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.monitor.snapshot('a', SPEC), range(64)))
        self.assertTrue(all(item == results[0] for item in results))
        self.assertEqual(len(results[0]['history']), 10)
        self.assertEqual((results[0]['up'], results[0]['down']), (30, 40))
        self.assertEqual(self.monitor.snapshot('b', SPEC), live.empty())
        other = self.monitor.snapshot('b', OTHER, results[0]['cursor'])
        self.assertTrue(other['reset'])
        self.assertEqual(other['up'], 1000)
        for tid, rates in [('a', [30, 40]), ('b', [1000, 0])]:
            window = self.monitor.window(tid, {'span': '300', 'tid': 'b'})
            self.assertEqual(window['history'][-1][2:], rates)

    def test_spec_changes_and_removal_reset_only_live_history(self):
        archive = self.use_archive()
        self.publish(10, {V: ('v', 0, 0), H: ('h', 0, 0)})
        samples = {V: ('v', 60, 90), H: ('h', 0, 0)}
        first = self.publish(11, samples)
        previous = SPEC
        for at, spec in enumerate((((0, 1), NODES), ((0, 1), (NODES[0],)), OTHER), 12):
            self.assertEqual(self.monitor.snapshot('a', spec), live.empty())
            result = self.publish(at, samples, spec=spec)
            self.assertEqual(self.monitor.snapshot('a', previous), live.empty())
            self.assertNotEqual(result['generation'], first['generation'])
            self.assertEqual([row[2:] for row in result['history']], [[None, None]])
            previous = spec
        self.monitor.publish({}, {}, 15, 1)
        self.assertFalse(self.monitor.streams)
        self.assertEqual(self.monitor.snapshot('a', OTHER), live.empty())
        self.assertEqual(archive.history(live._key('a')).payload(15)['history'], [])
        again = self.publish(16, samples)
        self.assertTrue(self.monitor.snapshot('a', SPEC, first['cursor'])['reset'])
        self.assertIsNone(again['up'])
        archive.flush()
        cold = live.Monitor(archive=live.speed_history.Archive(archive.path, archive.config))
        self.assertIn([60, 90], [p[2:] for p in cold.window('a', {'span': '300'})['history']])
        self.assertEqual(cold.window('b', {'span': '300'})['history'], [])

    def test_archive_clear_invalidates_cursor_but_not_current_speed(self):
        archive = self.use_archive()
        samples = {V: ('v', 60, 90), H: ('h', 0, 0)}
        self.publish(10, samples, interval=5)
        live_result = self.publish(15, samples, interval=5)
        archive.change({'action': 'clear'})
        cleared = self.monitor.snapshot('a', SPEC, live_result['cursor'])
        self.assertTrue(cleared['reset'])
        self.assertEqual(cleared['history'], [])
        self.assertEqual(cleared['up'], 0)
        window = self.monitor.window('a', {'span': '300'})
        self.assertEqual(window['history'], [])
        self.assertEqual(window['sample_interval'], 5)

    def test_history_query_does_not_block_publishing_or_live_readers(self):
        archive = self.use_archive()
        entered, release = threading.Event(), threading.Event()

        def query(*_):
            entered.set()
            release.wait(5)
            return [], 1000

        self.publish(10, {})
        with patch.object(archive.store, 'window', side_effect=query), ThreadPoolExecutor(2) as pool:
            window = pool.submit(self.monitor.window, 'a', {'span': '300'})
            try:
                self.assertTrue(entered.wait(2))
                result = pool.submit(self.publish, 11, {}).result(timeout=2)
                self.assertEqual(result['sample'], 11)
            finally:
                release.set()
            self.assertEqual(window.result(timeout=2)['history'], [])

    def test_inflight_snapshot_discards_replaced_stream(self):
        archive = self.use_archive()
        self.publish(10, {})
        stream = archive.history(live._key('a'))
        original = stream.payload

        def replace(*args):
            result = original(*args)
            self.monitor.publish({'a': OTHER}, {}, 11, 1)
            return result

        with patch.object(stream, 'payload', side_effect=replace):
            self.assertEqual(self.monitor.snapshot('a', SPEC), live.empty())
