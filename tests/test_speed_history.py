"""Time and scope behavior of the history shared by the two panels."""
from datetime import timedelta, timezone
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import speed_history


class HistoryTests(unittest.TestCase):
    def test_stale_cursor_and_generation_change_return_only_current_stream(self):
        first, second = speed_history.History(), speed_history.History()
        first.append(10, 1, 2)
        second.append(10, 3, 4)
        cursor = first.payload(10)['cursor']
        self.assertEqual(first.payload(11, cursor)['history'], [])
        other = second.payload(11, cursor)
        self.assertTrue(other['reset'])
        self.assertEqual(other['history'][0][2:], [3, 4])
        first.append(310, 0, 0)
        self.assertFalse(first.payload(310, cursor)['reset'])
        self.assertTrue(first.payload(310.01, cursor)['reset'])
        self.assertEqual(first.payload(611)['history'], [])

    def test_server_time_relabels_all_history_without_moving_ticks(self):
        history = speed_history.History()
        with patch.object(speed_history.time, 'time', side_effect=[0, -1]):
            history.append(100, 123, 456)
            history.append(101, None, None)
            history.append(101, 3, 4)  # ignore duplicate/out-of-order writes
            history.append(100, 3, 4)
        with patch.object(speed_history.clock, 'zone', return_value=timezone.utc) as zone:
            before = history.payload(101)
            self.assertEqual(before['history'][0][1], '1970-01-01 00:00:00')
            zone.return_value = timezone(timedelta(hours=8))
            after = history.payload(101, before['cursor'])
        self.assertTrue(after['reset'])
        self.assertNotEqual(before['cursor'], after['cursor'])
        self.assertEqual(after['history'], [[100000, '1970-01-01 08:00:00', 123, 456],
                                            [101000, '1970-01-01 07:59:59', None, None]])


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.settings = self.root / 'speed-settings.json'
        self.tick = 0
        self.origin = 1790000000
        for name, callback in [('time', lambda: self.origin + self.tick), ('monotonic', lambda: self.tick)]:
            mock = patch.object(speed_history.time, name, side_effect=callback)
            mock.start()
            self.addCleanup(mock.stop)
        self.main = self.open('main')
        self.tenant = self.open('limit')

    def open(self, owner):
        return speed_history.Archive(self.root / (owner + '.sqlite3'), self.settings)

    def save(self, duration, background=False):
        self.main.change(dict(action='save', background=background, retention=duration))

    def test_shared_policy_across_processes_and_viewer_lease(self):
        self.assertTrue(self.main.active(0))
        self.assertEqual(self.main.status(self.tenant.path)['retention'], 86400)
        self.save(604800)
        self.assertEqual(self.settings.stat().st_mode & 0o777, 0o644)
        self.assertFalse(self.main.active(0))
        self.assertFalse(self.tenant.wanted('one', 0))
        self.tenant.watch('one', 1)
        self.tenant.watch('one', 3)
        self.assertTrue(self.tenant.active(6))
        self.assertTrue(self.tenant.wanted('one', 6))
        self.assertFalse(self.tenant.wanted('two', 6))
        self.assertFalse(self.tenant.active(7))
        self.assertFalse(self.open('limit').background)
        self.assertEqual(self.tenant.history('one').payload(7)['retention'], 604800)

    def test_each_second_survives_restart_and_rolling_window(self):
        history = self.main.history('nic')
        with patch.object(self.main.store, 'batch', wraps=self.main.store.batch) as commit:
            self.main.flush(False)
            for self.tick in range(1, 661):
                history.append(self.tick, self.tick * .25, self.tick / 7)
                self.main.flush(False)
            self.assertEqual(commit.call_count, 11)
        self.assertEqual(len(history.payload(self.tick)['history']), 301)
        self.assertTrue(self.main.status(self.tenant.path)['bytes'] > 0)
        self.tick += 30
        history = self.open('main').history('nic')
        window = history.window(self.tick, {'span': '800', 'points': '500'})
        self.assertEqual(window['step_ms'], 1000)
        self.assertEqual([(ms, up, down) for ms, _, up, down in window['history']],
                         [((self.origin + t) * 1000, t * .25, t / 7) for t in range(1, 661)])
        self.assertFalse(history.payload(self.tick)['history'])
        self.tick += 86400
        self.assertEqual(history.window(self.tick, {})['history'], [])

    def test_shrink_then_extend_while_other_service_stopped_does_not_restore_history(self):
        old = self.tenant.history('alice')
        old.append(0, 1, 2)
        self.tick = 400
        old.append(400, 3, 4)
        self.tenant.flush()
        self.save(300)
        self.save(86400)
        new = self.open('limit').history('alice')
        result = new.window(400, dict(span=900))
        self.assertEqual([p[2:] for p in result['history']], [[3, 4]])
        self.assertFalse(new.window(400, dict(span=10, end=self.origin * 1000))['history'])

    def test_clear_invalidates_other_worker_memory_disk_and_pending_without_resurrection(self):
        stream = self.tenant.history('alice')
        stream.append(0, 1, 2)
        self.tenant.flush()
        self.tick = 1
        stream.append(1, 3, 4)
        cursor = stream.payload(1)['cursor']
        self.main.change(dict(action='clear'))
        other = self.open('limit').history('alice')
        self.assertFalse(other.window(1, {})['history'])
        live = stream.payload(1, cursor)
        self.assertTrue(live['reset'])
        self.assertFalse(live['history'])
        self.assertFalse(stream.window(1, {})['history'])
        self.tick = 2
        stream.append(2, 5, 6)
        self.tenant.flush()
        self.assertEqual([p[2:] for p in other.window(2, {})['history']], [[5, 6]])

    def test_slow_flush_does_not_block_sampling_or_swallow_next_batch(self):
        stream = self.main.history('nic')
        stream.append(0, .25, 2)
        entered, release = threading.Event(), threading.Event()
        batch = self.main.store.batch

        def slow(*args):
            entered.set()
            self.assertTrue(release.wait(4))
            batch(*args)

        with patch.object(self.main.store, 'batch', side_effect=slow):
            worker = threading.Thread(target=self.main.flush)
            worker.start()
            try:
                self.assertTrue(entered.wait(3))
                self.tick = 1
                stream.append(1, 3, 4)
                self.assertEqual(len(stream.payload(1)['history']), 2)
            finally:
                release.set()
                worker.join(5)
        self.main.flush()
        rows = self.open('main').history('nic').window(1, dict(span=300))['history']
        self.assertEqual([p[2:] for p in rows], [[.25, 2], [3, 4]])

    def test_failure_is_bounded_and_retries_after_recovery(self):
        stream = self.main.history('nic')
        with patch.object(self.main.store, 'batch', side_effect=OSError('disk full')), self.assertLogs(level='ERROR'):
            for self.tick in range(480):
                stream.append(self.tick, 123, 456)
                self.main.flush(False)
        self.assertLessEqual(len(self.main._pending['nic']), 360)
        self.assertIn('写入失败', stream.payload(self.tick)['warning'])
        self.main.flush()
        self.assertFalse(stream.payload(self.tick)['warning'])
        with patch.object(self.main.store, 'window', side_effect=OSError()):
            response = stream.window(self.tick, dict(span=300))
            self.assertEqual(len(response['history']), 301)
            self.assertIn('存档', response['warning'])

    def test_malformed_settings_do_not_clear_existing_archive(self):
        self.main.change(dict(action='clear'))
        self.main.history('nic').append(0, 1, 2)
        self.main.flush()
        original = self.settings.read_bytes()
        self.settings.write_bytes(b'{}')
        restarted = self.open('main')
        self.assertFalse(restarted.background)
        restarted.flush()
        self.settings.write_bytes(original)
        self.assertEqual(len(restarted.history('nic').window(0, {})['history']), 1)
