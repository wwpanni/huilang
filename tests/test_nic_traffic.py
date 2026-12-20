"""Offline calendar boundaries and per-interface dashboard checkpoints."""
from datetime import datetime
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import huilang_time as clock
import nic_traffic


class NicTrafficTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'meter.json'
        zone = patch.object(clock, 'zone', return_value=clock.ZoneInfo('Asia/Shanghai'))
        self.zone = zone.start()
        self.addCleanup(zone.stop)
        self.now = self.instant('2024-01-30 23:59:58')
        self.nic = {'wan': (200, 500), 'tun': (300, 100)}
        self.restart()

    def instant(self, text):
        return clock.wall(datetime.fromisoformat(text), strict=True)

    def restart(self, boot='boot-one'):
        self.meter = nic_traffic.Meter(self.path)
        self.meter.boot = boot

    def info(self):
        return self.meter.snapshot(self.nic, self.now)['nicPeriod']

    def totals(self):
        return self.meter.snapshot(self.nic, self.now)['netTraffic']

    def save(self, mode, **kwargs):
        self.meter.change(dict(action='save', revision=self.info()['revision'], mode=mode, **kwargs),
                          self.nic, self.now)

    def sample(self, when, **nic):
        self.now = self.instant(when)
        self.nic = nic
        self.meter.sample(nic, self.now)

    def test_default_no_io_and_first_schedule_preserves_reads(self):
        self.assertEqual(self.info()['mode'], 'boot')
        self.assertEqual(self.totals(), dict(recv=500, sent=600))
        self.sample('2024-01-30 23:59:59', wan=(700, 800))
        self.assertFalse(self.path.exists())
        self.save('monthly', day=31, at='00:00')
        self.assertEqual(self.totals(), dict(recv=700, sent=800))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.info()['next'], '2024-01-31 00:00:00')
        self.sample('2024-01-31 00:00:00', wan=(710, 820))
        self.assertEqual(self.totals(), dict(recv=0, sent=0))
        self.assertEqual(self.info()['next'], '2024-02-29 00:00:00')
        self.sample('2024-02-29 00:00:01', wan=(900, 830))
        self.assertEqual(self.info()['next'], '2024-03-31 00:00:00')
        self.sample('2024-12-31 00:00:00', wan=(905, 840))
        self.assertEqual(self.info()['next'], '2025-01-31 00:00:00')
        self.sample('2025-01-31 00:00:00', wan=(907, 860))
        self.assertEqual(self.info()['next'], '2025-02-28 00:00:00')

    def test_weekly_reconfigure_no_reset_then_restore_boot(self):
        self.save('weekly', day=3, at='04:15')
        self.assertEqual(self.info()['next'], '2024-01-31 04:15:00')
        self.sample('2024-01-31 04:15:01', wan=(800, 700))
        self.assertEqual(self.info()['next'], '2024-02-07 04:15:00')
        self.sample('2024-01-31 04:16:00', wan=(850, 790))
        self.save('daily', at='01:00')
        self.assertEqual(self.info()['next'], '2024-02-01 01:00:00')
        self.assertEqual(self.totals(), dict(recv=50, sent=90))
        self.save('boot')
        self.restart()
        self.assertEqual(self.info()['next'], '')
        self.assertEqual(self.totals(), dict(recv=850, sent=790))

    def test_missed_one_off_baselines_only_once_even_after_restart(self):
        self.save('once', at='2024-01-31T00:00')
        self.sample('2024-01-31 00:00:00')
        self.assertEqual(self.totals(), dict(recv=None, sent=None))
        self.assertIn('等待', self.info()['warning'])
        self.restart()
        self.sample('2024-02-02 05:20:10', wan=(3000, 4000))
        self.assertEqual(self.info()['since'], '2024-02-02 05:20:10')
        self.assertEqual(self.info()['next'], '')
        self.restart()
        self.sample('2024-02-03 00:00:01', wan=(3100, 4100))
        self.assertEqual(self.totals(), dict(recv=100, sent=100))
        self.assertEqual(self.info()['next'], '')

    def test_restarts_gaps_replaced_devices_and_independent_counter_rollbacks(self):
        self.save('daily', at='00:00')
        self.sample('2024-01-31 00:00:00', wan=(900, 500), tun=(30, 40))
        self.sample('2024-01-31 00:00:01', wan=(920, 515), tun=(35, 41))
        self.assertEqual(self.totals(), dict(recv=25, sent=16))
        self.restart()
        self.sample('2024-01-31 00:00:02')
        self.sample('2024-01-31 00:00:03', wan=(950, 540), tun=(40, 45))
        self.assertEqual(self.totals(), dict(recv=60, sent=45))
        self.sample('2024-01-31 00:00:04', wan=(10, 550), new=(70000, 60000))
        self.assertEqual(self.totals(), dict(recv=60, sent=55))
        self.restart('boot-two')
        self.sample('2024-01-31 00:05:00', wan=(100, 30))
        self.assertEqual(self.totals(), dict(recv=160, sent=85))
        self.restart('boot-two')
        self.sample('2024-01-31 00:05:10', wan=(105, 35))
        self.assertEqual(self.totals(), dict(recv=165, sent=90))

    def test_invalid_rules_and_stale_clients_cannot_overwrite_state(self):
        for mode, fields in [('monthly', dict(day=0)), ('monthly', dict(day=32)),
                             ('weekly', dict(day=8)), ('weekly', dict(day=False)),
                             ('daily', dict(day=5)), ('other', {}), ('boot', {}), ('once', {})]:
            with self.subTest(mode=mode, fields=fields), self.assertRaises(ValueError):
                self.save(mode, at='03:12', **fields)
        for when in ('2024-02-30T00:00', '2024-01-30T14:00', '2024-01-31 15:00', '2024-13-01T10:05', 1707800000):
            with self.subTest(when=when), self.assertRaises(ValueError):
                self.save('once', at=when)
        self.assertFalse(self.path.exists())
        self.save('daily', at='00:00')
        old = dict(action='save', mode='boot', revision=self.info()['revision'])
        self.sample('2024-01-31 00:00:00', wan=(1, 2))
        with self.assertRaisesRegex(ValueError, '已变化'):
            self.meter.change(old, self.nic, self.now)
        self.assertEqual(self.info()['mode'], 'daily')

    def test_timezone_change_preserves_next_instant_and_uses_new_calendar_after_it(self):
        self.save('daily', at='00:00')
        self.zone.return_value = clock.ZoneInfo('UTC')
        self.assertEqual(self.info()['next'], '2024-01-30 16:00:00')
        self.sample('2024-01-30 16:00:01', wan=(900, 500))
        self.assertEqual(self.info()['next'], '2024-01-31 00:00:00')

    def test_dst_gap_and_fold(self):
        self.zone.return_value = clock.ZoneInfo('America/New_York')
        self.now = self.instant('2024-03-09 18:00:00')
        with self.assertRaisesRegex(ValueError, '夏令时'):
            self.save('once', at='2024-03-10T02:30')
        self.save('daily', at='02:30')
        self.assertEqual(self.info()['next'], '2024-03-10 03:30:00')
        self.sample('2024-11-02 18:00:00', wan=(40, 50))
        self.save('daily', at='01:30')
        self.sample('2024-11-03 01:30:00', wan=(50, 70))
        self.meter.sample({'wan': (70, 100)}, self.now + 3600)
        self.assertEqual(self.totals(), dict(recv=20, sent=30))
        self.assertEqual(self.info()['next'], '2024-11-04 01:30:00')

    def test_atomic_failure_after_rollover_retries_without_resetting_twice(self):
        self.save('daily', at='00:00')
        with patch.object(nic_traffic, 'staged_file', side_effect=OSError('full')):
            with self.assertRaises(OSError):
                self.save('weekly', day=5, at='09:00')
            self.assertEqual(self.info()['mode'], 'daily')
            self.sample('2024-01-31 00:00:00', wan=(800, 600))
            self.assertIn('磁盘', self.info()['warning'])
        self.sample('2024-01-31 00:00:01', wan=(820, 630))
        self.restart()
        self.assertEqual(self.info()['warning'], '')
        self.assertEqual(self.totals(), dict(recv=20, sent=30))

    def test_unreadable_state_never_silently_uses_boot_values(self):
        for raw in ('{', '[]', '{"rule":{"mode":"daily"}}'):
            self.path.write_text(raw)
            self.restart()
            self.assertTrue(self.info()['warning'])
            self.assertEqual(self.totals(), dict(recv=None, sent=None))
            with self.assertRaises(RuntimeError):
                self.save('boot')
            self.assertEqual(self.path.read_text(), raw)
