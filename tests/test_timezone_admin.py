"""Exercise live changes using private TZif links; never call the real timedatectl."""
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import cert_admin
import disk_admin
import huilang_time as clock
import timezone_admin as host


class ServerTimeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.local = self.root / 'localtime'
        for item in (patch.object(clock, 'LOCALTIME', self.local), patch.object(disk_admin, 'MAIN', self.root),
                     patch.object(host, '_sync_cache', (0, None))):
            item.start()
            self.addCleanup(item.stop)
        self.cmd = patch.object(subprocess, 'run', side_effect=AssertionError('Unexpected command'))
        self.run = self.cmd.start()
        self.addCleanup(self.cmd.stop)
        self.switch('UTC')

    def switch(self, name):
        link = self.root / 'pending'
        link.symlink_to(clock.ZONE_ROOT / name)
        link.replace(self.local)

    def test_runtime_switch_maintenance_and_cert_history(self):
        ts = int(datetime(2026, 12, 31, 18, 0, tzinfo=timezone.utc).timestamp())
        old = clock.revision()
        history = self.root / 'disk-history.json'
        history.write_text(json.dumps([dict(time='2026-12-31 18:00:00'), dict(at=ts), dict(time='unknown')]))
        disk_admin.anchor_history()
        before = history.read_bytes()
        self.switch('Asia/Shanghai')
        self.assertNotEqual(clock.revision(), old)
        self.assertEqual(clock.zone_name(), 'Asia/Shanghai')
        self.assertEqual(cert_admin._time(ts), '2027-01-01 02:00:00')
        disk_admin.anchor_history()
        self.assertEqual(history.read_bytes(), before)
        first, second, other = disk_admin._history()
        self.assertTrue(first['inferred'])
        self.assertEqual(first['at'], ts)
        self.assertEqual(first['time'], second['time'])
        self.assertEqual(second['time'], cert_admin._time(ts))
        self.assertEqual(other, {'time':'unknown'})
        self.switch('Asia/Tokyo')
        self.assertEqual(clock.stamp(ts), '2027-01-01 03:00:00')
        self.switch('America/New_York')
        self.assertEqual(clock.stamp(ts), '2026-12-31 13:00:00')
        self.assertEqual(clock.label(ts), 'America/New_York（UTC-05:00）')
        self.assertIn('UTC-04:00', clock.label(ts - 180*86400))

    def test_dbus_unavailable_and_unknown_ntp_do_not_break_home(self):
        self.run.side_effect = subprocess.TimeoutExpired('timedatectl', 6)
        data = host.status()
        self.assertIsNone(data['synced'])
        self.assertEqual(data['zone'], 'UTC')
        self.assertEqual(host.status()['synced'], None)
        self.run.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, 'systemd'):
            host.options()

    def test_set_error_or_mismatch_never_reports_success_or_retries(self):
        request = dict(zone='Asia/Tokyo', previous='UTC', confirm=True)
        for failure in (subprocess.TimeoutExpired('timedatectl', 6), 'UTC'):
            self.run.reset_mock()
            self.run.side_effect = [Mock(stdout='Asia/Tokyo\n'),
                                    failure if isinstance(failure, Exception) else Mock(stdout=''), Mock(stdout='UTC')]
            refresh = Mock()
            with self.assertRaises(RuntimeError):
                host.change(request, Mock(), refresh)
            refresh.assert_not_called()
            writes = [c.args[0] for c in self.run.call_args_list if 'set-timezone' in c.args[0]]
            self.assertEqual(writes, [['/usr/bin/timedatectl', '--no-pager', '--no-ask-password',
                                       'set-timezone', 'Asia/Tokyo']])
            self.assertEqual(clock.zone_name(), 'UTC')

    def test_preview_same_instant_and_read_only(self):
        self.run.side_effect = [Mock(stdout='Asia/Kathmandu\n')]
        with patch.object(host.time, 'time', return_value=0):
            preview = host.preview('Asia/Kathmandu')
        self.assertEqual(preview['current']['now'], '1970-01-01 00:00:00')
        self.assertEqual(preview['target']['now'], '1970-01-01 05:30:00')
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args[0][-1], 'list-timezones')
