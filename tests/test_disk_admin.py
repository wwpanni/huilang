"""Maintenance tests: never scan or mutate host logs or run system commands."""
import fcntl
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import disk_admin as disk


class DiskTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for key in ('MAIN', 'XRAY', 'TENANT', 'LOG'):
            path = self.root / key
            path.mkdir(mode=0o700)
            self.start(patch.object(disk, key, path))
        self.folder = disk.LOG / 'huilang'
        self.folder.mkdir(mode=0o700)
        self.cert = self.folder / disk.CERT
        self.command = self.start(patch.object(subprocess, 'run', side_effect=AssertionError('not mocked')))
        self.start(patch.object(disk, '_readonly', return_value=[]))
        self.start(patch.object(disk, '_unit', return_value='运行中'))

    def start(self, ctx):
        self.addCleanup(ctx.stop)
        return ctx.start()

    @staticmethod
    def old(path, days=2):
        path.write_bytes(b'old')
        when = time.time() - days * disk.DAY
        os.utime(path, (when, when))
        return path

    def manual(self, *items):
        return disk.run_manual({'items': list(items), 'confirm': True, 'policy': disk.policy()})

    def test_preview_no_writes_then_revalidate_and_run_only_selected(self):
        locks = disk.XRAY / 'login_lock.json'
        locks.write_text(json.dumps({'old':{'locked_until':0},'on':{'locked_until':time.time()+3600}}))
        stale = self.old(disk.MAIN / '.huilang-disk-policy.json-0123abcd.tmp')
        self.cert.write_bytes(b'a' * disk.MIB)
        def snapshot():
            return {p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        before = snapshot()
        data = disk.scan()
        self.assertEqual(snapshot(), before)
        self.assertEqual([r['count'] for r in data['items']], [1, 1, 0])
        self.assertTrue(data['items'][2]['rotate'])
        stale.touch()
        self.assertFalse(self.manual('temp', 'locks')['failed'])
        self.assertTrue(stale.exists())
        self.assertEqual(set(json.loads(locks.read_text())), {'on'})
        self.assertEqual(self.cert.read_bytes(), before[self.cert])
        self.assertEqual(disk.scan()['history'][0]['source'], '手动清理')

    def test_unsafe_or_stale_manual_requests(self):
        valid = dict(items=['temp'], confirm=True, policy=disk.policy())
        for invalid in (None, [], {}, dict(valid, confirm=1), dict(valid, confirm=False), dict(valid, path='/tmp'),
                        *(dict(valid, items=x) for x in ([], ['..'], ['cert','cert'], ['temp','ufw'], 'temp', [{}]))):
            with self.assertRaises(ValueError):
                disk.run_manual(invalid)
        for option, bad in [('temp_hours', 23),('cert_days', 366),('cert_mb', True),('cert_keep', 0),('dir','/tmp')]:
            with self.assertRaises(ValueError):
                disk.save_policy({**disk.DEFAULTS, option:bad})
        disk.save_policy(dict(disk.DEFAULTS, temp_hours=96))
        with self.assertRaisesRegex(ValueError, '策略已经改变'):
            disk.run_manual(valid)
        self.assertEqual(disk._history(), [])
        with disk._mutex('.disk.lock'), self.assertRaises(RuntimeError):
            self.manual('temp')

    def test_exact_namespace_age_and_writer_lock(self):
        preserved = [self.old(disk.XRAY / n) for n in (
            'traffic_totals.json.tmp','config.json.bak.123','users.json','random.tmp',
            '.huilang-config.json-longlonglong.tmp','.huilang-billing.json-12345678.tmp')]
        protected = self.old(disk.MAIN / 'traffic_totals.pre-billing.json')
        alias = disk.MAIN / '.huilang-config.json-12345678.tmp'
        alias.symlink_to(protected)
        hard = disk.XRAY / alias.name
        os.link(protected, hard)
        stale = self.old(disk.XRAY / '.huilang-fwd.json-12345678.tmp')
        fresh = disk.XRAY / '.huilang-fwd.json-87654321.tmp'
        fresh.touch()
        with disk.staged_file(disk.XRAY / 'config.json') as handle:
            handle.write('valid')
            handle.flush()
            os.utime(handle.name, (123, 123))
            self.assertFalse(self.manual('temp')['failed'])
            self.assertFalse(stale.exists())
            self.assertTrue(all(p.exists() for p in [*preserved, alias, hard, protected, fresh, Path(handle.name)]))
        self.assertEqual((disk.XRAY / 'config.json').read_text(), 'valid')

    def test_retention_of_archives_only_and_gzip_round_trip(self):
        disk.save_policy(dict(disk.DEFAULTS, cert_keep=2))
        legacy = self.old(disk.LOG / disk.CERT, 40)
        unrelated = self.old(self.folder / (disk.CERT + '.1.gz'), 40)
        self.old(self.folder / (disk.CERT + '.hl-1000000000000000000-deadbeef.gz'), 35)
        self.assertEqual(disk.scan()['items'][2]['count'], 1)
        for c in (b'a', b'b', b'c'):
            self.cert.write_bytes(c * disk.MIB)
            self.assertIn('已轮转', disk.run_scheduled(['cert']))
            self.assertFalse(self.cert.exists())
        archives = sorted(p for p in self.folder.iterdir() if disk.ARCHIVE.fullmatch(p.name))
        self.assertEqual([gzip.decompress(p.read_bytes()) for p in archives], [b'b'*disk.MIB,b'c'*disk.MIB])
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in archives))
        self.assertTrue(legacy.exists() and unrelated.exists())

    def test_failed_rotation_preserves_original_and_reports_failure(self):
        original = b'x' * disk.MIB
        self.cert.write_bytes(original)
        with disk._mutex('.cert-issue.lock'), self.assertRaises(RuntimeError):
            disk.run_scheduled(['cert'])
        with patch.object(disk.shutil, 'copyfileobj', side_effect=OSError('disk full')):
            self.assertTrue(self.manual('cert')['failed'])
        self.assertEqual(self.cert.read_bytes(), original)
        self.assertEqual(list(self.folder.iterdir()), [self.cert])
        self.assertTrue(all(row['failed'] for row in disk._history()))

    def test_bad_directory_or_log_link_never_followed(self):
        real = self.root / 'other'
        real.write_bytes(b'x' * disk.MIB)
        self.cert.symlink_to(real)
        self.assertIn('error', disk.scan()['items'][2])
        self.assertTrue(self.manual('cert')['failed'])
        self.folder.chmod(0o777)
        self.assertTrue(self.manual('temp')['failed'])
        self.assertEqual(real.stat().st_size, disk.MIB)

    def test_automatic_idle_run_no_history_churn_and_bounded_results(self):
        disk._run(list(disk.LABELS), '自动维护')
        self.assertFalse((disk.MAIN / 'disk-history.json').exists())
        (disk.MAIN / 'disk-history.json').write_text(json.dumps([{'time':i} for i in range(100)]))
        first = [{'paths':['/'], 'total':100, 'free':17}]
        second = [{'paths':['/'], 'total':100, 'free':13}]
        with patch.object(disk, 'volumes', side_effect=[first,second]):
            self.assertEqual(self.manual('temp')['delta'], -4)
        self.assertEqual(len(disk._history()), 100)
        self.assertEqual(disk._history()[-1]['time'],98)

    def test_partitions_reserved_blocks_and_independent_inode_warning(self):
        fs = SimpleNamespace(f_blocks=105,f_bfree=35,f_bavail=30,f_frsize=100*disk.MIB,f_files=100,f_favail=5)
        with patch.object(disk.os, 'statvfs', return_value=fs):
            v = disk.volumes()[0]
            self.assertEqual((v['percent'],v['inode'],v['level']), (70,95,4))
            self.assertIn('inode',v['warning'])
            fs.f_files = 0
            self.assertEqual(disk.volumes()[0]['level'],1)
            fs.f_frsize = disk.MIB
            self.assertIn('不足 1 GiB',disk.volumes()[0]['warning'])

    def test_read_only_meter_never_follows_directory_links(self):
        (disk.LOG / 'ufw.log').write_bytes(b'123')
        (disk.LOG / 'other').symlink_to(disk.MAIN, target_is_directory=True)
        (disk.MAIN / 'ufw.log').write_bytes(b'12345')
        self.assertEqual(disk._meter(disk.LOG, r'ufw\.log', 2), 3)
        self.assertIsNone(disk._meter(disk.LOG / 'other', r'ufw\.log'))

    def test_journal_policy_displays_last_configured_limits_only(self):
        self.command.side_effect = None
        self.command.return_value.stdout = ('# SystemMaxUse=1G\n[Journal]\nSystemMaxUse=512M\n'
                                            'SystemMaxUse=100M\nMaxRetentionSec=7day\nOther=unknown\n')
        self.assertEqual(disk._journal_policy(),'journald 运行中 · 持久容量 100M、保留时间 7day')
        self.command.side_effect = OSError()
        self.assertIn('无法读取',disk._journal_policy())

    def test_log_policy_roundtrip_and_log_usage(self):
        target = self.root / 'journald.conf.d' / '99-huilang-retention.conf'
        with patch.object(disk, 'JOURNALD_FILE', target), \
                patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as run:
            disk.save_log_policy({'retention_days': 14})
            with self.assertRaises(ValueError):
                disk.save_log_policy({'retention_days': 0})
            self.assertEqual(disk.log_policy()['retention_days'], 14)
            self.assertIn('MaxRetentionSec=14day', target.read_text())
            run.assert_called_once_with(['systemctl', 'restart', 'systemd-journald'],
                                        check=True, capture_output=True, timeout=5)
        data = disk.scan()
        self.assertEqual(data['log_policy']['retention_days'], 14)
        self.assertTrue(any(row['name'] == '证书申请日志' for row in data['log_usage']['rows']))
