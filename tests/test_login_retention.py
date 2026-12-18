"""Run with python3 -B -m unittest discover -s tests -p test_login_retention.py."""

import json
import os
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import login_retention as login


NOW = 1_800_000_000.0
DAY = 86400


class LoginRetentionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / 'login_lock.json'
        self.lock = self.root / 'login_lock.json.lock'
        clock = patch.object(login, 'time')
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.clock.time.return_value = NOW

    def seed(self, records, age=0):
        self.path.write_text(json.dumps(records, indent=2), encoding='utf-8')
        os.utime(self.path, (NOW - age, NOW - age))

    def records(self):
        return json.loads(self.path.read_text(encoding='utf-8'))

    def test_missing_store_and_preview_do_not_touch_files(self):
        empty = {'size': 0, 'count': 0, 'bytes': 0}
        for path in (self.path, self.root / 'missing' / self.path.name):
            self.assertEqual(login.left(path, 'a'), 0)
            self.assertEqual(login.inspect_records(path), empty)
            self.assertEqual(login.inspect_records(path, clean=True), empty)
        self.assertEqual(list(self.root.iterdir()), [])
        self.seed({'a': {'fails': 0, 'locked_until': NOW},
                   'b': {'fails': 0, 'until': NOW + 0.1},
                   'c': {'fails': 2, 'last_fail': NOW - DAY},
                   'd': {'fails': 1, 'last_fail': NOW - DAY + 0.01}})
        old = self.path.read_bytes()
        self.assertEqual(login.left(str(self.path), 'b'), 1)
        preview = login.inspect_records(self.path)
        self.assertFalse(self.lock.exists())
        self.assertEqual(self.path.read_bytes(), old)
        self.assertEqual(login.inspect_records(str(self.path), clean=True), preview)
        self.assertEqual(preview, {'size': len(old), 'count': 2, 'bytes': len(old) - self.path.stat().st_size})
        self.assertEqual(set(self.records()), {'b', 'd'})
        inode = self.path.stat().st_ino
        self.assertEqual(login.inspect_records(self.path, clean=True)['count'], 0)
        self.assertEqual(self.path.stat().st_ino, inode)

    def test_both_panels_count_from_last_failure_and_unlock(self):
        for tenant, field in ((False, 'locked_until'), (True, 'until')):
            path = self.root / field
            key = 'tenant|ip' if tenant else 'ip|user'

            def fail_at(ts):
                self.clock.time.return_value = ts
                return login.fail(path, key, 3, 60, tenant=tenant)

            self.assertEqual(fail_at(NOW), 0)
            self.assertEqual(fail_at(NOW + DAY), 0)  # exact TTL: start afresh
            self.assertEqual(fail_at(NOW + 2 * DAY - 1), 0)
            locked_at = NOW + 2 * DAY + 1
            self.assertEqual(fail_at(locked_at), 60)
            rec = json.loads(path.read_bytes())[key]
            self.assertEqual(rec[field], locked_at + 60)
            self.assertEqual(rec['fails'], 0)
            self.assertEqual(fail_at(locked_at + 10), 50)
            self.assertFalse(login.clear(path, key))
            self.assertEqual(login.left(path, key), 50)
            self.assertEqual(fail_at(locked_at + 60), 0)
            self.assertEqual(json.loads(path.read_bytes())[key]['fails'], 1)
            self.assertTrue(login.clear(path, key))
            self.assertEqual(json.loads(path.read_bytes()), {})

    def test_old_deadline_does_not_expire_recent_legacy_failures(self):
        self.seed({'a': {'fails': 2, 'locked_until': NOW - 2 * DAY},
                   'b': {'fails': 1, 'until': NOW - 2 * DAY},
                   'c': {'fails': 1}, 'd': {'until': NOW - 1}}, age=DAY - 10)
        self.assertEqual(login.inspect_records(self.path)['count'], 1)
        self.assertEqual(login.fail(self.path, 'a', 3, 60), 60)
        self.assertEqual(set(self.records()), {'a', 'b', 'c'})
        self.clock.time.return_value = NOW + 10
        self.assertTrue(login.clear(self.path, 'absent'))
        self.assertEqual(set(self.records()), {'a'})
        self.seed({'legacy': {'fails': 1}}, age=DAY)
        self.assertEqual(login.inspect_records(self.path, clean=True)['count'], 1)

    def test_tenant_cleanup_only_matches_exact_non_locked_keys(self):
        self.seed({'t|a': {'fails': 1}, 't2|a': {'fails': 1},
                   't|b': {'until': NOW + 1, 'fails': 1, 'last_fail': NOW - 2 * DAY},
                   't|c': {'locked_until': NOW + 1}, 'u|a': {'until': NOW - 1}})
        self.assertEqual(login.inspect_records(self.path, removed_tenant='t')['count'], 2)
        login.inspect_records(self.path, clean=True, removed_tenant='t')
        self.assertEqual(set(self.records()), {'t2|a', 't|b', 't|c'})
        self.assertFalse(login.clear(self.path, 't|c'))
        self.clock.time.return_value = NOW + 1
        self.assertEqual(login.inspect_records(self.path, clean=True)['count'], 2)

    def test_concurrent_writers_and_cleanup_share_lock(self):
        self.seed({'old': {'fails': 1, 'last_fail': NOW - DAY}, 'locked': {'until': NOW + 1}})
        barrier = Barrier(8, timeout=10)

        def run(worker):
            barrier.wait()
            for _ in range(5):
                if worker == 0:
                    login.inspect_records(self.path, clean=True)
                elif worker == 1:
                    self.assertFalse(login.clear(self.path, 'locked'))
                else:
                    login.fail(self.path, 'counter', 100, 60, tenant=True)

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(run, range(8)))
        self.assertEqual(set(self.records()), {'counter', 'locked'})
        self.assertEqual(self.records()['counter']['fails'], 30)

    def test_invalid_records_never_overwritten(self):
        for raw in ('', '[]', '{', '{"a":null}', '{"a":{}}', '{"a":{"fails":true}}',
                    '{"a":{"until":"x"}}', '{"a":{"locked_until":NaN}}',
                    '{"a":{"until":1,"extra":Infinity}}',
                    '{"a":{"until":1e999}}', '{"a":{"until":1,"until":2}}'):
            self.path.write_text(raw)
            with self.subTest(raw=raw):
                for op in (lambda: login.left(self.path, 'a'), lambda: login.clear(self.path, 'a'),
                           lambda: login.fail(self.path, 'a', 3, 60),
                           lambda: login.inspect_records(self.path, clean=True)):
                    with self.assertRaises(ValueError):
                        op()
                self.assertEqual(self.path.read_text(), raw)

    def test_reject_symlink_hardlink_and_non_regular_files(self):
        target = self.root / 'target'
        target.write_text('{"a":{"until":1}}')
        for name in (self.path.name, self.lock.name):
            for make in (os.symlink, os.link, lambda _, path: os.mkfifo(path)):
                with self.subTest(name=name, make=make), tempfile.TemporaryDirectory(dir=self.root) as d:
                    path = Path(d) / self.path.name
                    if name == self.lock.name:
                        path.write_text(target.read_text())
                    make(target, Path(d) / name)
                    with self.assertRaises(OSError):
                        login.inspect_records(path, clean=True)
                    with self.assertRaises(OSError):
                        login.fail(path, 'x', 3, 60)
                    self.assertEqual(target.read_text(), '{"a":{"until":1}}')
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            login.fail(alias / self.path.name, 'x', 3, 60)
        self.assertFalse(self.lock.exists())

    def test_directory_replaced_by_symlink_during_write(self):
        data, moved, other = (self.root / s for s in ('data', 'moved', 'other'))
        data.mkdir()
        other.mkdir()
        other_file = other / self.path.name
        other_file.write_text('unrelated')
        replace = os.replace

        def switch(*args, **kwargs):
            data.rename(moved)
            data.symlink_to(other, target_is_directory=True)
            replace(*args, **kwargs)

        with patch.object(login.os, 'replace', side_effect=switch):
            login.fail(data / self.path.name, 'a', 3, 60)
        self.assertEqual(other_file.read_text(), 'unrelated')
        self.assertEqual(list(other.iterdir()), [other_file])
        self.assertEqual(json.loads((moved / self.path.name).read_bytes())['a']['fails'], 1)

    def test_mode_owner_and_atomic_failure(self):
        self.seed({'old': {'until': NOW - 1}})
        self.path.chmod(0o640)
        original = self.path.stat()
        data = self.path.read_bytes()
        for obj, method in ((login.fcntl, 'flock'), (login.os, 'fsync'), (login.os, 'replace')):
            with patch.object(obj, method, side_effect=OSError), self.assertRaises(OSError):
                login.inspect_records(self.path, clean=True)
            self.assertEqual(self.path.read_bytes(), data)
            self.assertEqual(set(self.root.iterdir()), {self.path, self.lock})
        login.inspect_records(self.path, clean=True)
        current = self.path.stat()
        self.assertEqual(stat.S_IMODE(current.st_mode), 0o640)
        self.assertEqual((current.st_uid, current.st_gid), (original.st_uid, original.st_gid))

    def test_foreign_directory_needs_preexisting_lock(self):
        self.seed({'old': {'until': NOW - 1}})
        with patch.object(login.os, 'geteuid', return_value=os.geteuid() + 1):
            with self.assertRaises(PermissionError):
                login.inspect_records(self.path, clean=True)
            self.assertFalse(self.lock.exists())

    def test_substituted_temporary_file_is_neither_installed_nor_unlinked(self):
        self.seed({'old': {'until': NOW - 1}})
        substituted = self.root / '.login-fixed'

        def swap(_):
            substituted.rename(self.root / 'moved')
            substituted.write_text('other')

        with patch.object(login.secrets, 'token_hex', return_value='fixed'), \
                patch.object(login.os, 'fsync', side_effect=swap), self.assertRaises(OSError):
            login.inspect_records(self.path, clean=True)
        self.assertIn('old', self.records())
        self.assertEqual(substituted.read_text(), 'other')

    @unittest.skipUnless(os.geteuid() == 0, 'requires chown inside the temporary directory')
    def test_root_cleanup_preserves_tenant_ownership(self):
        self.seed({'old': {'until': NOW - 1}, 'live': {'until': NOW + 1}})
        self.lock.touch(mode=0o600)
        self.path.chmod(0o600)
        try:
            for path in (self.path, self.lock, self.root):
                os.chown(path, 65534, 65534)
        except PermissionError:
            self.skipTest('temporary directory does not support chown')
        self.root.chmod(0o2770)
        self.assertEqual(login.inspect_records(self.path, clean=True)['count'], 1)
        self.assertEqual(set(self.records()), {'live'})
        for path in (self.path, self.lock):
            info = path.stat()
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (65534, 65534, 0o600))


if __name__ == '__main__':
    unittest.main()
