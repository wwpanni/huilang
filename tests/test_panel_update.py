"""Exercise checks and the independent worker using temporary files and no real commands."""
import fcntl
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import panel_update as update


TAG = 'v1.1.10'


def package(version=TAG, extra=None):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        archive.writestr(f'HuiLang-{TAG}/install.sh', '# mock installer')
        archive.writestr(f'HuiLang-{TAG}/limit/VERSION', version)
        if extra:
            archive.writestr(extra, 'invalid')
    return output.getvalue()


def release(data, tag=TAG):
    return dict(tag_name=tag, body='测试更新', draft=False, prerelease=False,
                assets=[dict(name=f'HuiLang-{tag}.zip', state='uploaded', size=len(data),
                             digest='sha256:' + hashlib.sha256(data).hexdigest())])


class UpdateTest(unittest.TestCase):
    def test_worker_module_loads_under_isolated_python(self):
        code = ("import importlib.util, sys\n"
                "spec = importlib.util.spec_from_file_location('panel_update_probe', sys.argv[1])\n"
                "module = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(module)\n"
                "print('probe-ok', module._component_jobs_active())\n")
        proc = subprocess.Popen([sys.executable, '-I', '-c', code,
                                 str(Path(__file__).resolve().parents[1] / 'lib' / 'panel_update.py')],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 0, stderr)
        self.assertIn('probe-ok', stdout)

    def mock(self, p):
        result = p.start()
        self.addCleanup(p.stop)
        return result

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.main = Path(temp.name) / 'main'
        self.limit = self.main.parent / 'limit'
        for root in (self.main, self.limit):
            root.mkdir()
            (root / 'VERSION').write_text('v1.1.9\n')
            (root / 'app.py').write_text('test')
        (self.main / 'panel_auth.json').write_text('{}')
        (self.main / 'url_prefix').write_text('/demo')
        self.units = Path(temp.name) / 'units'
        self.units.mkdir()
        for name, port in [('main', 16453), ('limit', 56012)]:
            (self.units / f'huilang-{name}.service').write_text(
                f'[Service]\nExecStart=/usr/local/bin/gunicorn -b 0.0.0.0:{port} app:app\n')
        self.mock(patch.multiple(update, MAIN=self.main, LIMIT=self.limit, UNITS=self.units,
                                 CURRENT='v1.1.9', _cache={}))
        self.payload = package()
        self.release = release(self.payload)
        self.download = self.mock(patch.object(update, '_download', side_effect=self.response))
        self.command = self.mock(patch.object(subprocess, 'run', side_effect=self.emulate))

    def response(self, url, size, *, package=False):
        if package:
            self.assertEqual(url, f'https://github.com/wwpanni/huilang/releases/download/{TAG}/HuiLang-{TAG}.zip')
            return self.payload
        self.assertEqual(url, 'https://api.github.com/repos/wwpanni/huilang/releases/latest')
        return json.dumps(self.release).encode()

    def emulate(self, args, **kwargs):
        if args[0] == '/bin/bash':
            self.assertEqual(args[1:], [str(kwargs['cwd'] / 'install.sh'), '--from-release', TAG, 'v1.1.9'])
            self.assertEqual(update.status()['job']['status'], 'running')
            for stream in ('stdout', 'stderr', 'stdin'):
                self.assertEqual(kwargs[stream], subprocess.DEVNULL)
            for root in (self.main, self.limit):
                (root / 'VERSION').write_text(TAG)
        else:
            self.assertEqual(args[0], 'systemctl')
        return subprocess.CompletedProcess(args, 0)

    def queue(self):
        data = update.check()
        update.seen(TAG)
        return update.start(TAG, data['revision'], True)

    def test_only_newer_unread_official_versions_have_badge(self):
        for tag in ('v1.0.12', 'v1.1.9'):
            self.release = release(self.payload, tag)
            update._cache.clear()
            data = update.check()
            self.assertFalse(data['unread'] or data['available'] or data['installable'])
        for fields in ({'draft':True}, {'prerelease':True}, {'tag_name':'v2.0.0-rc1'}, {'tag_name':'latest'}):
            self.release = dict(release(self.payload), **fields)
            update._cache.clear()
            data = update.check()
            self.assertTrue(data['warning'])
            self.assertFalse(data['unread'])
        self.command.assert_not_called()

    def test_read_persists_across_restart_until_a_new_release(self):
        self.assertTrue(update.check()['unread'])
        self.assertTrue(update.check()['unread'])
        self.download.assert_called_once()
        with self.assertRaises(ValueError):
            update.seen('v99.9.9')
        update.seen(TAG)
        update._cache.clear()
        self.assertFalse(update.check()['unread'])
        self.assertTrue(update.check()['installable'])
        self.release = release(self.payload, 'v1.2.0')
        update._cache.clear()
        self.assertTrue(update.check()['unread'])
        self.command.assert_not_called()

    def test_network_errors_do_not_mark_read_or_start_jobs(self):
        self.download.side_effect = RuntimeError('GitHub 暂不可用')
        for _ in range(2):
            data = update.check()
            self.assertFalse(data['unread'])
            self.assertIn('GitHub', data['warning'])
        self.download.assert_called_once()
        self.assertFalse((self.main/'update.json').exists())
        self.command.assert_not_called()

    def test_missing_or_invalid_asset_is_read_only(self):
        for fields in ({'digest':None}, {'size':update.MAX_PACKAGE + 1}, {'state':'new'}, {'name':'other.zip'}):
            self.release = release(self.payload)
            self.release['assets'][0].update(fields)
            update._cache.clear()
            data = update.check()
            self.assertTrue(data['available'])
            self.assertFalse(data['installable'])
            update.seen(TAG)
            with self.assertRaises(ValueError):
                update.start(TAG, data['revision'], True)
        self.command.assert_not_called()

    def test_worker_only_consumes_once_and_verifies_services(self):
        self.assertTrue(update.run())
        self.command.assert_not_called()
        self.assertEqual(self.queue()['job']['status'], 'queued')
        self.assertEqual(update.check()['job']['status'], 'queued')
        self.assertTrue(update.run())
        self.assertEqual(update.status()['job']['status'], 'success')
        self.assertTrue(update.run())
        commands = [c.args[0] for c in self.command.call_args_list]
        self.assertEqual(sum(cmd[0] == '/bin/bash' for cmd in commands), 1)
        self.assertEqual([cmd[-1] for cmd in commands[2:]], ['huilang-main','xray','huilang-limit-helper','huilang-limit'])
        self.assertEqual(self.download.call_count, 3)  # check, fresh check after confirmation, ZIP

    def test_paused_tenant_does_not_require_running_service(self):
        (self.limit / '.paused').touch()
        self.queue()
        self.assertTrue(update.run())
        self.assertNotIn('huilang-limit', [c.args[0][-1] for c in self.command.call_args_list])

    def test_failed_start_is_not_queued(self):
        self.command.side_effect = subprocess.TimeoutExpired('systemctl', 5)
        with self.assertRaises(RuntimeError):
            self.queue()
        self.assertEqual(update.status()['job']['status'], 'idle')
        self.assertTrue(update.run())
        self.command.assert_called_once()

    def test_worker_refuses_changed_notes_and_corrupt_zip(self):
        self.queue()
        self.release['body'] += '新的升级要求'
        self.assertFalse(update.run())
        self.assertIn('变化', update.status()['job']['message'])
        update._cache.clear()
        self.queue()
        self.payload += b'corrupt'
        self.assertFalse(update.run())
        self.assertIn('SHA-256', update.status()['job']['message'])
        self.assertEqual(self.command.call_count, 2)

    def test_unexpected_archive_layout_or_version(self):
        for payload in (package('v1.2.0'), package(extra=f'HuiLang-{TAG}/../bad'), package(extra='bad/file')):
            self.payload = payload
            self.release = release(payload)
            update._cache.clear()
            self.queue()
            self.assertFalse(update.run())
            self.assertEqual(update.status()['job']['status'], 'failed')
        self.assertEqual(self.command.call_count, 3)

    def test_busy_scheduler_cannot_overlap_update(self):
        self.queue()
        with (self.main / 'panel_tasks.sqlite3.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertFalse(update.run())
        self.assertIn('计划任务', update.status()['job']['message'])
        self.command.assert_called_once()

    def test_active_component_job_cancels_update(self):
        self.queue()
        self.command.reset_mock()
        with patch.object(update, '_component_jobs_active', return_value=True):
            self.assertFalse(update.run())
        self.assertIn('组件', update.status()['job']['message'])
        self.command.assert_not_called()

    def test_abandoned_queue_expires_instead_of_installing_later(self):
        self.queue()
        with patch.object(update.time, 'time', return_value=9_000_000_000):
            self.assertEqual(update.status()['job']['status'], 'failed')
        self.assertTrue(update.run())
        self.command.assert_called_once()

    def test_missing_panel_data_cancels_update(self):
        self.queue()
        (self.main / 'url_prefix').unlink()
        self.assertFalse(update.run())
        self.assertIn('不完整', update.status()['job']['message'])
        self.command.assert_called_once()

    def test_unrecoverable_port_cancels_before_running_installer(self):
        for unit in ('huilang-main', 'huilang-limit'):
            path = self.units / (unit + '.service')
            valid = path.read_text()
            for text in ('', '# ' + valid.splitlines()[1], valid * 2, 'ExecStart=app -b 0.0.0.0:99999'):
                path.write_text(text)
                self.queue()
                self.assertFalse(update.run())
                self.assertIn(unit + ' 原端口', update.status()['job']['message'])
                self.assertEqual(self.command.call_args.args[0][0], 'systemctl')
            path.write_text(valid)
