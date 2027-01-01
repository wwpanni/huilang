"""Offline certificate management, with no network, firewall, ACME or real services."""
import contextlib
import fcntl
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import cert_admin as cert
import nginx_sites
import panel_tasks as tasks


ROOT = Path(__file__).resolve().parents[1]
IP = '8.8.8.8'  # parsed as a string only, never contacted
DAY = 86400
ENABLED = {'LoadState': 'loaded', 'UnitFileState': 'enabled', 'ActiveState': 'active'}
DISABLED = {'LoadState': 'loaded', 'UnitFileState': 'disabled', 'ActiveState': 'inactive'}
SERVICE = {'LoadState': 'loaded', 'ActiveState': 'inactive', 'Result': 'success'}


class Certificates(unittest.TestCase):
    def mock(self, target, name, **kw):
        p = patch.object(target, name, **kw)
        obj = p.start()
        self.addCleanup(p.stop)
        return obj

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.main = root = Path(temp.name)
        self.mock(cert, 'MAIN', new=root)
        self.mock(cert, 'ACME', new=root / 'client' / 'acme.sh')
        self.mock(cert, 'LOG', new=root / 'log' / 'raw.log')
        self.mock(tasks, 'DB_PATH', new=root / 'tasks.db')
        (root / 'server_ip').write_text(IP)
        (root / 'tls.key').write_bytes(b'old key')
        (root / 'tls.crt').write_bytes(b'old cert')
        self.home = root / '.acme-ip'
        self.staging = self.home / IP
        self.staging.mkdir(mode=0o700, parents=True)
        self.chain = self.staging / 'fullchain.cer'
        self.key = self.staging / (IP + '.key')
        self.command = self.mock(cert.subprocess, 'run', side_effect=AssertionError('unmocked command'))
        import urllib.request
        self.download = self.mock(urllib.request, 'urlopen', side_effect=AssertionError('no network'))
        self.call = self.mock(cert, '_call')
        self.unit = self.mock(cert, '_unit', side_effect=lambda unit: ENABLED if unit == cert.TIMER else SERVICE)
        self.probe = self.mock(cert, '_probe', return_value='')
        self.mock(cert.node_firewall, 'lock', new=contextlib.nullcontext)
        self.firewall = self.mock(cert.node_firewall, 'state', return_value=('inactive', []))
        self.ssl = self.mock(cert.ssl, 'SSLContext')
        self.current = self.fake_cert('self')
        self.decode = self.mock(cert.ssl._ssl, '_test_decode_cert', side_effect=self.decode_path)

    def fake_cert(self, kind='le', ip=IP, start=-4*DAY, end=2*DAY):
        name = ((('commonName', ip),),)
        issuer = ((('organizationName', "Let's Encrypt" if kind == 'le' else 'Other CA'),),)
        def when(delta):
            return time.strftime('%b %d %H:%M:%S %Y GMT', time.gmtime(time.time() + delta))
        return {'subject': name, 'issuer': name if kind == 'self' else issuer,
                'subjectAltName': [('IP Address', ip)], 'notBefore': when(start), 'notAfter': when(end)}

    def decode_path(self, path):
        if Path(path).read_bytes() == b'new cert':
            return self.fake_cert(start=-60, end=6*DAY)
        return self.current

    def issue(self, ip, home, *, open_port):
        self.assertEqual((ip, home), (IP, self.home))
        self.chain.write_bytes(b'new cert')
        self.key.write_bytes(b'new key')

    def test_status_uses_real_binding_and_enabled_active_healthy_service(self):
        self.assertEqual(cert.status()['type'], 'self_signed')
        self.assertFalse(cert.status()['installed'])
        for kind, ip, end, installed, valid in [('le', IP, DAY, True, True), ('le', IP, -1, True, False),
                                               ('other', IP, DAY, False, True), ('le', '1.1.1.1', DAY, False, False)]:
            self.current = self.fake_cert(kind, ip, end=end)
            page = cert.status()
            self.assertEqual((page['installed'], page['valid'], page['bound_ip']), (installed, valid, ip))
            self.assertEqual(page['auto_renew'], 'enabled')
            self.assertGreaterEqual(page['remaining'], 0)
            self.assertTrue(page['expires'])
        self.assertEqual(cert._timer_state(DISABLED, SERVICE), 'disabled')
        for timer, service in [(dict(ENABLED, ActiveState='inactive'), SERVICE), ({}, SERVICE),
                               (ENABLED, dict(SERVICE, Result='exit-code')), (ENABLED, {})]:
            self.assertEqual(cert._timer_state(timer, service), 'error')
        (self.main / 'tls.crt').unlink()
        self.assertEqual(cert.status()['type'], 'unknown')
        self.call.assert_not_called()

    def test_install_apply_and_auto_enable_no_secrets(self):
        with patch.object(cert, '_issue', self.issue):
            self.assertIn('自动续期', cert.run('install'))
        self.assertEqual((self.main / 'tls.crt').read_bytes(), b'new cert')
        self.assertEqual((self.main / 'tls.key').read_bytes(), b'new key')
        self.assertEqual((self.main / '.tls-original.key').read_bytes(), b'old key')
        self.assertEqual((self.main / 'tls.key').stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.call.call_args.args[0], ['systemctl', 'enable', '--now', cert.TIMER])
        self.assertIn('安装证书', cert.status()['last_result'])
        self.assertNotIn('new key', json.dumps(cert.status()))
        with self.assertRaisesRegex(cert.CertError, '36 小时'):
            cert.run('cert_issue')
        self.assertIn('尚未到', cert.run('cert_renew'))
        self.assertEqual(cert.status()['error'], '')
        self.assertEqual(len(cert.status()['logs']), 3)

    def test_no_key_or_certificate_overwrite_on_validation_failure(self):
        self.issue(IP, self.home, open_port=True)
        self.ssl.return_value.load_cert_chain.side_effect = OSError('PRIVATE KEY DATA')
        with self.assertRaisesRegex(cert.CertError, '不匹配'):
            cert.run('cert_issue')
        self.assertNotIn('PRIVATE KEY', json.dumps(cert.status()))
        self.assertEqual((self.main / 'tls.key').read_bytes(), b'old key')
        self.assertEqual((self.main / 'tls.crt').read_bytes(), b'old cert')
        self.assertEqual(self.call.call_count, 1)

    def test_rollback_after_reload_failure_and_retry_cached_order(self):
        self.call.side_effect = [None, cert.CertError('应用失败'), None]
        with patch.object(cert, '_issue', side_effect=self.issue) as issue:
            with self.assertRaisesRegex(cert.CertError, '恢复原证书'):
                cert.run('cert_issue')
            self.assertEqual(self.call.call_args.args[0][-1], 'rollback')
            self.assertEqual((self.main / 'tls.key').read_bytes(), b'old key')
            self.assertEqual((self.main / 'tls.crt').read_bytes(), b'old cert')
            self.call.side_effect = None
            cert.run('cert_issue')
            self.assertEqual(issue.call_count, 1)
            self.assertEqual((self.main / 'tls.key').read_bytes(), b'new key')

    def test_issue_failure_throttle_unchanged_certificate_is_not_success(self):
        with patch.object(cert, '_issue') as issue:
            with self.assertRaisesRegex(cert.CertError, '未取得'):
                cert.run('cert_issue')
            with self.assertRaisesRegex(cert.CertError, '10 分钟'):
                cert.run('cert_issue')
            issue.assert_called_once()
        self.call.assert_not_called()
        self.assertEqual((self.main / 'tls.crt').read_bytes(), b'old cert')

    def test_invalid_ip_and_non_issued_cert_rejected_before_renew_enable(self):
        for action in ['cert_renew', 'cert_enable']:
            with self.assertRaisesRegex(cert.CertError, '先申请'):
                cert.run(action)
        for invalid in ['127.0.0.1', '10.0.0.1', '198.51.100.1', '--version', IP + '; command']:
            (self.main / 'server_ip').write_text(invalid)
            with self.assertRaisesRegex(cert.CertError, '公网'):
                cert.run('cert_issue')
        self.call.assert_not_called()

    def test_renewal_due_only_and_enable_do_not_open_port(self):
        self.current = self.fake_cert(end=4*DAY)
        self.assertIn('尚未到', cert.run('cert_renew'))
        self.call.assert_not_called()
        self.assertIn('已开启', cert.run('cert_enable'))
        self.current = self.fake_cert(end=DAY)
        with patch.object(cert, '_issue', side_effect=self.issue) as issue:
            self.assertIn('已续期', cert.run('cert_renew'))
            issue.assert_called_once_with(IP, self.home, open_port=False)
        self.assertEqual([c.args[0] for c in self.call.call_args_list if c.args[0][0] == 'systemctl'],
                         [['systemctl', 'enable', '--now', cert.TIMER]])
        self.assertIn('续期检查', cert.status()['last_renewal'])

    def test_cannot_report_enabled_on_timer_failure(self):
        self.current = self.fake_cert()
        self.unit.side_effect = lambda unit: DISABLED if unit == cert.TIMER else SERVICE
        with self.assertRaisesRegex(cert.CertError, '自动续期状态异常'):
            cert.run('cert_enable')
        info = cert.status()
        self.assertEqual(info['auto_renew'], 'disabled')
        self.assertIn('自动续期状态异常', info['error'])

    def test_probe_only_checks_local_tcp_80(self):
        self.probe.side_effect = ['', 'LISTEN ...', None]
        self.assertEqual([cert._port80() for _ in range(3)], ['free', 'busy', 'unknown'])
        self.probe.assert_called_with('ss', '-H', '-ltn', 'sport = :80')

    def test_lock_shared_with_maintenance(self):
        with (self.main / '.cert-issue.lock').open('a') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertTrue(cert.status()['busy'])
            with self.assertRaisesRegex(cert.CertError, '正在运行'):
                cert.run('cert_issue')
        self.assertFalse(cert.status()['busy'])
        self.call.assert_not_called()

    def test_validation_mode_uses_webroot_only_with_managed_running_nginx(self):
        with patch.object(nginx_sites, 'component', return_value={'active': False, 'managed': False}):
            self.assertEqual(cert._validation_mode(IP), 'standalone')
        with patch.object(nginx_sites, 'component', return_value={'active': True, 'managed': False}):
            with self.assertRaisesRegex(cert.CertError, '尚未接入'):
                cert._validation_mode(IP)
        with patch.object(nginx_sites, 'component', return_value={'active': True, 'managed': True}), \
                patch.object(nginx_sites, 'ensure_acme_ip_config') as ensure:
            self.assertEqual(cert._validation_mode(IP), 'webroot')
            ensure.assert_called_once_with(IP)

    def test_issue_webroot_skips_port80_free_check_and_uses_webroot(self):
        client = self.main / 'acme-test.sh'
        client.write_bytes(b'--certificate-profile')
        with patch.object(cert, '_validation_mode', return_value='webroot'), \
                patch.object(cert, '_allow_validation') as allow, \
                patch.object(cert, '_client', return_value=client), \
                patch.object(cert, '_email', return_value='admin@example.com'), \
                patch.object(nginx_sites, 'WEBROOT', Path('/var/www/huilang-acme')):
            cert._issue(IP, self.home, open_port=True)
        allow.assert_called_once_with(True, 'webroot')
        args = self.call.call_args.args[0]
        self.assertIn('--webroot', args)
        self.assertEqual(args[args.index('--webroot') + 1], '/var/www/huilang-acme')
        self.assertNotIn('--standalone', args)
        self.assertEqual(args[args.index('--listen-v4') + 1], '--webroot')

    def test_webroot_validation_ignores_busy_port80_for_nginx(self):
        self.probe.return_value = 'LISTEN ...'
        cert._allow_validation(True, 'webroot')
        self.call.assert_not_called()

    def test_http01_lock_is_exclusive(self):
        with cert.http01_lock():
            with self.assertRaisesRegex(cert.CertError, '另一个 ACME HTTP-01'):
                with cert.http01_lock():
                    pass

    def test_scoped_or_inactive_firewall_never_enabled_or_rewritten(self):
        cert._allow_validation(True)
        self.firewall.return_value = ('active', [{'direction': 'IN', 'action': 'ALLOW',
                                                 'to': '80/tcp', 'from': '192.0.2.1'}])
        with self.assertRaisesRegex(cert.CertError, '访问限制'):
            cert._allow_validation(True)
        self.firewall.return_value = ('active', [])
        cert._allow_validation(False)
        self.call.assert_not_called()
        cert._allow_validation(True)
        args = self.call.call_args.args[0]
        self.assertEqual((args[:2], args[-2:]), (['ufw', 'allow'], ['port', '80']))
        self.probe.return_value = 'LISTEN ...'
        with self.assertRaisesRegex(cert.CertError, '占用'):
            cert._allow_validation(True)
        self.assertEqual(self.call.call_count, 1)

    def test_fixed_checked_client_and_dedicated_home(self):
        self.download.side_effect = [io.BytesIO(b'wrong'), io.BytesIO(b'--certificate-profile')]
        with self.assertRaisesRegex(cert.CertError, '完整性'):
            cert._client()
        with patch.object(cert, 'ACME_SHA256', hashlib.sha256(b'--certificate-profile').hexdigest()), \
                patch.object(cert, '_validation_mode', return_value='standalone'):
            cert._issue(IP, self.home, open_port=True)
        args = self.call.call_args.args[0]
        self.assertIn('shortlived', args)
        self.assertNotIn('--cron', args)
        self.assertEqual(args[args.index('--cert-home') + 1], str(self.home))
        self.assertEqual(args[args.index('-d') + 1], IP)
        self.assertEqual(self.download.call_count, 2)
        self.assertEqual(cert.LOG.stat().st_mode & 0o777, 0o600)

    def test_task_queue_rejects_injected_or_repeated_actions_and_reports_failure(self):
        issue = dict(kind='cert_issue', schedule='now')
        for data in [dict(issue, command='unused'), dict(issue, schedule='daily', at='10:00'),
                     dict(issue, kind='cert_enable', schedule='once'), dict(issue, ip='1.1.1.1')]:
            with self.assertRaises(ValueError):
                tasks.change('add', data)
        tasks.change('add', issue)
        for kind in ['cert_issue', 'cert_renew', 'cert_enable']:
            with self.assertRaisesRegex(ValueError, '已有'):
                tasks.change('add', dict(issue, kind=kind))
        with patch.object(cert, '_issue', side_effect=RuntimeError('SECRET KEY contents')):
            tasks.run_due()
        self.assertEqual(tasks.snapshot()['tasks'][0]['status'], 'failed')
        self.assertNotIn('SECRET', json.dumps(tasks.snapshot()))
        self.assertNotIn('SECRET', json.dumps(cert.status()))
        tasks.change('add', dict(issue, kind='cert_enable'))
        self.current = self.fake_cert()
        tasks.run_due()
        self.assertEqual(tasks.snapshot()['tasks'][0]['status'], 'success')


class Installer(unittest.TestCase):
    def test_prompt_and_opt_out_in_isolated_installer_fragment(self):
        # No deployer, installer or system utility runs in these tests. Replace
        # tty/file predicates to exercise the actual input branches over pipes.
        script = (ROOT / 'install.sh').read_text()
        start = script.index('CERT_MODE=install')
        stop = script.index('echo -e "${YELLOW}[*] [1/3]', start)
        fragment = script[start:stop].replace('[ -t 0 ]', '[ "$tty" = 1 ]').replace(
            '[ -f /opt/huilang/main/app.py ]', '[ "$upgrade" = 1 ]')
        for tty, upgrade, answer, flag, expected in [
                (1, 0, '\n', '', 'install:1'), (1, 0, 'xx\nN\n', '', 'install:0'),
                (1, 0, 'n\n', '1', 'install:1'), (1, 0, 'y\n', '0', 'install:0'),
                (0, 0, 'n\n', '', 'install:1'), (0, 1, '', '', 'upgrade:'), (1, 1, 'y\n', '', 'upgrade:')]:
            result = subprocess.run(['/bin/bash', '-ec', fragment + '\necho "$CERT_MODE:$HUILANG_AUTO_CERT"'],
                                    env={'tty': str(tty), 'upgrade': str(upgrade), 'HUILANG_AUTO_CERT': flag},
                                    input=answer, capture_output=True, text=True, timeout=3, check=True)
            self.assertEqual(result.stdout.splitlines()[-1], expected)

    def test_setup_uses_fixed_entry_without_acme_on_upgrade_or_opt_out(self):
        script = (ROOT / 'tls/setup.sh').read_text()
        script = script.replace('exec /usr/bin/python3', 'echo invoked').replace(
            'install -m ', ': -m ').replace('install -d ', ': -d ').replace('systemctl daemon-reload', ':')
        for mode, flag, invokes in [('install', '0', False), ('install', '1', True), ('upgrade', '1', False)]:
            proc = subprocess.run(['/bin/bash', '-ec', script, 'mock', mode], capture_output=True, timeout=3,
                                  env={'HUILANG_AUTO_CERT': flag}, text=True, check=True)
            self.assertEqual('invoked' in proc.stdout, invokes)
