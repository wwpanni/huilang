"""Domain certificates: validation, issuance, renewal and removal."""
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import nginx_sites as ng
import site_cert_admin as sc

DAY = 86400
ID_PATTERN = r'^[a-f0-9]{12}$'


class Port80Tests(unittest.TestCase):
    def test_ensure_webroot_port80_adds_ufw_comment(self):
        import contextlib
        import node_firewall
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, '', '')

        with patch.object(node_firewall, 'lock', new=contextlib.nullcontext), \
                patch.object(node_firewall, 'state', return_value=('active', [])), \
                patch.object(sc, '_ipv6_enabled', return_value=False), \
                patch.object(sc.subprocess, 'run', side_effect=fake_run):
            sc._ensure_port80('webroot')
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], ['ufw', 'allow', 'proto', 'tcp', 'from', '0.0.0.0/0',
                                    'to', 'any', 'port', '80', 'comment', 'HuiLang ACME 80/tcp'])

    def test_standalone_port80_keeps_existing_validation_flow(self):
        with patch.object(sc.cert_admin, '_allow_validation') as allow:
            sc._ensure_port80('standalone')
        allow.assert_called_once_with(True)


class DomainValidationTests(unittest.TestCase):
    def test_accepts_normalized_hostnames(self):
        self.assertEqual(sc.validate_domains('Example.COM, www.example.com\nexample.com'),
                         ['example.com', 'www.example.com'])
        self.assertEqual(sc.validate_domains(['例子.测试']), ['xn--fsqu00a.xn--0zwm56d'])
        self.assertEqual(sc.validate_domains('example.com.'), ['example.com'])
        self.assertEqual(sc.validate_domains('a.b.example.com'), ['a.b.example.com'])

    def test_rejects_bad_domains(self):
        for bad in ('', 'localhost', '*.example.com', '1.2.3.4', 'bad_domain.com', '-bad.com',
                    'bad-.com', 'http://example.com', 'example.com:443', 'exa mple.com',
                    'a' * 64 + '.com', '.example.com', None, 5, ['example.com', 5]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sc.validate_domains(bad)

    def test_domain_count_is_capped(self):
        domains = ['d%d.example.com' % i for i in range(sc.MAX_DOMAINS)]
        self.assertEqual(len(sc.validate_domains(' '.join(domains))), sc.MAX_DOMAINS)
        with self.assertRaises(ValueError):
            sc.validate_domains(' '.join(domains + ['extra.example.com']))


class CertificateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / 'apps'
        values = dict(STATE=self.state, CERTS_FILE=self.state / 'domain-certs.json',
                      CERT_DIR=self.state / 'certs', ACME_HOME=self.root / '.acme-domain',
                      LOG=self.root / 'log' / 'domain.log', WEBROOT=self.root / 'www',
                      TIMER='huilang-domain-cert.timer', SERVICE='huilang-domain-cert.service')
        for name, value in values.items():
            patcher = patch.object(sc, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(sc.cert_admin, 'MAIN', new=self.root / 'main')
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(sc.cert_admin, 'ACME', new=self.root / 'client' / 'acme.sh')
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(sc, '_acme_client', return_value=Path('/client/acme.sh'))
        self.acme = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(sc, '_ensure_port80')
        self.ensure = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(sc, '_enable_timer', return_value='')
        self.timer = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, 'component',
                               return_value={'installed': False, 'active': False, 'managed': False})
        self.nginx_component = patcher.start()
        self.addCleanup(patcher.stop)

    def fake_info(self, remaining=60 * DAY, valid=True, domains=('example.com',)):
        return dict(installed=True, valid=valid, domains=list(domains),
                    expires='2030-01-01 00:00:00', remaining=remaining, started=0, issuer="Let's Encrypt")

    def fake_issue(self, rc=0):
        def side_effect(client, args, timeout=420):
            self.last_args = list(args)
            folder = self.ACME_HOME_PATH / 'example.com'
            folder.mkdir(parents=True, exist_ok=True)
            (folder / 'fullchain.cer').write_bytes(b'new chain')
            (folder / 'example.com.key').write_bytes(b'new key')
            return subprocess.CompletedProcess(args, rc, 'issued', '')
        return side_effect

    @property
    def ACME_HOME_PATH(self):
        return sc.ACME_HOME

    def test_request_and_delete_certificate(self):
        record = sc.request_cert('Example.com')
        self.assertRegex(record['id'], ID_PATTERN)
        self.assertEqual(record['domains'], ['example.com'])
        listed = sc.list_certs()
        self.assertEqual(len(listed), 1)
        self.assertFalse(listed[0]['files_ready'])
        self.assertFalse(listed[0]['valid'])
        with self.assertRaisesRegex(ValueError, '已在证书记录中'):
            sc.request_cert(['example.com', 'www.example.com'])
        (sc.CERT_DIR / record['id']).mkdir(parents=True)
        with patch.object(ng, 'list_sites', return_value=[]):
            self.assertEqual(sc.delete_cert(record['id']), '域名证书已删除')
        self.assertEqual(json.loads(sc.CERTS_FILE.read_text()), [])
        self.assertFalse((sc.CERT_DIR / record['id']).exists())

    def test_request_cert_allow_overlap_for_auto_sites(self):
        first = sc.request_cert('example.com')
        second = sc.request_cert('example.com', allow_overlap=True)
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual(sorted(r['domains'][0] for r in sc.list_certs()), ['example.com', 'example.com'])

    def test_delete_refuses_certificate_used_by_site(self):
        record = sc.request_cert('example.com')
        with patch.object(ng, 'list_sites', return_value=[{'name': '博客', 'cert_id': record['id']}]):
            with self.assertRaisesRegex(ValueError, '正被反向代理站点使用'):
                sc.delete_cert(record['id'])
        self.assertEqual(len(sc.list_certs()), 1)

    def test_issue_standalone_publishes_files_and_records_success(self):
        record = sc.request_cert('example.com')
        with patch.object(sc, '_choose_mode', return_value='standalone') as choose, \
                patch.object(sc, '_acme', side_effect=self.fake_issue()), \
                patch.object(sc, '_validate_issued', return_value=self.fake_info()):
            message = sc.issue(record['id'])
        self.assertIn('域名证书已签发并部署', message)
        choose.assert_called_once_with(['example.com'])
        self.ensure.assert_called_once_with('standalone')
        self.assertIn('--issue', self.last_args)
        self.assertIn('--standalone', self.last_args)
        self.assertNotIn('--webroot', self.last_args)
        self.assertNotIn('--force', self.last_args)
        self.assertEqual(self.last_args[self.last_args.index('-d') + 1], 'example.com')
        folder = sc.CERT_DIR / record['id']
        self.assertEqual((folder / 'fullchain.pem').read_bytes(), b'new chain')
        self.assertEqual((folder / 'privkey.pem').read_bytes(), b'new key')
        self.assertEqual((folder / 'fullchain.pem').stat().st_mode & 0o777, 0o644)
        self.assertEqual((folder / 'privkey.pem').stat().st_mode & 0o777, 0o600)
        saved = json.loads(sc.CERTS_FILE.read_text())[0]
        self.assertEqual(saved['mode'], 'standalone')
        self.assertIn('域名证书已签发并部署', saved['last_result'])
        self.assertGreater(saved['last_success'], 0)
        self.timer.assert_called_once_with()

    def test_standalone_order_takes_shared_http01_lock(self):
        record = sc.request_cert('example.com')
        with patch.object(sc, '_choose_mode', return_value='standalone'), \
                patch.object(sc.cert_admin, 'http01_lock',
                             side_effect=sc.cert_admin.CertError('另一个 ACME HTTP-01 验证正在进行，请稍后重试')):
            with self.assertRaisesRegex(sc.cert_admin.CertError, '另一个 ACME HTTP-01'):
                sc.issue(record['id'])
        saved = json.loads(sc.CERTS_FILE.read_text())[0]
        self.assertIn('申请失败', saved['last_result'])

    def test_webroot_order_does_not_take_standalone_lock(self):
        record = sc.request_cert('example.com')
        with patch.object(sc, '_choose_mode', return_value='webroot'), \
                patch.object(sc.cert_admin, 'http01_lock', side_effect=AssertionError('lock should not be used')), \
                patch.object(sc, '_acme', side_effect=self.fake_issue()), \
                patch.object(sc, '_validate_issued', return_value=self.fake_info()):
            message = sc.issue(record['id'])
        self.assertIn('域名证书已签发并部署', message)
        self.assertIn('--webroot', self.last_args)

    def test_issue_webroot_and_reports_reload_and_timer_warnings(self):
        record = sc.request_cert('example.com')
        self.nginx_component.return_value = {'installed': True, 'active': True, 'managed': True}
        with patch.object(sc, '_choose_mode', return_value='webroot'), \
                patch.object(sc, '_acme', side_effect=self.fake_issue()), \
                patch.object(sc, '_validate_issued', return_value=self.fake_info()), \
                patch.object(ng, 'reload_nginx', return_value=(False, 'reload failed')):
            self.timer.return_value = '自动续期定时器启用失败，请检查 huilang-domain-cert.timer'
            message = sc.issue(record['id'])
        self.assertIn('--webroot', self.last_args)
        self.assertIn(str(sc.WEBROOT), self.last_args)
        self.assertIn('Nginx 重载失败', message)
        self.assertIn('自动续期定时器启用失败', message)
        saved = json.loads(sc.CERTS_FILE.read_text())[0]
        self.assertEqual(saved['mode'], 'webroot')
        self.assertIn('Nginx 重载失败', saved['last_result'])

    def test_issue_failure_records_result_and_publishes_nothing(self):
        record = sc.request_cert('example.com')
        with patch.object(sc, '_choose_mode', return_value='standalone'), \
                patch.object(sc, '_acme', side_effect=self.fake_issue(rc=1)):
            with self.assertRaises(sc.JobError) as caught:
                sc.issue(record['id'])
        self.assertIn('证书申请失败', str(caught.exception))
        self.assertFalse((sc.CERT_DIR / record['id'] / 'fullchain.pem').exists())
        saved = json.loads(sc.CERTS_FILE.read_text())[0]
        self.assertIn('申请失败', saved['last_result'])
        self.assertGreater(saved['last_attempt'], 0)
        self.assertEqual(saved['last_success'], 0)
        self.assertNotIn('last_attempt', [k for k in []])
        self.timer.assert_not_called()

    def test_issue_reuses_fresh_acme_output_without_new_order(self):
        record = sc.request_cert('example.com')
        folder = sc.ACME_HOME / 'example.com'
        folder.mkdir(parents=True)
        (folder / 'fullchain.cer').write_bytes(b'cached chain')
        (folder / 'example.com.key').write_bytes(b'cached key')

        def info(path):
            if Path(path).name in ('fullchain.cer', 'fullchain.pem'):
                return self.fake_info(remaining=60 * DAY)
            return dict(installed=False, valid=False, domains=[], expires='', remaining=0,
                        started=0, issuer='')

        with patch.object(sc, '_choose_mode', return_value='standalone'), \
                patch.object(sc, '_acme') as acme, \
                patch.object(sc, '_cert_info', side_effect=info), \
                patch.object(sc, '_validate_issued', return_value=self.fake_info()):
            message = sc.issue(record['id'])
        acme.assert_not_called()
        self.assertIn('已签发并部署', message)
        self.assertEqual((sc.CERT_DIR / record['id'] / 'fullchain.pem').read_bytes(), b'cached chain')

    def test_choose_mode_uses_webroot_standalone_or_refuses(self):
        with patch.object(ng, 'component', return_value={'installed': True, 'managed': True, 'active': False}), \
                patch.object(sc.cert_admin, '_port80', return_value='free'):
            self.assertEqual(sc._choose_mode(['example.com']), 'standalone')
        with patch.object(ng, 'component', return_value={'installed': True, 'managed': True, 'active': False}), \
                patch.object(sc.cert_admin, '_port80', return_value='busy'):
            with self.assertRaisesRegex(sc.JobError, 'TCP 80 已被占用'):
                sc._choose_mode(['example.com'])
        with patch.object(ng, 'component', return_value={'installed': True, 'managed': True, 'active': True}), \
                patch.object(ng, 'enabled_domains', return_value={'example.com'}):
            self.assertEqual(sc._choose_mode(['example.com']), 'webroot')
            with self.assertRaisesRegex(sc.JobError, 'other.com'):
                sc._choose_mode(['other.com'])
        with patch.object(ng, 'component', return_value={'installed': True, 'managed': False, 'active': True}), \
                patch.object(ng, 'enabled_domains', return_value={'example.com'}):
            with self.assertRaisesRegex(sc.JobError, 'Nginx 正在运行'):
                sc._choose_mode(['example.com'])

    def test_renew_skips_when_outside_window(self):
        record = sc.request_cert('example.com')
        folder = sc.CERT_DIR / record['id']
        folder.mkdir(parents=True)
        (folder / 'fullchain.pem').write_bytes(b'chain')
        (folder / 'privkey.pem').write_bytes(b'key')
        with patch.object(sc, '_cert_info', return_value=self.fake_info(remaining=60 * DAY)), \
                patch.object(sc, '_acme') as acme:
            message = sc.renew(record['id'])
        self.assertIn('尚未到续期时间', message)
        acme.assert_not_called()
        self.ensure.assert_not_called()

    def test_renew_without_published_files_retries_issuance(self):
        record = sc.request_cert('example.com')
        with patch.object(sc, '_choose_mode', return_value='standalone'), \
                patch.object(sc, '_acme', side_effect=self.fake_issue()), \
                patch.object(sc, '_validate_issued', return_value=self.fake_info()):
            message = sc.renew(record['id'])
        self.assertIn('域名证书已签发并部署', message)
        self.assertIn('--issue', self.last_args)

    def test_renew_due_forces_reissue_and_updates_record(self):
        record = sc.request_cert('example.com')
        folder = sc.CERT_DIR / record['id']
        folder.mkdir(parents=True)
        (folder / 'fullchain.pem').write_bytes(b'old chain')
        (folder / 'privkey.pem').write_bytes(b'old key')

        def info(path):
            if Path(path).name == 'fullchain.pem':
                return self.fake_info(remaining=5 * DAY)
            if Path(path).name == 'fullchain.cer':
                return self.fake_info(remaining=89 * DAY)
            return dict(installed=False, valid=False, domains=[], expires='', remaining=0,
                        started=0, issuer='')

        with patch.object(sc, '_choose_mode', return_value='webroot'), \
                patch.object(sc, '_acme', side_effect=self.fake_issue()), \
                patch.object(sc, '_cert_info', side_effect=info), \
                patch.object(sc, '_validate_issued', return_value=self.fake_info(remaining=89 * DAY)):
            message = sc.renew(record['id'])
        self.assertIn('域名证书已续期并部署', message)
        self.assertIn('--force', self.last_args)
        self.assertIn('--webroot', self.last_args)
        self.assertEqual((folder / 'fullchain.pem').read_bytes(), b'new chain')
        saved = json.loads(sc.CERTS_FILE.read_text())[0]
        self.assertIn('已续期并部署', saved['last_result'])

    def test_renew_due_summarizes_missing_due_and_failed(self):
        first = sc.request_cert('example.com')
        second = sc.request_cert('other.com')
        now = int(time.time())

        def cert_info(path):
            if 'fullchain.pem' not in str(path):
                return dict(installed=False, valid=False, domains=[], expires='', remaining=0,
                            started=0, issuer='')
            if second['id'] in str(path):
                return self.fake_info(remaining=5 * DAY, domains=('other.com',))
            if first['id'] in str(path):
                return self.fake_info(remaining=5 * DAY)
            return dict(installed=False, valid=False, domains=[], expires='', remaining=0,
                        started=0, issuer='')

        with patch.object(sc, 'certificate_files',
                          side_effect=lambda cid: (Path('/x/%s/fullchain.pem' % cid), Path('/x/%s/privkey.pem' % cid))
                          if cid == second['id'] else None), \
                patch.object(sc, '_cert_info', side_effect=cert_info), \
                patch.object(sc, '_perform', return_value='ok') as perform:
            message, failed = sc.renew_due()
        self.assertEqual(failed, 0)
        self.assertEqual(message, '检查 2 张域名证书：续期 1，跳过 1，失败 0')
        perform.assert_called_once_with(second['id'], renew=True)

        with patch.object(sc, 'certificate_files',
                          side_effect=lambda cid: (Path('/x/%s/fullchain.pem' % cid), Path('/x/%s/privkey.pem' % cid))
                          if cid == second['id'] else None), \
                patch.object(sc, '_cert_info', side_effect=cert_info), \
                patch.object(sc, '_perform', side_effect=sc.JobError('acme failed')):
            message, failed = sc.renew_due()
        self.assertEqual(failed, 1)
        self.assertIn('失败 1', message)

    def test_renew_due_without_certificates(self):
        self.assertEqual(sc.renew_due(), ('没有托管的域名证书。', 0))

    def test_corrupt_registry_is_reported(self):
        sc.CERTS_FILE.parent.mkdir(parents=True)
        sc.CERTS_FILE.write_text('{not json')
        with self.assertRaisesRegex(RuntimeError, '清单已损坏'):
            sc.list_certs()
        sc.CERTS_FILE.write_text(json.dumps([{'id': '../bad', 'domains': ['x.com']}]))
        with self.assertRaisesRegex(RuntimeError, '格式异常'):
            sc.list_certs()

    def test_invalid_id_and_missing_certificate(self):
        with self.assertRaises(ValueError):
            sc.issue('nope')
        with self.assertRaisesRegex(ValueError, '不存在'):
            sc.issue('0123456789ab')
        with self.assertRaises(ValueError):
            sc.delete_cert('nope')
        with self.assertRaises(ValueError):
            sc.request_cert('')

    def test_acme_installed_and_timer_status_use_cert_admin_probes(self):
        self.assertFalse(sc.acme_installed())
        self.acme_client_path = sc.cert_admin.ACME
        self.acme_client_path.parent.mkdir(parents=True)
        self.acme_client_path.write_text('#!/bin/sh')
        self.assertTrue(sc.acme_installed())
        with patch.object(sc.cert_admin, '_unit', return_value={}) as unit, \
                patch.object(sc.cert_admin, '_timer_state', return_value='enabled') as state:
            self.assertEqual(sc.timer_status(), 'enabled')
        self.assertEqual(unit.call_count, 2)
        state.assert_called_once()

    def test_main_exit_code_reflects_failures(self):
        with patch.object(sc, 'renew_due', return_value=('检查完成', 0)):
            self.assertEqual(sc.main(['prog', 'renew']), 0)
        with patch.object(sc, 'renew_due', return_value=('部分失败', 1)):
            self.assertEqual(sc.main(['prog', 'renew']), 1)
        self.assertEqual(sc.main(['prog']), 2)

    def test_log_is_created_privately(self):
        sc._append_log('first line')
        self.assertTrue(sc.LOG.is_file())
        self.assertEqual(sc.LOG.stat().st_mode & 0o077, 0)
        self.assertIn('first line', sc.LOG.read_text())


if __name__ == '__main__':
    unittest.main()
