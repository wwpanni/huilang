"""Managed Nginx reverse proxy: validation, rendering, apply/rollback and install."""
import contextlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import component_jobs
import nginx_sites as ng
import site_cert_admin as certs

CERT_ID = 'abcdef123456'
CERT = dict(id=CERT_ID, domains=['example.com', 'www.example.com'],
            cert_domains=['example.com', 'www.example.com'], files_ready=True, valid=True,
            installed=True, expires='2030-01-01 00:00:00', remaining=10 * 86400,
            last_result='', last_attempt=0, last_success=0, mode='webroot', issuer="Let's Encrypt",
            created_at=1, updated_at=1)


def site_payload(**overrides):
    data = dict(name='博客', domains='example.com\nwww.example.com', upstream='127.0.0.1:3000',
                websocket=True, ssl=False, cert_id='', enabled=True)
    data.update(overrides)
    return data


class NginxValidationTests(unittest.TestCase):
    def test_validate_upstream_normalizes_and_rejects_bad_values(self):
        self.assertEqual(ng.validate_upstream('127.0.0.1:3000'), 'http://127.0.0.1:3000')
        self.assertEqual(ng.validate_upstream('https://example.com'), 'https://example.com')
        self.assertEqual(ng.validate_upstream('http://[::1]:8080'), 'http://[::1]:8080')
        self.assertEqual(ng.validate_upstream('http://127.0.0.1:80'), 'http://127.0.0.1')
        for bad in ('', 'ftp://example.com', 'http://example.com/path', 'http://user:pw@example.com',
                    'http://example.com:99999', 'http://example.com?x=1', 'http://exa mple.com',
                    'http://example.com;include /etc/passwd', 'http://example.com:0', None, 5):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ng.validate_upstream(bad)

    def test_validate_site_defaults_and_normalization(self):
        with patch.object(certs, 'list_certs', return_value=[CERT]):
            site = ng.validate_site(site_payload(name='  博客  ', domains='Example.COM, www.example.com'),
                                    sites=[])
        self.assertEqual(site['name'], '博客')
        self.assertEqual(site['domains'], ['example.com', 'www.example.com'])
        self.assertEqual(site['upstream'], 'http://127.0.0.1:3000')
        self.assertTrue(site['websocket'])
        self.assertFalse(site['ssl'])
        self.assertTrue(site['enabled'])
        self.assertRegex(site['id'], r'^[a-f0-9]{12}$')

    def test_validate_site_rejects_bad_names_domains_and_extra_keys(self):
        for payload in (site_payload(name=''), site_payload(name='x' * 61),
                        site_payload(name='bad\x01name'), site_payload(domains=''),
                        site_payload(domains='not_a_domain'), site_payload(domains='*.example.com'),
                        site_payload(domains='1.2.3.4'), site_payload(websocket='yes'),
                        site_payload(enabled=1), site_payload(extra='x')):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    ng.validate_site(payload, sites=[], certs=[CERT])

    def test_validate_site_rejects_duplicate_domain_across_sites(self):
        existing = [dict(id='0123456789ab', name='旧站点', domains=['example.com'],
                         upstream='http://127.0.0.1:3000', websocket=False, ssl=False,
                         cert_id='', enabled=True)]
        with patch.object(certs, 'list_certs', return_value=[CERT]):
            with self.assertRaisesRegex(ValueError, '已被站点'):
                ng.validate_site(site_payload(), sites=existing)

    def test_validate_site_ssl_requires_valid_covering_certificate(self):
        with patch.object(certs, 'list_certs', return_value=[CERT]):
            site = ng.validate_site(site_payload(ssl=True, cert_id=CERT_ID), sites=[])
            self.assertEqual(site['cert_id'], CERT_ID)
            site = ng.validate_site(site_payload(ssl=False, cert_id=CERT_ID), sites=[])
            self.assertEqual(site['cert_id'], '')
            with self.assertRaisesRegex(ValueError, '请选择域名证书'):
                ng.validate_site(site_payload(ssl=True, cert_id=''), sites=[])
            with self.assertRaisesRegex(ValueError, '不存在'):
                ng.validate_site(site_payload(ssl=True, cert_id='000000000000'), sites=[])
            pending = dict(CERT, files_ready=False)
            with patch.object(certs, 'list_certs', return_value=[pending]):
                with self.assertRaisesRegex(ValueError, '尚未签发'):
                    ng.validate_site(site_payload(ssl=True, cert_id=CERT_ID), sites=[])
            expired = dict(CERT, valid=False, remaining=0)
            with patch.object(certs, 'list_certs', return_value=[expired]):
                with self.assertRaisesRegex(ValueError, '尚未生效'):
                    ng.validate_site(site_payload(ssl=True, cert_id=CERT_ID), sites=[])
            narrow = dict(CERT, cert_domains=['example.com'])
            with patch.object(certs, 'list_certs', return_value=[narrow]):
                with self.assertRaisesRegex(ValueError, '证书不包含域名'):
                    ng.validate_site(site_payload(ssl=True, cert_id=CERT_ID), sites=[])

    def test_validate_site_auto_cert_accepts_pending_certificate(self):
        site = ng.validate_site(site_payload(ssl=True, auto_cert=True, cert_id=''), sites=[], certs=[])
        self.assertTrue(site['ssl'])
        self.assertTrue(site['auto_cert'])
        self.assertEqual(site['cert_id'], '')
        site = ng.validate_site(site_payload(ssl=True, auto_cert=True, cert_id='abcdef123456'),
                                sites=[], certs=[])
        self.assertEqual(site['cert_id'], '')
        with self.assertRaisesRegex(ValueError, '自动申请证书需要先启用 HTTPS'):
            ng.validate_site(site_payload(ssl=False, auto_cert=True), sites=[], certs=[])
        with self.assertRaises(ValueError):
            ng.validate_site(site_payload(ssl=True, auto_cert='yes'), sites=[], certs=[])
        site = ng.validate_site(site_payload(ssl=False, auto_cert=False), sites=[], certs=[])
        self.assertFalse(site['auto_cert'])

    def test_validate_site_edit_requires_existing_id(self):
        with patch.object(certs, 'list_certs', return_value=[CERT]):
            with self.assertRaisesRegex(ValueError, '站点不存在'):
                ng.validate_site(site_payload(id='0123456789ab'), sites=[], certs=[CERT])
            with self.assertRaises(ValueError):
                ng.validate_site(site_payload(id='not-an-id'), sites=[], certs=[CERT])

    def test_render_site_http_and_websocket(self):
        site = dict(id='0123456789ab', name='x', domains=['example.com'], upstream='http://127.0.0.1:3000',
                    websocket=False, ssl=False, cert_id='', enabled=True)
        with patch.object(ng, '_ipv6_enabled', return_value=False):
            text = ng.render_site(site)
        self.assertIn('listen 80;', text)
        self.assertNotIn('[::]:80', text)
        self.assertIn('server_name example.com;', text)
        self.assertIn('root /var/www/huilang-acme;', text)
        self.assertIn('proxy_pass http://127.0.0.1:3000;', text)
        self.assertIn('proxy_set_header Host $host;', text)
        self.assertNotIn('Upgrade', text)
        self.assertNotIn('listen 443', text)
        with patch.object(ng, '_ipv6_enabled', return_value=False):
            ws = ng.render_site(dict(site, websocket=True))
        self.assertIn('proxy_set_header Upgrade $http_upgrade;', ws)
        self.assertIn('proxy_set_header Connection $huilang_connection_upgrade;', ws)
        with patch.object(ng, '_ipv6_enabled', return_value=True):
            v6 = ng.render_site(site)
        self.assertIn('listen [::]:80;', v6)

    def test_render_site_ssl_redirects_and_publishes_certificate_paths(self):
        site = dict(id='0123456789ab', name='x', domains=['example.com', 'www.example.com'],
                    upstream='https://127.0.0.1:8443', websocket=False, ssl=True,
                    cert_id=CERT_ID, enabled=True)
        paths = (Path('/opt/huilang/main/apps/certs/abcdef123456/fullchain.pem'),
                 Path('/opt/huilang/main/apps/certs/abcdef123456/privkey.pem'))
        with patch.object(ng, '_ipv6_enabled', return_value=False):
            text = ng.render_site(site, paths)
        self.assertIn('listen 443 ssl;', text)
        self.assertIn('return 301 https://$host$request_uri;', text)
        self.assertIn('ssl_certificate "%s";' % paths[0], text)
        self.assertIn('ssl_certificate_key "%s";' % paths[1], text)
        self.assertIn('proxy_pass https://127.0.0.1:8443;', text)
        self.assertEqual(text.count('location ^~ /.well-known/acme-challenge/'), 1)


class NginxApplyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / 'apps'
        overrides = dict(
            STATE=self.state,
            SITES_FILE=self.state / 'nginx-sites.json',
            CONF_DIR=self.root / 'etc' / 'nginx' / 'huilang.d',
            INCLUDE_FILE=self.root / 'etc' / 'nginx' / 'conf.d' / '00-huilang-managed.conf',
            WEBROOT=self.root / 'www',
            NGINX_CONF=self.root / 'etc' / 'nginx' / 'nginx.conf',
        )
        for name, value in overrides.items():
            patcher = patch.object(ng, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_ipv6_enabled', return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.root / 'etc' / 'nginx' / 'conf.d').mkdir(parents=True)
        ng.CONF_DIR.mkdir(parents=True)
        ng.INCLUDE_FILE.write_text(ng.INCLUDE_TEXT)
        self.which = patch.object(ng.shutil, 'which', return_value='/usr/bin/nginx')
        self.which.start()
        self.addCleanup(self.which.stop)
        patcher = patch.object(ng, '_nginx_test', return_value=(True, ''))
        self.test = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_foreign_listener', return_value='')
        self.foreign = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, 'reload_nginx', return_value=(True, ''))
        self.reload = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(certs, 'list_certs', return_value=[CERT])
        self.certs = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(certs, 'certificate_files',
                               return_value=(Path('/cert/fullchain.pem'), Path('/cert/privkey.pem')))
        self.files = patcher.start()
        self.addCleanup(patcher.stop)

    def test_save_writes_include_and_site_config_and_json(self):
        message = ng.save_site(site_payload())
        self.assertEqual(message, '站点已保存')
        self.test.assert_called_once_with()
        self.reload.assert_called_once_with()
        sites = json.loads(ng.SITES_FILE.read_text())
        self.assertEqual(len(sites), 1)
        site = sites[0]
        self.assertEqual(site['domains'], ['example.com', 'www.example.com'])
        conf = ng.CONF_DIR / (site['id'] + '.conf')
        self.assertTrue(conf.is_file())
        text = conf.read_text()
        self.assertIn('proxy_pass http://127.0.0.1:3000;', text)
        self.assertIn('Upgrade $http_upgrade', text)
        self.assertIn(ng.INCLUDE_TEXT, ng.INCLUDE_FILE.read_text())

    def test_save_ssl_site_references_certificate_files(self):
        ng.save_site(site_payload(ssl=True, cert_id=CERT_ID))
        site = json.loads(ng.SITES_FILE.read_text())[0]
        self.assertTrue(site['ssl'])
        self.assertEqual(site['cert_id'], CERT_ID)
        text = (ng.CONF_DIR / (site['id'] + '.conf')).read_text()
        self.assertIn('ssl_certificate "/cert/fullchain.pem";', text)
        self.assertIn('ssl_certificate_key "/cert/privkey.pem";', text)

    def test_failed_nginx_test_rolls_back_config_and_json(self):
        ng.save_site(site_payload())
        old_site = json.loads(ng.SITES_FILE.read_text())[0]
        conf = ng.CONF_DIR / (old_site['id'] + '.conf')
        old_text = conf.read_text()
        self.test.return_value = (False, 'syntax error')
        with self.assertRaisesRegex(RuntimeError, '已恢复原配置'):
            ng.save_site(site_payload(id=old_site['id'], name='新名字', upstream='127.0.0.1:4000'))
        self.assertEqual(conf.read_text(), old_text)
        self.assertEqual(json.loads(ng.SITES_FILE.read_text())[0]['name'], '博客')
        self.assertEqual(self.reload.call_count, 1)

    def test_failed_reload_rolls_back_config_and_json(self):
        ng.save_site(site_payload())
        old_site = json.loads(ng.SITES_FILE.read_text())[0]
        conf = ng.CONF_DIR / (old_site['id'] + '.conf')
        old_text = conf.read_text()
        self.reload.side_effect = [(False, 'reload failed'), (True, '')]
        with self.assertRaisesRegex(RuntimeError, 'reload failed'):
            ng.save_site(site_payload(id=old_site['id'], name='新名字'))
        self.assertEqual(conf.read_text(), old_text)
        self.assertEqual(json.loads(ng.SITES_FILE.read_text())[0]['name'], '博客')
        self.assertEqual(self.reload.call_count, 3)

    def test_delete_and_toggle_site(self):
        ng.save_site(site_payload())
        site = json.loads(ng.SITES_FILE.read_text())[0]
        self.assertEqual(ng.toggle_site(site['id'], False), '站点已停用')
        self.assertFalse(json.loads(ng.SITES_FILE.read_text())[0]['enabled'])
        self.assertFalse((ng.CONF_DIR / (site['id'] + '.conf')).exists())
        self.assertEqual(ng.toggle_site(site['id'], True), '站点已启用')
        self.assertTrue((ng.CONF_DIR / (site['id'] + '.conf')).exists())
        self.assertEqual(ng.delete_site(site['id']), '站点已删除')
        self.assertEqual(json.loads(ng.SITES_FILE.read_text()), [])
        self.assertFalse((ng.CONF_DIR / (site['id'] + '.conf')).exists())
        with self.assertRaisesRegex(ValueError, '站点不存在'):
            ng.delete_site(site['id'])
        with self.assertRaises(ValueError):
            ng.toggle_site(site['id'], True)
        with self.assertRaises(ValueError):
            ng.toggle_site('not-a-site', True)

    def test_save_auto_cert_creates_record_and_queues_job(self):
        record = dict(id='abcdef123456', domains=['example.com', 'www.example.com'])
        conf_dir = ng.CONF_DIR
        self.certs.return_value = []
        with patch.object(certs, 'request_cert', return_value=record) as request, \
                patch.object(component_jobs, 'submit', return_value={'id': 'f' * 32}) as submit:
            message = ng.save_site(site_payload(ssl=True, auto_cert=True))
        self.assertIn('自动申请任务', message)
        request.assert_called_once_with(['example.com', 'www.example.com'], allow_overlap=True)
        submit.assert_called_once_with('domain_cert_issue', {'id': 'abcdef123456',
                                                             'site_id': json.loads(ng.SITES_FILE.read_text())[0]['id']})
        saved = json.loads(ng.SITES_FILE.read_text())[0]
        self.assertTrue(saved['ssl'])
        self.assertTrue(saved['auto_cert'])
        self.assertEqual(saved['cert_id'], 'abcdef123456')
        text = (conf_dir / (saved['id'] + '.conf')).read_text()
        self.assertNotIn('listen 443', text)
        self.assertNotIn('ssl_certificate', text)
        self.assertIn('proxy_pass http://127.0.0.1:3000;', text)

    def test_save_auto_cert_reuses_valid_certificate_without_job(self):
        info = dict(installed=True, valid=True, domains=['example.com', 'www.example.com'])
        with patch.object(certs, '_cert_info', return_value=info), \
                patch.object(component_jobs, 'submit') as submit:
            message = ng.save_site(site_payload(ssl=True, auto_cert=True))
        self.assertIn('已启用 HTTPS', message)
        submit.assert_not_called()
        saved = json.loads(ng.SITES_FILE.read_text())[0]
        self.assertEqual(saved['cert_id'], CERT_ID)
        text = (ng.CONF_DIR / (saved['id'] + '.conf')).read_text()
        self.assertIn('listen 443 ssl;', text)

    def test_save_auto_cert_pending_when_certificate_expired(self):
        expired = dict(CERT, valid=False, remaining=0, files_ready=True)
        self.certs.return_value = [expired]
        info = dict(installed=True, valid=False, domains=['example.com', 'www.example.com'])
        with patch.object(certs, '_cert_info', return_value=info), \
                patch.object(component_jobs, 'submit', return_value={}) as submit:
            message = ng.save_site(site_payload(ssl=True, auto_cert=True, cert_id=CERT_ID))
        self.assertIn('续期任务', message)
        submit.assert_called_once()
        self.assertEqual(submit.call_args.args[0], 'domain_cert_renew')

    def test_save_auto_cert_reports_job_start_failure(self):
        record = dict(id='abcdef123456', domains=['example.com', 'www.example.com'])
        self.certs.return_value = []
        with patch.object(certs, 'request_cert', return_value=record), \
                patch.object(component_jobs, 'submit', side_effect=RuntimeError('systemctl failed')):
            message = ng.save_site(site_payload(ssl=True, auto_cert=True))
        self.assertIn('证书自动申请任务启动失败', message)
        self.assertEqual(len(json.loads(ng.SITES_FILE.read_text())), 1)

    def test_apply_auto_certificate_switches_site_to_https(self):
        site = dict(id='0123456789ab', name='博客', domains=['example.com', 'www.example.com'],
                    upstream='http://127.0.0.1:3000', websocket=True, ssl=True,
                    auto_cert=True, cert_id=CERT_ID, enabled=True)
        ng._save_sites([site])
        info = dict(installed=True, valid=True, domains=['example.com', 'www.example.com'])
        with patch.object(certs, '_cert_info', return_value=info):
            message = ng.apply_auto_certificate(site['id'], CERT_ID)
        self.assertIn('已自动启用 HTTPS', message)
        text = (ng.CONF_DIR / '0123456789ab.conf').read_text()
        self.assertIn('listen 443 ssl;', text)
        self.assertIn('ssl_certificate "/cert/fullchain.pem";', text)

    def test_apply_auto_certificate_skips_changed_or_missing_site(self):
        site = dict(id='0123456789ab', name='博客', domains=['example.com'],
                    upstream='http://127.0.0.1:3000', websocket=False, ssl=True,
                    auto_cert=True, cert_id=CERT_ID, enabled=True)
        ng._save_sites([site])
        self.assertIn('站点已不存在', ng.apply_auto_certificate('ffffffffffff', CERT_ID))
        changed = [dict(site, auto_cert=False, cert_id='')]
        ng._save_sites(changed)
        self.assertEqual(ng.apply_auto_certificate(site['id'], CERT_ID), '')

    def test_write_configs_generates_ip_acme_server_and_ensure_updates_it(self):
        base = self.root / 'base'
        base.mkdir()
        (base / 'server_ip').write_text('203.0.113.10')
        with patch.object(ng, 'BASE', base):
            ng.save_site(site_payload())
        path = ng.CONF_DIR / '_acme-ip.conf'
        self.assertTrue(path.is_file())
        text = path.read_text()
        self.assertIn('server_name 203.0.113.10;', text)
        self.assertIn('location ^~ /.well-known/acme-challenge/', text)
        self.assertIn('root ' + str(ng.WEBROOT) + ';', text)
        self.assertIn('return 404;', text)
        before = self.reload.call_count
        with patch.object(ng, 'BASE', base):
            ng.ensure_acme_ip_config('203.0.113.10')
        self.assertEqual(self.reload.call_count, before)
        (base / 'server_ip').write_text('203.0.113.20')
        with patch.object(ng, 'BASE', base):
            ng.ensure_acme_ip_config('203.0.113.20')
        self.assertIn('server_name 203.0.113.20;', path.read_text())
        self.assertGreater(self.reload.call_count, before)

    def test_save_ssl_site_reports_foreign_port_443_owner(self):
        self.foreign.return_value = 'xray'
        with patch.object(certs, 'list_certs', return_value=[CERT]):
            with self.assertRaisesRegex(RuntimeError, 'TCP 443 已被 xray 占用'):
                ng.save_site(site_payload(ssl=True, cert_id=CERT_ID))
        self.assertEqual(ng.load_sites(), [])

    def test_save_requires_installed_and_managed_nginx(self):
        with patch.object(ng.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(ValueError, '请先安装 Nginx'):
                ng.save_site(site_payload())
        ng.INCLUDE_FILE.unlink()
        with self.assertRaisesRegex(ValueError, '尚未接入'):
            ng.save_site(site_payload())

    def test_load_sites_rejects_corrupt_json(self):
        ng.SITES_FILE.parent.mkdir(parents=True, exist_ok=True)
        ng.SITES_FILE.write_text('{broken')
        with self.assertRaisesRegex(RuntimeError, '损坏'):
            ng.load_sites()
        ng.SITES_FILE.write_text('[]')
        self.assertEqual(ng.load_sites(), [])


class NginxUninstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name, value in (('CONF_DIR', self.root / 'huilang.d'),
                            ('INCLUDE_FILE', self.root / 'conf.d' / '00-huilang-managed.conf'),
                            ('WEBROOT', self.root / 'www')):
            patcher = patch.object(ng, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        ng.CONF_DIR.mkdir(parents=True)
        ng.INCLUDE_FILE.parent.mkdir(parents=True)
        ng.INCLUDE_FILE.write_text(ng.INCLUDE_TEXT)
        (ng.CONF_DIR / 'site.conf').write_text('server {}')
        ng.WEBROOT.mkdir(parents=True)
        patcher = patch.object(ng, '_systemctl',
                               return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.systemctl = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_installed_packages', return_value=['nginx', 'nginx-common'])
        self.packages = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_run',
                               return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.run = patcher.start()
        self.addCleanup(patcher.stop)

    def test_uninstall_stops_nginx_removes_configs_and_packages(self):
        with patch.object(ng.shutil, 'which', side_effect=['/usr/sbin/nginx', None, None]):
            message = ng.uninstall_nginx()
        self.assertIn('已卸载 Nginx', message)
        self.assertFalse(ng.INCLUDE_FILE.exists())
        self.assertFalse(ng.CONF_DIR.exists())
        self.assertFalse(ng.WEBROOT.exists())
        self.systemctl.assert_called_once_with(['disable', '--now', 'nginx'], timeout=40)
        args = self.run.call_args.args[0]
        self.assertEqual(args[:6], ['apt-get', '-y', '-qq', '--no-remove',
                                    '-o', 'Dpkg::Options::=--force-confold'])
        self.assertEqual(args[6:9], ['remove', 'nginx', 'nginx-common'])

    def test_uninstall_raises_when_binary_remains(self):
        self.packages.return_value = []
        with patch.object(ng.shutil, 'which', return_value='/usr/sbin/nginx'), \
                patch.object(ng, '_package_owner', return_value=''):
            with self.assertRaisesRegex(ng.JobError, 'Nginx 仍未移除'):
                ng.uninstall_nginx()

    def test_uninstall_requires_installed_nginx(self):
        with patch.object(ng.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(ng.JobError, '未检测到 Nginx'):
                ng.uninstall_nginx()
        self.systemctl.assert_not_called()


class NginxDetectionTests(unittest.TestCase):
    def test_component_reports_missing_and_installed(self):
        with patch.object(ng.shutil, 'which', return_value=None):
            result = ng.component()
        self.assertFalse(result['installed'])
        with patch.object(ng.shutil, 'which', return_value='/usr/bin/nginx'), \
                patch.object(ng, '_systemctl_active', return_value=True), \
                patch.object(ng, '_systemctl_enabled', return_value=True), \
                patch.object(ng, '_run',
                             return_value=subprocess.CompletedProcess([], 0, '', 'nginx version: nginx/1.24.0')) as run, \
                patch.object(ng, 'INCLUDE_FILE', Path('/tmp/definitely-missing-file')), \
                patch.object(ng, 'CONF_DIR', Path('/tmp/definitely-missing-dir')):
            result = ng.component()
        self.assertTrue(result['installed'])
        self.assertEqual(result['version'], '1.24.0')
        self.assertTrue(result['active'])
        self.assertTrue(result['enabled'])
        self.assertFalse(result['managed'])
        self.assertEqual(run.call_args.args[0], ['/usr/bin/nginx', '-v'])


class NginxFirewallTests(unittest.TestCase):
    def setUp(self):
        for patcher in (
            patch.object(ng.node_firewall, 'lock', new=contextlib.nullcontext),
            patch.object(ng.node_firewall, 'state'),
            patch.object(ng, '_ipv6_enabled', return_value=False),
            patch.object(ng.subprocess, 'run',
                         return_value=subprocess.CompletedProcess([], 0, '', '')),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.lock = ng.node_firewall.lock
        self.state = ng.node_firewall.state
        self.state.return_value = ('inactive', [])
        self.run = ng.subprocess.run

    def rule(self, port, action='ALLOW', source='Anywhere'):
        return dict(direction='IN', action=action, **{'from': source}, to='%d/tcp' % port,
                    num=1, comment='', identity='x')

    def test_summary_and_open_ports(self):
        self.state.return_value = ('active', [self.rule(80), self.rule(443, source='192.0.2.0/24')])
        summary = ng.firewall_summary()
        self.assertEqual(summary['ports'], {'80': 'open', '443': 'restricted'})
        self.assertEqual(ng.ensure_web_ports(), 'UFW 已启用；443/tcp 已有来源限制，未自动改写。')
        self.run.assert_not_called()

    def test_open_ports_adds_missing_rules_with_comments(self):
        self.state.return_value = ('active', [])
        message = ng.ensure_web_ports()
        self.assertIn('已放行 UFW 端口', message)
        self.assertIn('80/tcp', message)
        self.assertIn('443/tcp', message)
        self.assertEqual(self.run.call_count, 2)
        args = self.run.call_args_list[0].args[0]
        self.assertEqual(args[:3], ['ufw', 'allow', 'proto'])
        self.assertIn('80', args)
        self.assertEqual(args[-2:], ['comment', 'HuiLang Nginx 80/tcp'])
        args = self.run.call_args_list[1].args[0]
        self.assertIn('443', args)
        self.assertEqual(args[-2:], ['comment', 'HuiLang Nginx 443/tcp'])

    def test_open_ports_skips_inactive_or_missing_firewall(self):
        self.state.return_value = ('inactive', [])
        self.assertIn('UFW 未启用', ng.ensure_web_ports())
        self.state.return_value = ('missing', [])
        self.assertIn('未安装 UFW', ng.ensure_web_ports())
        self.run.assert_not_called()

    def test_open_ports_reports_command_failure(self):
        self.state.return_value = ('active', [])
        self.run.return_value = subprocess.CompletedProcess([], 1, '', 'ufw failed')
        with self.assertRaisesRegex(RuntimeError, '未能放行 UFW 端口'):
            ng.ensure_web_ports()

    def test_firewall_summary_handles_unreadable_state(self):
        self.state.side_effect = RuntimeError('boom')
        summary = ng.firewall_summary()
        self.assertEqual(summary['state'], 'unknown')


class NginxInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.nginx_conf = self.root / 'nginx.conf'
        self.nginx_conf.write_text('http {\n include /etc/nginx/conf.d/*.conf;\n}\n')
        for name, value in (('NGINX_CONF', self.nginx_conf),
                            ('CONF_DIR', self.root / 'huilang.d'),
                            ('WEBROOT', self.root / 'www'),
                            ('INCLUDE_FILE', self.root / 'conf.d' / '00-huilang-managed.conf')):
            patcher = patch.object(ng, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_run',
                               return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.run = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_systemctl',
                               return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.systemctl = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_apply_configs', return_value=(True, ''))
        self.apply = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, 'ensure_web_ports', return_value='UFW 未启用，未修改防火墙规则。')
        self.firewall = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(ng, '_foreign_listener', return_value='')
        self.foreign = patcher.start()
        self.addCleanup(patcher.stop)

    def test_install_reports_foreign_web_port_owner(self):
        self.foreign.side_effect = ['', 'xray']
        with patch.object(ng.shutil, 'which', return_value='/usr/bin/nginx'):
            with self.assertRaisesRegex(ng.JobError, 'TCP 443 已被 xray 占用'):
                ng.install_nginx()
        self.systemctl.assert_not_called()

    def test_install_nginx_runs_apt_and_enables_service(self):
        with patch.object(ng.shutil, 'which', side_effect=[None, '/usr/bin/nginx']):
            message = ng.install_nginx()
        self.assertIn('Nginx 已安装并启动', message)
        self.assertIn('UFW 未启用', message)
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args_list[0].args[0], ['apt-get', 'update', '-qq'])
        install_args = self.run.call_args_list[1].args[0]
        self.assertEqual(install_args[:4], ['apt-get', 'install', '-y', '-qq'])
        self.assertIn('nginx', install_args)
        self.systemctl.assert_called_once_with(['enable', '--now', 'nginx'], timeout=40)
        self.apply.assert_called_once_with([])
        self.assertTrue(self.nginx_conf.is_file())
        self.assertTrue((self.root / 'conf.d').is_dir())

    def test_install_adopts_already_installed_nginx_without_apt(self):
        with patch.object(ng.shutil, 'which', return_value='/usr/bin/nginx'):
            message = ng.install_nginx()
        self.assertIn('已检测到系统 Nginx', message)
        self.run.assert_not_called()
        self.systemctl.assert_called_once()
        self.apply.assert_called_once()
        include = self.root / 'conf.d' / '00-huilang-managed.conf'
        self.assertTrue(include.parent.is_dir())

    def test_install_fails_when_main_config_does_not_include_conf_d(self):
        self.nginx_conf.write_text('http { server { listen 80; } }\n')
        with patch.object(ng.shutil, 'which', return_value='/usr/bin/nginx'):
            with self.assertRaisesRegex(ng.JobError, 'conf.d'):
                ng.install_nginx()
        self.systemctl.assert_not_called()

    def test_install_reports_apt_failure(self):
        self.run.return_value = subprocess.CompletedProcess([], 100, '', 'E: Unable to locate package nginx')
        with patch.object(ng.shutil, 'which', return_value=None):
            with self.assertRaises(ng.JobError) as caught:
                ng.install_nginx()
        self.assertIn('Nginx 安装失败', str(caught.exception))
        self.assertIn('Unable to locate', caught.exception.detail)
        self.systemctl.assert_not_called()

    def test_install_raises_when_config_apply_fails(self):
        self.apply.return_value = (False, 'bad config')
        with patch.object(ng.shutil, 'which', return_value='/usr/bin/nginx'):
            with self.assertRaisesRegex(ng.JobError, 'Nginx 配置未通过检查'):
                ng.install_nginx()


if __name__ == '__main__':
    unittest.main()
