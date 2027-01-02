"""Admin API wiring for the on-demand reverse proxy, certificates and Docker pages."""
import sys
from io import BytesIO
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://panel.example:15432'
HEADERS = {'X-HuiLang-Admin': '1', 'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin'}


def job_record(kind='install_nginx'):
    return {'id': 'f' * 32, 'kind': kind, 'status': 'queued', 'message': '已排队', 'detail': '',
            'created_at': 1.0, 'started_at': 0, 'ended_at': 0}


class AppsAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'main').mkdir()
        cls.main = dict(__name__='test_main', __file__=str(ROOT / 'app.py'))
        code = (ROOT / 'app.py').read_text().replace('/opt/huilang/', str(root) + '/')
        with patch.object(threading.Thread, 'start'), patch.object(sys, 'path', list(sys.path)):
            exec(compile(code, 'app.py', 'exec'), cls.main)
        cls.main['app'].testing = True
        cls.main['_auth'] = lambda: ('admin', 'hash', '')
        cls.main['_def_panel_port']['v'] = 15432

    def setUp(self):
        self.client = self.main['app'].test_client()
        with self.client.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time(),
                           auth_tag=self.main['_auth_tag'](*self.main['_auth']()))

    def post(self, endpoint, payload=None, headers=None):
        url = self.main['PANEL_PREFIX'] + '/' + endpoint
        headers = HEADERS if headers is None else headers
        if payload is None:
            return self.client.post(url, base_url=ORIGIN, headers=headers)
        return self.client.post(url, base_url=ORIGIN, headers=headers, json=payload)

    def test_endpoints_require_admin_header(self):
        response = self.post('sites/status', headers={'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin'})
        self.assertEqual(response.status_code, 403)
        response = self.post('docker/status', headers={'X-HuiLang-Admin': '1',
                                                        'Origin': 'https://evil.example',
                                                        'Sec-Fetch-Site': 'same-origin'})
        self.assertEqual(response.status_code, 403)

    def test_components_install_and_uninstall_map_all_components(self):
        m = self.main
        mapping = [('nginx', 'install_nginx', 'uninstall_nginx'),
                   ('docker', 'install_docker', 'uninstall_docker'),
                   ('fail2ban', 'install_fail2ban', 'uninstall_fail2ban')]
        for component, install_kind, uninstall_kind in mapping:
            with patch.object(m['component_jobs'], 'submit', return_value=job_record(install_kind)) as submit, \
                    patch.object(m['component_jobs'], 'public_job', return_value={}):
                response = self.post('components/install', {'component': component})
            self.assertEqual(response.status_code, 200, component)
            submit.assert_called_once_with(install_kind, {})
            with patch.object(m['component_jobs'], 'submit', return_value=job_record(uninstall_kind)) as submit, \
                    patch.object(m['component_jobs'], 'public_job', return_value={}):
                response = self.post('components/uninstall', {'component': component})
            self.assertEqual(response.status_code, 200, component)
            submit.assert_called_once_with(uninstall_kind, {})
        response = self.post('components/uninstall', {'component': 'redis'})
        self.assertEqual(response.status_code, 400)
        response = self.post('components/uninstall', {})
        self.assertEqual(response.status_code, 400)

    def test_component_job_log_returns_terminal_log(self):
        m = self.main
        public = {'id': 'f' * 32, 'kind': 'install_nginx', 'status': 'success', 'progress': 100}
        with patch.object(m['component_jobs'], 'job_log', return_value=(public, 'line 1\nline 2')) as job_log:
            response = self.post('components/job/log', {'id': 'f' * 32})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['log'], 'line 1\nline 2')
        self.assertEqual(data['job']['status'], 'success')
        job_log.assert_called_once_with('f' * 32)
        response = self.post('components/job/log', {})
        self.assertEqual(response.status_code, 400)

    def test_fail2ban_status_includes_component_jobs(self):
        m = self.main
        status = {'installed': True, 'running': True, 'enabled': True, 'version': '0.11',
                  'jails': [], 'warning': ''}
        with patch.object(m['fail2ban_admin'], 'status', return_value=status), \
                patch.object(m['access_log'], 'locations', return_value={}), \
                patch.object(m['fail2ban_admin'], 'ban_times', return_value={}), \
                patch.object(m['component_jobs'], 'list_jobs',
                             return_value=[{'id': 'a' * 32, 'kind': 'install_fail2ban',
                                            'status': 'running', 'progress': 40}]) as list_jobs:
            response = self.post('fail2ban/status', {})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['jobs'][0]['progress'], 40)
        list_jobs.assert_called_once_with(kinds=('install_fail2ban', 'uninstall_fail2ban'), limit=12)

    def test_files_routes(self):
        m = self.main
        with patch.object(m['file_manager'], 'list_dir',
                          return_value={'path': '/', 'parent': '/', 'entries': [], 'truncated': False}) as listed:
            response = self.post('files/list', {'path': '/'})
        self.assertEqual(response.status_code, 200)
        listed.assert_called_once_with('/')
        with patch.object(m['file_manager'], 'read_file',
                          return_value={'path': '/a', 'binary': False, 'size': 1, 'content': 'x'}) as read:
            response = self.post('files/read', {'path': '/a'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['content'], 'x')
        read.assert_called_once_with('/a')
        with patch.object(m['file_manager'], 'write_file', return_value='文件已保存') as written:
            response = self.post('files/write', {'path': '/a', 'content': 'x'})
        self.assertEqual(response.status_code, 200)
        written.assert_called_once_with('/a', 'x', overwrite=True)
        with patch.object(m['file_manager'], 'make_dir', return_value='目录已创建') as made:
            self.assertEqual(self.post('files/mkdir', {'path': '/d'}).status_code, 200)
        made.assert_called_once_with('/d')
        with patch.object(m['file_manager'], 'rename_path', return_value='重命名成功') as renamed:
            self.assertEqual(self.post('files/rename', {'from': '/a', 'to': '/b'}).status_code, 200)
        renamed.assert_called_once_with('/a', '/b')
        with patch.object(m['file_manager'], 'delete_path', return_value='已删除') as deleted:
            self.assertEqual(self.post('files/delete', {'path': '/b'}).status_code, 200)
        deleted.assert_called_once_with('/b')
        with patch.object(m['file_manager'], 'store_upload', return_value='a.txt') as uploaded:
            response = self.client.post(m['PANEL_PREFIX'] + '/files/upload', base_url=ORIGIN, headers=HEADERS,
                                        data={'path': '/', 'files': (BytesIO(b'hi'), 'a.txt')},
                                        content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(uploaded.call_args.args[:2], ('/', 'a.txt'))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'a.txt'
            path.write_text('hello')
            with patch.object(m['file_manager'], 'file_for_download', return_value=str(path)):
                response = self.post('files/download', {'path': str(path)})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, b'hello')
        for endpoint, body in (('files/list', {}), ('files/read', {'path': '/'}),
                               ('files/write', {'path': '/a'}),
                               ('files/write', {'path': '/a', 'content': 'x', 'overwrite': 'yes'}),
                               ('files/mkdir', {}), ('files/rename', {'from': '/a'}),
                               ('files/delete', {}), ('files/download', {})):
            self.assertEqual(self.post(endpoint, body).status_code, 400, (endpoint, body))

    def test_files_tree_route(self):
        m = self.main
        with patch.object(m['file_manager'], 'list_tree',
                          return_value={'path': '/', 'dirs': [{'name': 'opt', 'path': '/opt'}]}) as tree:
            response = self.post('files/tree', {'path': '/'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['dirs'][0]['name'], 'opt')
        tree.assert_called_once_with('/')
        self.assertEqual(self.post('files/tree', {}).status_code, 400)

    def test_host_terminal_routes(self):
        m = self.main
        session = 'b' * 32
        with patch.object(m['host_terminal'], 'open_terminal', return_value=session) as opener:
            response = self.post('terminal/open', {})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['session'], session)
        opener.assert_called_once_with()
        with patch.object(m['host_terminal'], 'terminal_input') as sender:
            response = self.post('terminal/input', {'session': session, 'text': 'ls'})
        self.assertEqual(response.status_code, 200)
        sender.assert_called_once_with(session, 'ls', enter=True)
        with patch.object(m['host_terminal'], 'terminal_poll',
                          return_value={'session': session, 'chunk': 'ok', 'next': 2, 'alive': True}) as poll:
            response = self.post('terminal/poll', {'session': session, 'since': 0})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['chunk'], 'ok')
        poll.assert_called_once_with(session, 0)
        with patch.object(m['host_terminal'], 'close_terminal', return_value='终端已关闭') as closer:
            response = self.post('terminal/close', {'session': session})
        self.assertEqual(response.status_code, 200)
        closer.assert_called_once_with(session)
        for endpoint, body in (('terminal/open', {'x': 1}),
                               ('terminal/input', {'session': session}),
                               ('terminal/input', {'session': session, 'text': 'ls', 'enter': 'yes'}),
                               ('terminal/poll', {}), ('terminal/close', {})):
            self.assertEqual(self.post(endpoint, body).status_code, 400, (endpoint, body))

    def test_resources_status_route(self):
        m = self.main
        result = {'cpu_percent': 12.5, 'cpu_count': 2,
                  'memory': {'total': 100, 'used': 50, 'available': 50, 'percent': 50.0,
                             'swap_total': 0, 'swap_used': 0},
                  'load': [0.1, 0.2, 0.3], 'uptime': 60, 'process_count': 0,
                  'processes': [], 'sort': 'cpu', 'order': 'desc', 'limit': 200}
        with patch.object(m['resource_monitor'], 'status', return_value=result) as status:
            response = self.post('resources/status', {'sort': 'cpu', 'order': 'desc', 'limit': 200})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['cpu_percent'], 12.5)
        status.assert_called_once_with('cpu', 'desc', 200)
        with patch.object(m['resource_monitor'], 'status', return_value=result) as status:
            response = self.post('resources/status', {})
        self.assertEqual(response.status_code, 200)
        status.assert_called_once_with('cpu', 'desc', 200)
        response = self.post('resources/status', {'sort': 'cpu', 'bad': 1})
        self.assertEqual(response.status_code, 400)

    def test_sites_status_returns_all_sections(self):
        m = self.main
        site = dict(id='0123456789ab', name='博客', domains=['example.com'], upstream='http://127.0.0.1:3000',
                    websocket=True, ssl=False, cert_id='', enabled=True)
        with patch.object(m['nginx_sites'], 'component', return_value={'installed': True, 'active': True,
                                                                        'managed': True, 'enabled': True,
                                                                        'version': '1.24.0'}), \
                patch.object(m['nginx_sites'], 'load_sites', return_value=[site]), \
                patch.object(m['nginx_sites'], 'firewall_summary',
                             return_value={'state': 'active', 'ports': {'80': 'open', '443': 'closed'},
                                           'warning': ''}), \
                patch.object(m['nginx_sites'], 'enabled_domains', return_value={'example.com'}), \
                patch.object(m['site_cert_admin'], 'list_certs', return_value=[]), \
                patch.object(m['site_cert_admin'], 'timer_status', return_value='disabled'), \
                patch.object(m['site_cert_admin'], 'acme_installed', return_value=False), \
                patch.object(m['component_jobs'], 'list_jobs', return_value=[]):
            response = self.post('sites/status', {})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data['ok'])
        self.assertEqual(data['nginx']['version'], '1.24.0')
        self.assertEqual(data['sites'][0]['name'], '博客')
        self.assertEqual(data['domains'], ['example.com'])
        self.assertEqual(data['timer'], 'disabled')
        self.assertFalse(data['acme'])

    def test_sites_status_reports_corrupt_site_list_without_failing(self):
        m = self.main
        with patch.object(m['nginx_sites'], 'component',
                          return_value={'installed': False, 'active': False, 'managed': False}), \
                patch.object(m['nginx_sites'], 'load_sites', side_effect=RuntimeError('站点清单已损坏')), \
                patch.object(m['nginx_sites'], 'firewall_summary', return_value={'state': 'missing'}), \
                patch.object(m['site_cert_admin'], 'list_certs', side_effect=RuntimeError('证书清单已损坏')), \
                patch.object(m['site_cert_admin'], 'timer_status', return_value='disabled'), \
                patch.object(m['site_cert_admin'], 'acme_installed', return_value=False), \
                patch.object(m['component_jobs'], 'list_jobs', return_value=[]):
            response = self.post('sites/status', {})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['sites'], [])
        self.assertEqual(data['sites_error'], '站点清单已损坏')
        self.assertEqual(data['certs_error'], '证书清单已损坏')

    def test_sites_routes_delegate_and_reject_bad_body(self):
        m = self.main
        with patch.object(m['nginx_sites'], 'save_site', return_value='站点已保存') as save:
            response = self.post('sites/save', {'name': '博客', 'domains': 'example.com',
                                                'upstream': 'http://127.0.0.1:3000', 'websocket': True,
                                                'ssl': False, 'cert_id': '', 'enabled': True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['msg'], '站点已保存')
        self.assertEqual(save.call_args.args[0]['name'], '博客')
        response = self.post('sites/save', ['not', 'an', 'object'])
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()['ok'])
        with patch.object(m['nginx_sites'], 'delete_site', return_value='站点已删除') as delete:
            response = self.post('sites/delete', {'id': '0123456789ab'})
        self.assertEqual(response.status_code, 200)
        delete.assert_called_once_with('0123456789ab')
        response = self.post('sites/delete', {})
        self.assertEqual(response.status_code, 400)
        with patch.object(m['nginx_sites'], 'toggle_site', return_value='站点已停用') as toggle:
            response = self.post('sites/toggle', {'id': '0123456789ab', 'enabled': False})
        self.assertEqual(response.status_code, 200)
        toggle.assert_called_once_with('0123456789ab', False)
        with patch.object(m['nginx_sites'], 'ensure_web_ports', return_value='已放行') as open_ports:
            response = self.post('sites/open-ports', {})
        self.assertEqual(response.status_code, 200)
        open_ports.assert_called_once_with()

    def test_components_install_maps_component_to_job(self):
        m = self.main
        record = job_record()
        with patch.object(m['component_jobs'], 'submit', return_value=record) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={'id': record['id']}):
            response = self.post('components/install', {'component': 'nginx'})
        self.assertEqual(response.status_code, 200)
        submit.assert_called_once_with('install_nginx', {})
        self.assertEqual(response.get_json()['job']['id'], record['id'])
        with patch.object(m['component_jobs'], 'submit', return_value=job_record('install_docker')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('components/install', {'component': 'docker'})
        self.assertEqual(response.status_code, 200)
        submit.assert_called_once_with('install_docker', {})
        response = self.post('components/install', {'component': 'redis'})
        self.assertEqual(response.status_code, 400)
        response = self.post('components/install', {'component': 'nginx', 'extra': 'x'})
        self.assertEqual(response.status_code, 400)

    def test_certificate_routes(self):
        m = self.main
        record = dict(id='abcdef123456', domains=['example.com'])
        with patch.object(m['site_cert_admin'], 'request_cert', return_value=record) as request, \
                patch.object(m['component_jobs'], 'submit', return_value=job_record('domain_cert_issue')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={'id': 'f' * 32}):
            response = self.post('certs/request', {'domains': 'example.com'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['id'], 'abcdef123456')
        request.assert_called_once_with('example.com')
        submit.assert_called_once_with('domain_cert_issue', {'id': 'abcdef123456'})
        with patch.object(m['site_cert_admin'], 'list_certs', return_value=[record]), \
                patch.object(m['component_jobs'], 'submit', return_value=job_record('domain_cert_renew')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('certs/renew', {'id': 'abcdef123456'})
        self.assertEqual(response.status_code, 200)
        submit.assert_called_once_with('domain_cert_renew', {'id': 'abcdef123456'})
        with patch.object(m['site_cert_admin'], 'list_certs', return_value=[]):
            response = self.post('certs/renew', {'id': 'abcdef123456'})
        self.assertEqual(response.status_code, 400)
        with patch.object(m['site_cert_admin'], 'delete_cert', return_value='域名证书已删除') as delete:
            response = self.post('certs/delete', {'id': 'abcdef123456'})
        self.assertEqual(response.status_code, 200)
        delete.assert_called_once_with('abcdef123456')
        response = self.post('certs/request', {'domains': 'example.com', 'extra': 1})
        self.assertEqual(response.status_code, 400)

    def test_docker_status_and_actions(self):
        m = self.main
        container = dict(id='abcdef012345', name='web', image='nginx:latest', state='running',
                         status='Up', ports='0.0.0.0:80->80/tcp', project='')
        with patch.object(m['docker_admin'], 'component',
                          return_value={'installed': True, 'active': True, 'version': '24.0.7',
                                        'enabled': True, 'compose': True, 'compose_version': 'v2.27.0'}), \
                patch.object(m['docker_admin'], 'containers', return_value=[container]), \
                patch.object(m['docker_admin'], 'images', return_value=[]), \
                patch.object(m['docker_admin'], 'compose_projects',
                             return_value=[{'name': 'blog', 'updated_at': 1700000000}]), \
                patch.object(m['component_jobs'], 'list_jobs', return_value=[]):
            response = self.post('docker/status', {})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['containers'][0]['name'], 'web')
        self.assertEqual(data['projects'][0]['name'], 'blog')
        self.assertIsInstance(data['projects'][0]['updated'], str)
        with patch.object(m['docker_admin'], 'container_action', return_value='容器已停止') as action:
            response = self.post('docker/container', {'action': 'stop', 'id': 'web'})
        self.assertEqual(response.status_code, 200)
        action.assert_called_once_with('stop', 'web')
        with patch.object(m['docker_admin'], 'container_logs', return_value={'id': 'web', 'text': 'hello'}) as logs:
            response = self.post('docker/logs', {'id': 'web', 'tail': 300})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['text'], 'hello')
        logs.assert_called_once_with('web', 300)
        response = self.post('docker/logs', {'id': 'web', 'extra': 1})
        self.assertEqual(response.status_code, 400)
        with patch.object(m['docker_admin'], 'service_action', return_value='Docker 服务已重启') as service:
            response = self.post('docker/service', {'action': 'restart'})
        self.assertEqual(response.status_code, 200)
        service.assert_called_once_with('restart')

    def test_docker_terminal_routes(self):
        m = self.main
        session = 'a' * 32
        with patch.object(m['docker_terminal'], 'open_terminal', return_value=session) as opener:
            response = self.post('docker/terminal/open', {'id': 'web'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['session'], session)
        opener.assert_called_once_with('web')
        with patch.object(m['docker_terminal'], 'terminal_input') as sender:
            response = self.post('docker/terminal/input', {'session': session, 'text': 'ls'})
        self.assertEqual(response.status_code, 200)
        sender.assert_called_once_with(session, 'ls', enter=True)
        with patch.object(m['docker_terminal'], 'terminal_input') as sender:
            response = self.post('docker/terminal/input', {'session': session, 'text': '\u0003',
                                                           'enter': False})
        self.assertEqual(response.status_code, 200)
        sender.assert_called_once_with(session, '\u0003', enter=False)
        with patch.object(m['docker_terminal'], 'terminal_poll',
                          return_value={'session': session, 'chunk': 'hi', 'next': 2, 'alive': True}) as poll:
            response = self.post('docker/terminal/poll', {'session': session, 'since': 0})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['chunk'], 'hi')
        poll.assert_called_once_with(session, 0)
        with patch.object(m['docker_terminal'], 'close_terminal', return_value='终端已关闭') as closer:
            response = self.post('docker/terminal/close', {'session': session})
        self.assertEqual(response.status_code, 200)
        closer.assert_called_once_with(session)
        for endpoint, body in (('docker/terminal/open', {}),
                               ('docker/terminal/open', {'id': 'web', 'extra': 1}),
                               ('docker/terminal/input', {'session': session}),
                               ('docker/terminal/input', {'session': session, 'text': 'ls', 'enter': 'yes'}),
                               ('docker/terminal/poll', {}),
                               ('docker/terminal/close', {})):
            self.assertEqual(self.post(endpoint, body).status_code, 400, (endpoint, body))

    def test_docker_run_pull_and_compose_routes(self):
        m = self.main
        normalized = dict(name='app', image='nginx:latest', ports=[], env=[], volumes=[], restart='no')
        with patch.object(m['docker_admin'], 'validate_run', return_value=normalized) as validate, \
                patch.object(m['component_jobs'], 'submit', return_value=job_record('docker_run')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('docker/run', {'image': 'nginx:latest'})
        self.assertEqual(response.status_code, 200)
        validate.assert_called_once_with({'image': 'nginx:latest'})
        submit.assert_called_once_with('docker_run', normalized)
        with patch.object(m['component_jobs'], 'submit') as submit:
            response = self.post('docker/run', {'image': '-bad'})
        self.assertEqual(response.status_code, 400)
        submit.assert_not_called()
        with patch.object(m['component_jobs'], 'submit', return_value=job_record('docker_pull')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('docker/pull', {'image': 'nginx:latest'})
        self.assertEqual(response.status_code, 200)
        submit.assert_called_once_with('docker_pull', {'image': 'nginx:latest'})
        with patch.object(m['docker_admin'], 'save_compose', return_value='Compose 文件已保存：blog') as save, \
                patch.object(m['component_jobs'], 'submit', return_value=job_record('docker_compose_up')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('docker/compose', {'action': 'up', 'name': 'blog',
                                                    'content': 'services:\n  app:\n    image: nginx\n'})
        self.assertEqual(response.status_code, 200)
        save.assert_called_once()
        submit.assert_called_once_with('docker_compose_up', {'name': 'blog'})
        with patch.object(m['docker_admin'], 'compose_read', return_value='services: {}') as read, \
                patch.object(m['component_jobs'], 'submit', return_value=job_record('docker_compose_up')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('docker/compose', {'action': 'up', 'name': 'blog'})
        self.assertEqual(response.status_code, 200)
        read.assert_called_once_with('blog')
        submit.assert_called_once_with('docker_compose_up', {'name': 'blog'})
        with patch.object(m['docker_admin'], 'compose_read', return_value='services: {}'), \
                patch.object(m['component_jobs'], 'submit', return_value=job_record('docker_compose_down')) as submit, \
                patch.object(m['component_jobs'], 'public_job', return_value={}):
            response = self.post('docker/compose', {'action': 'down', 'name': 'blog'})
        self.assertEqual(response.status_code, 200)
        submit.assert_called_once_with('docker_compose_down', {'name': 'blog'})
        with patch.object(m['docker_admin'], 'compose_read', return_value='services: {}'):
            response = self.post('docker/compose', {'action': 'down', 'name': 'blog', 'content': 'x'})
        self.assertEqual(response.status_code, 400)
        response = self.post('docker/compose', {'action': 'destroy', 'name': 'blog'})
        self.assertEqual(response.status_code, 400)
        with patch.object(m['docker_admin'], 'compose_read', return_value='services: {}') as read:
            response = self.post('docker/compose/read', {'name': 'blog'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['content'], 'services: {}')
        read.assert_called_once_with('blog')


if __name__ == '__main__':
    unittest.main()
