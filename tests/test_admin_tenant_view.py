"""Exercise delegated tenant access with real Flask sessions and temporary, offline data."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

if __package__:
    from .test_tenant_access import ORIGIN, ROOT, load_panel
else:
    from test_tenant_access import ORIGIN, ROOT, load_panel


HOST = 'https://203.0.113.17:41001'
HOME = HOST + '/private/'
VIEW = HOME + 'manage/'
ADMIN = {'X-HuiLang-Admin': '1', 'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin'}
PANEL = {'X-Limit-Panel': '1', 'Origin': HOST, 'Sec-Fetch-Site': 'same-origin'}


class DelegationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / 'main').mkdir()
        (root / 'limit/data').mkdir(parents=True)
        (root / 'main/server_ip').write_text('203.0.113.17')
        (root / 'limit/server_ip').write_text('203.0.113.17')
        (root / 'limit/panel_port').write_text('55001')
        for obj, name in [(subprocess, 'run'), (socket, 'socket')]:
            guard = patch.object(obj, name, side_effect=AssertionError('Unexpected system operation'))
            guard.start()
            self.addCleanup(guard.stop)
        self.main = load_panel(ROOT / 'app.py', root)
        self.limit = load_panel(ROOT / 'limit/app.py', root)
        self.main.update(_auth=lambda: ('alice', 'hash', ''), _limit_on=lambda: True)
        self.limit.update(apply_all=Mock(), _port_free=Mock(return_value=True),
                          gen_reality_keys=Mock(return_value=('priv', 'pub')), sample_tenant=Mock(return_value=False))
        self.audit = []
        for panel in (self.limit, self.main):
            logger = patch.object(panel['app'].logger, 'warning', side_effect=self.log)
            logger.start()
            self.addCleanup(logger.stop)
        self.read, self.save = self.limit['load_tenants'], self.limit['save_tenants']
        self.save([dict(id='one', name='A', panel_port=41001, path='private', user='user',
                        pass_hash=self.limit['sha256']('password'), quota_bytes=1024,
                        used_up=0, used_down=0, vless=[], hy2=[]),
                   dict(id='two', name='B', panel_port=41002, path='other', vless=[], hy2=[])])
        self.admin = self.main['app'].test_client()
        with self.admin.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time(), auth_tag=self.main['_auth_tag'](*self.main['_auth']()))
        self.client = self.limit['app'].test_client()
        self.issue_url = ORIGIN + self.main['PANEL_PREFIX'] + '/admin/view/one'

    def log(self, pattern, message):
        self.assertEqual(pattern, 'HUILANG-DELEGATION %s')
        self.audit.append(json.loads(message))

    def ticket(self):
        reply = self.admin.post(self.issue_url, headers=ADMIN)
        self.assertEqual(reply.status_code, 200)
        self.assertIn('no-store', reply.headers['Cache-Control'])
        self.assertEqual(reply.json['action'], VIEW + 'enter')
        self.assertEqual(set(reply.json), {'ok', 'ticket', 'action'})
        ticket = reply.json['ticket']
        self.assertRegex(ticket, r'^[a-f0-9]{64}$')
        self.assertNotIn(ticket, json.dumps(self.read()))
        return ticket

    def enter(self, ticket, url=VIEW, origin=ORIGIN, client=None):
        return (client or self.client).post(url + 'enter', data={'ticket': ticket}, headers={'Origin': origin})

    def test_issue_requires_authenticated_https_admin_and_configured_destination(self):
        guest = self.main['app'].test_client()
        self.assertEqual(guest.post(self.issue_url, headers=ADMIN).status_code, 302)
        for headers in [{}, dict(ADMIN, Origin=HOST), {**ADMIN, 'Sec-Fetch-Site': 'cross-site'}]:
            self.assertEqual(self.admin.post(self.issue_url, headers=headers).status_code, 403)
        self.assertEqual(self.admin.get(self.issue_url).status_code, 405)
        self.assertEqual(self.admin.post(self.issue_url + 'missing', headers=ADMIN).status_code, 400)
        self.main['_limit_on'] = lambda: False
        self.assertEqual(self.admin.post(self.issue_url, headers=ADMIN).status_code, 400)
        self.main['_limit_on'] = lambda: True
        self.main['_server_addr'] = lambda: 'YOUR_SERVER_IP'
        self.assertEqual(self.admin.post(self.issue_url, headers=ADMIN).status_code, 400)
        self.assertNotIn('admin_grants', self.read()[0])

    def test_handoff_is_bound_to_origin_host_port_path_and_consumed_once(self):
        ticket = self.ticket()
        for bad in [VIEW.replace('private', 'other'), VIEW.replace('41001', '41002'),
                    VIEW.replace('203.0.113.17', 'wrong.example'), VIEW.replace('https:', 'http:'),
                    'https://203.0.113.17:41002/other/manage/']:
            self.assertEqual(self.enter(ticket, bad).status_code, 403)
        self.assertEqual(self.enter(ticket, origin='https://wrong.example').status_code, 403)
        self.assertEqual(self.client.get(VIEW + 'enter').status_code, 405)
        self.assertEqual(self.enter('0' * 64).status_code, 403)
        reply = self.enter(ticket)
        self.assertEqual(reply.status_code, 303)
        self.assertEqual(reply.location, '/private/manage/')
        self.assertNotIn(ticket, str(reply.headers))
        for marker in ['Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/private/manage/', 'limit_delegate_41001=']:
            self.assertIn(marker, reply.headers['Set-Cookie'])
        self.assertEqual(self.enter(ticket).status_code, 403)
        self.assertEqual(self.client.get(HOME).status_code, 302)
        self.assertEqual(self.client.get(VIEW).status_code, 200)
        self.assertNotIn(ticket, json.dumps(self.audit))

    def test_racing_redemptions_give_only_one_session(self):
        ticket = self.ticket()
        def redeem(_):
            return self.enter(ticket, client=self.limit['app'].test_client()).status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(redeem, [1, 2])), [303, 403])

    def test_independent_login_and_logout_and_admin_revocation(self):
        self.assertEqual(self.client.post(HOME + 'login', data={'username': 'user', 'password': 'password'}).status_code, 302)
        self.assertEqual(self.client.get(VIEW).status_code, 403)
        self.assertEqual(self.enter(self.ticket()).status_code, 303)
        self.assertEqual(self.client.get(VIEW + 'logout').status_code, 200)
        self.assertEqual(self.client.get(VIEW).status_code, 403)
        self.assertEqual(self.client.get(HOME).status_code, 200)
        self.assertEqual(self.enter(self.ticket()).status_code, 303)
        pending = self.ticket()
        self.client.get(HOME + 'logout')
        self.assertEqual(self.client.get(VIEW).status_code, 200)
        self.admin.get(ORIGIN + self.main['PANEL_PREFIX'] + '/logout')
        self.assertEqual(self.client.get(VIEW).status_code, 403)
        self.assertEqual(self.enter(pending).status_code, 403)

    def test_ticket_and_session_expiry_and_role_isolation(self):
        ticket = self.ticket()
        with patch.object(time, 'time', return_value=time.time()+61):
            self.assertEqual(self.enter(ticket).status_code, 403)
        self.assertEqual(self.enter(self.ticket()).status_code, 303)
        with patch.object(time, 'time', return_value=time.time()+901):
            self.assertEqual(self.client.get(VIEW).status_code, 403)
        tenants = self.read()
        for grant in tenants[0]['admin_grants'].values():
            grant['role'] = 'tenant'
        self.save(tenants)
        self.assertEqual(self.client.get(VIEW).status_code, 403)

    def test_locked_mutation_rechecks_revocation(self):
        self.assertEqual(self.enter(self.ticket()).status_code, 303)
        mutate = self.limit['_mutate']
        def revoke_before_lock(*args):
            tenants = self.read()
            tenants[0].pop('admin_grants')
            self.save(tenants)
            return mutate(*args)
        self.limit['_mutate'] = revoke_before_lock
        response = self.client.post(VIEW + 'add/vless', data={'port': 21001}, headers=PANEL)
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.read()[0]['vless'])
        self.limit['apply_all'].assert_not_called()

    def test_delegated_actions_preserve_grants_and_log_no_credentials(self):
        ticket = self.ticket()
        self.assertEqual(self.enter(ticket).status_code, 303)
        html = self.client.get(VIEW).get_data(as_text=True)
        self.assertNotIn('管理员查看模式', html)
        self.assertIn('action="/private/manage/add/vless"', html)
        self.assertIn('href="/private/manage/logout"', html)
        self.assertEqual(self.client.get(VIEW + 'traffic').status_code, 200)
        count = len(self.audit)
        self.assertEqual(self.client.get(VIEW + 'speed').status_code, 200)
        self.assertEqual(len(self.audit), count)
        self.assertEqual(self.client.get(HOME + 'speed').status_code, 403)
        self.assertEqual(self.client.post(VIEW + 'add/vless', data={'port': 21001}).status_code, 403)
        result = self.client.post(VIEW + 'add/vless', data={'port': 21001}, headers=PANEL)
        self.assertEqual(result.location, '/private/manage/')
        self.assertEqual(self.client.get(VIEW + 'yaml/vless/21001').status_code, 200)
        self.assertTrue(self.client.post(VIEW + 'subscription', json={'action': 'create', 'nodes': 'all'}, headers=PANEL).json['ok'])
        self.client.post(VIEW + 'setsecret/vless/21001', data={'newpass': 'new-secret'}, headers=PANEL)
        self.assertEqual(self.read()[0]['vless'][0]['uuid'], 'new-secret')
        self.assertTrue(self.client.post(VIEW + 'toggle/vless/21001', headers=PANEL,
                                         data={'enabled': 0, 'request_id': 'a'*32}).json['ok'])
        self.assertEqual(self.client.post(VIEW + 'del/vless/21001', headers=PANEL).location, '/private/manage/')
        tenants = self.read()
        self.assertFalse(tenants[0]['vless'])
        tenants[0]['allowed_protocols'] = []
        self.save(tenants)
        self.assertEqual(self.client.post(VIEW + 'add/vless', data={'port': 21002}, headers=PANEL).status_code, 403)
        self.assertTrue({'issue', 'delegate_enter', 'toggle', 'add_vless', 'del_node', 'set_secret',
                         'tenant_subscription', 'export_yaml'} <= {e['action'] for e in self.audit})
        self.assertTrue(all(e['actor'] == 'alice' and e['tenant'] == 'one' for e in self.audit))
        for sensitive in [ticket, 'new-secret', '/private/']:
            self.assertNotIn(sensitive, json.dumps(self.audit))
