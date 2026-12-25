"""Exercise both sides of the subscription API with a disposable user store."""
import base64
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import subscriptions
if __package__:
    from .test_tenant_access import ORIGIN, ROOT, load_panel
else:
    from test_tenant_access import ORIGIN, ROOT, load_panel


class SubscriptionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        (base / 'main').mkdir()
        (base / 'main/server_ip').write_text('203.0.113.10')
        (base / 'main/url_prefix').write_text('/private-panel')
        commands = patch.object(subprocess, 'run', side_effect=AssertionError('not a live service test'))
        self.commands = commands.start()
        self.addCleanup(commands.stop)
        self.main = load_panel(ROOT / 'app.py', base)
        self.main['_auth'] = lambda: ('admin', 'hash', '')
        self.main.update(USERS_PATH=str(base / 'users.json'), CONFIG_PATH=str(base / 'config.json'),
                         _xray_json_opts=lambda: (0o600, None), load_disabled_inbounds=lambda: [],
                         load_hy2_nodes=lambda: self.hy, traffic_store=Mock(user_key=lambda name: name),
                         _panel_state=lambda msg, ok=True: dict(ok=ok),
                         _apply_user_change=self.persist)
        log = patch.object(self.main['access_log'], 'record')
        self.log = log.start()
        self.addCleanup(log.stop)
        self.hy = [dict(id='h1', name='香港', port=30443, sni='example.org'),
                   dict(id='h2', name='备用', port=31443), dict(id='h3', name='已停', port=32443, enabled=False)]
        stream = dict(network='tcp', security='reality', ui_public_key='demo-public',
                      realitySettings=dict(serverNames=['demo.test'], privateKey='demo-private', shortIds=['00001234']))
        (base / 'config.json').write_text(json.dumps(dict(inbounds=[
            dict(protocol='vless', port=443, ui_remark='北京\n别名: 示例', streamSettings=stream)])))
        self.persist([dict(name='alice', uuid='demo-id', password='demo/pw', hy2_name='alice_hy2',
                           bindings=[dict(proto='vless', node=443), dict(proto='hy2', node='h1'),
                                     dict(proto='hy2', node='h3')]),
                      dict(name='bob', password='other-user', bindings=[dict(proto='hy2', node='h2')])])
        self.admin = self.main['app'].test_client()
        self.reader = self.main['app'].test_client()
        with self.admin.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time(), auth_tag=self.main['_auth_tag'](*self.main['_auth']()))
        self.api = '/private-panel/user/subscription'

    def persist(self, users):
        self.main['save_users']({'users': users})
        return True, None

    def request(self, action='list', name='alice', **fields):
        return self.admin.post(self.api, base_url=ORIGIN, json=dict(action=action, name=name, **fields),
                               headers={'X-HuiLang-Admin': '1', 'Origin': ORIGIN})

    def issue(self, nodes='all'):
        result = self.request('create', nodes=nodes)
        self.assertEqual(result.status_code, 200, result.json)
        self.assertTrue(result.cache_control.no_store)
        self.assertRegex(result.json['path'], '^/sub/[0-9a-f]{96}$')
        return result.json['path']

    def links(self, path):
        response = self.reader.get(path, base_url=ORIGIN)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn('Set-Cookie', response.headers)
        return base64.b64decode(response.data, validate=True).decode().splitlines()

    def change(self, operation, **form):
        res = self.admin.post('/private-panel/user/' + operation, base_url=ORIGIN, data=form)
        self.assertTrue(res.json['ok'], operation)

    def test_admin_only_and_no_credentials_in_options(self):
        self.assertEqual(self.reader.post(self.api, base_url=ORIGIN).status_code, 302)
        for headers in [{}, {'Origin': 'https://other.example', 'X-HuiLang-Admin': '1'}]:
            self.assertEqual(self.admin.post(self.api, base_url=ORIGIN, headers=headers).status_code, 403)
        options = self.request().json
        self.assertEqual([n['key'] for n in options['nodes']], ['vless:443', 'hy2:h1'])
        self.assertNotIn('demo', str(options))
        for nodes in [None, [], ['hy2:h2'], ['hy2:h3'], ['hy2:h1', 'vless:444'], 'hy2:h1', [{}]]:
            self.assertEqual(self.request('create', nodes=nodes).status_code, 400)
        self.assertEqual(self.request().json['grants'], [])
        self.commands.assert_not_called()

    def test_dynamic_all_and_fixed_selection(self):
        auto = self.issue()
        fixed = self.issue(['hy2:h1', 'vless:443'])
        self.assertNotEqual(auto, fixed)
        self.assertEqual(self.issue(['vless:443', 'hy2:h1']), fixed)
        self.assertEqual(self.issue(), auto)
        self.assertNotIn(auto.split('/')[-1], Path(self.main['USERS_PATH']).read_text())
        self.assertNotIn(auto, str(self.request().json))
        self.assertEqual(len(self.request().json['grants']), 2)
        self.change('add_node/alice', nodes='hy2:h2')
        links = self.links(auto)
        self.assertEqual(len(links), 3)
        self.assertTrue(links[0].startswith('vless://demo-id@203.0.113.10:443?'))
        self.assertIn('pbk=demo-public', links[0])
        self.assertIn('sid=00001234', links[0])
        self.assertIn('alice_hy2:demo%2Fpw@203.0.113.10:30443', links[1])
        self.assertNotIn('other-user', str(links))
        self.assertEqual(self.links(fixed), links[:2])
        self.assertEqual(self.links(self.issue(['hy2:h1']) + '?nodes=all&name=bob'), [links[1]])
        self.assertEqual(self.reader.get(fixed + '?format=unknown').status_code, 404)
        self.commands.assert_not_called()

    def test_server_must_be_configured_independently_of_reader(self):
        path = self.issue()
        server = Path(self.main['SERVER_IP_FILE'])
        server.write_text('YOUR_SERVER_IP')
        self.assertEqual(self.request('create', nodes='all').status_code, 400)
        self.assertEqual(self.reader.get(path, base_url='https://other.example').status_code, 503)
        server.write_text('node.example.org')
        self.assertIn('@node.example.org:', self.links(path)[0])

    def test_yaml_keeps_strings_and_only_selected_nodes(self):
        path = self.issue(['vless:443'])
        response = self.reader.get(path + '?format=clash')
        self.assertEqual(response.status_code, 200)
        text = response.get_data(as_text=True)
        self.assertTrue(text.startswith('proxies:\n  - name: "北京\\n别名: 示例"\n'))
        self.assertIn('short-id: "00001234"', text)
        self.assertIn('port: 443\n', text)
        self.assertIn('tls: true\n', text)
        self.assertIn('proxy-groups:', text)
        self.assertIn('type: "select"', text)
        self.assertIn('MATCH,漏网之鱼', text)
        for field in ['demo-private', 'demo/pw', 'other-user', 'hysteria2', 'private-panel']:
            self.assertNotIn(field, text)
        self.assertTrue(response.cache_control.no_store)

    def test_format_auto_detection(self):
        path = self.issue(['vless:443'])
        for agent in ('clash-verge/v1.0', 'Mihomo/1.19', 'OpenClash/0.46', 'Stash/2.0'):
            response = self.reader.get(path, base_url=ORIGIN, headers={'User-Agent': agent})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers.get('Vary'), 'User-Agent')
            self.assertTrue(response.get_data(as_text=True).startswith('proxies:\n'))
        for agent in ('v2rayN/7.0', 'sing-box/1.0', 'Werkzeug/3.0', ''):
            response = self.reader.get(path, base_url=ORIGIN, headers={'User-Agent': agent})
            self.assertEqual(response.status_code, 200)
            self.assertTrue(base64.b64decode(response.data, validate=True).decode().startswith('vless://'))
        response = self.reader.get(path + '?format=base64', base_url=ORIGIN,
                                   headers={'User-Agent': 'clash-verge/v1.0'})
        self.assertTrue(base64.b64decode(response.data, validate=True).decode().startswith('vless://'))
        response = self.reader.get(path + '?format=clash', base_url=ORIGIN,
                                   headers={'User-Agent': 'v2rayN/7.0'})
        self.assertTrue(response.get_data(as_text=True).startswith('proxies:\n'))

    def test_subscription_userinfo_header_and_quota_gate(self):
        self.main['traffic_store'].read_totals.return_value = {
            'alice': {'up': 10, 'down': 20},
        }
        path = self.issue()
        response = self.reader.get(path, base_url=ORIGIN)
        self.assertEqual(response.headers.get('Subscription-Userinfo'),
                         'upload=10; download=20; total=0; expire=0')
        users = self.main['load_users']()['users']
        alice = next(user for user in users if user['name'] == 'alice')
        alice.update(quota_bytes=1000, expires_at=4102444800)
        self.main['save_users']({'users': users})
        response = self.reader.get(path, base_url=ORIGIN)
        self.assertEqual(response.headers.get('Subscription-Userinfo'),
                         'upload=10; download=20; total=1000; expire=4102444800')
        alice['expires_at'] = 1
        self.main['save_users']({'users': users})
        self.assertEqual(self.reader.get(path, base_url=ORIGIN).status_code, 404)
        alice['expires_at'] = 0
        alice['quota_bytes'] = 20
        self.main['save_users']({'users': users})
        self.assertEqual(self.reader.get(path, base_url=ORIGIN).status_code, 404)

    def test_main_user_add_quota_validity_and_adjustment(self):
        self.main['traffic_store'].read_totals.return_value = {}
        response = self.admin.post(
            '/private-panel/user/add', base_url=ORIGIN,
            headers={'X-HuiLang-Admin': '1', 'Origin': ORIGIN},
            data={'name': 'carol', 'nodes': ['vless:443'], 'quota_gb': '10', 'validity': '1m'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['ok'], response.json)
        users = self.main['load_users']()['users']
        carol = next(user for user in users if user['name'] == 'carol')
        self.assertEqual(carol['quota_bytes'], 10 * 1024 ** 3)
        self.assertGreater(carol['expires_at'], int(time.time()))
        self.assertIn('quota_next', carol)

        before = self.main['_user_quota_view'](carol)
        with patch.dict(self.main, _settle_before_change=lambda: None):
            response = self.admin.post(
                '/private-panel/user/quota/carol', base_url=ORIGIN,
                headers={'X-HuiLang-Admin': '1', 'Origin': ORIGIN},
                data={'quota_gb': '20', 'validity': 'keep', 'renewal': 'keep',
                      'revision': before['revision']},
            )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['ok'], response.json)
        carol = next(user for user in self.main['load_users']()['users'] if user['name'] == 'carol')
        self.assertEqual(carol['quota_bytes'], 20 * 1024 ** 3)

        self.main['traffic_store'].read_totals.return_value = {
            'carol': {'up': 21 * 1024 ** 3, 'down': 0},
        }
        self.main['_sync_user_quotas']()
        carol = next(user for user in self.main['load_users']()['users'] if user['name'] == 'carol')
        self.assertTrue(carol['quota_blocked'])
        self.main['traffic_store'].read_totals.return_value = {'carol': {'up': 0, 'down': 0}}
        self.main['_sync_user_quotas']()
        carol = next(user for user in self.main['load_users']()['users'] if user['name'] == 'carol')
        self.assertFalse(carol['quota_blocked'])

    def test_pause_unbind_and_rebind(self):
        fixed = self.issue(['hy2:h1'])
        auto = self.issue()
        self.hy[0]['enabled'] = False
        self.assertEqual(self.reader.get(fixed).status_code, 404)
        self.assertEqual(len(self.links(auto)), 1)
        self.hy[0]['enabled'] = True
        self.change('toggle/alice', disabled='1')
        self.assertEqual(self.reader.get(auto).status_code, 404)
        self.assertTrue(self.request().json['disabled'])
        self.assertEqual(self.request('create', nodes='all').status_code, 400)
        self.change('toggle/alice', disabled='0')
        self.assertEqual(len(self.links(fixed)), 1)
        self.change('remove_node/alice/hy2/h1')
        self.change('add_node/alice', nodes='hy2:h1')
        self.assertEqual(self.reader.get(fixed).status_code, 404)
        self.assertEqual(len(self.links(auto)), 2)

    def test_revoke_password_change_and_user_deletion(self):
        path = self.issue()
        selector = self.request().json['grants'][0]['id']
        self.assertEqual(self.request('revoke', name='bob', id=selector).status_code, 400)
        self.assertEqual(self.request('revoke', id=selector).json['grants'], [])
        for suffix in ['', '?format=clash']:
            self.assertEqual(self.reader.get(path + suffix).status_code, 404)
        replacement = self.issue()
        self.assertNotEqual(path, replacement)
        self.change('setpass/alice', newpass='new-value')
        self.assertEqual(self.reader.get(replacement).status_code, 404)
        new = self.issue()
        self.change('delete/alice')
        self.assertEqual(self.reader.get(new).status_code, 404)
        self.assertNotIn(new, str(self.log.call_args_list))

    def test_invalid_token_rejected_before_loading_users(self):
        valid = self.issue()
        self.main['load_users'] = Mock(side_effect=AssertionError('unexpected disk access'))
        bad = valid[:-1] + ('0' if valid[-1] != '0' else '1')
        for path in [bad, valid[:-1], valid + '0', '/sub/alice', '/sub/' + '0' * 96]:
            response = self.admin.get(path, base_url=ORIGIN)
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.data, b'')
        self.assertNotIn(bad, str(self.log.call_args_list))

    def test_grant_limit_allows_recopies_and_recovery(self):
        user = {}
        available = {str(i) for i in range(21)}
        for i in range(20):
            subscriptions.issue(user, [str(i)], available)
        with self.assertRaises(ValueError):
            subscriptions.issue(user, ['20'], available)
        grant, created = subscriptions.issue(user, ['0'], available)
        self.assertFalse(created)
        subscriptions.revoke(user, grant)
        self.assertTrue(subscriptions.issue(user, ['20'], available)[1])
