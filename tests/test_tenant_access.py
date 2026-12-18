"""Test the real two Flask panels without touching system services or the network."""
import io
import json
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://panel.example:15432'


def load_panel(path, base):
    ns = {'__name__': 'test_' + path.parent.name, '__file__': str(path)}
    with patch.dict(sys.modules), patch.object(sys, 'path', list(sys.path)), patch.object(threading.Thread, 'start'):
        sys.modules.pop('traffic_store', None)
        sys.modules.pop('billing', None)
        code = path.read_text().replace('/opt/huilang/', str(base) + '/')
        exec(compile(code, str(path), 'exec'), ns)
    # Policy is shared by the two panels, never read or write the host policy.
    ns['billing'].CONFIG = base / 'billing.json'
    ns['app'].testing = True
    return ns


class TenantAccessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        for name in ['main', 'limit/data', 'limit/xray', 'limit/hysteria/conf.d']:
            (base / name).mkdir(parents=True)
        (base / 'limit/panel_port').write_text('55001')
        (base / 'limit/data/tenants.json').write_text('{"tenants":[]}')
        (base / 'config.json').write_text('{"inbounds":[]}')
        commands = patch.object(subprocess, 'run', side_effect=AssertionError('Unexpected system command'))
        self.addCleanup(commands.stop)
        commands.start()
        self.main = load_panel(ROOT / 'app.py', base)
        self.limit = load_panel(ROOT / 'limit/app.py', base)
        record = patch.object(self.limit['access_log'], 'record')
        self.record = record.start()
        self.addCleanup(record.stop)
        self.main.update(CONFIG_PATH=str(base / 'config.json'), _auth=lambda: ('admin', ''),
                         _limit_on=lambda: True, _xray_running=lambda: True, _xray_version=lambda: '',
                         load_disabled=lambda: [], load_disabled_inbounds=lambda: [],
                         load_hy2_nodes=lambda: [], load_fwd_rules=lambda: [],
                         get_users=lambda: {'users': []},
                         traffic_store=Mock(read_totals=lambda: {}, read_nodes=lambda: {}, user_key=lambda name: name),
                         _alloc_panel_port=lambda tenants, base: 41001 + len(tenants))
        self.ipfile = base / 'main/server_ip'
        self.ipfile.write_text('203.0.113.17')
        self.client = self.main['app'].test_client()
        self.tenant = self.limit['app'].test_client()
        with self.client.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time())
        self.replies = []

    def post(self, action, name='demo', fail=False, allowed=()):
        with patch.object(socket, 'socket') as factory:
            stream = factory.return_value.__enter__.return_value
            stream.makefile.return_value = io.BytesIO(b'{"ok":false,"err":"offline"}\n' if fail else b'{"ok":true}\n')
            response = self.client.post(self.main['PANEL_PREFIX'] + '/admin/' + action, base_url=ORIGIN,
                                        headers={'X-HuiLang-Admin': '1'},
                                        data={'name': name, 'quota_gb': '10', 'allowed_protocols': list(allowed)})
            stream.connect.assert_called_once_with(self.main['LIMIT_HELPER_SOCK'])
            self.replies.append(json.loads(stream.sendall.call_args.args[0]))
        self.assertTrue(response.json['ok'])
        return response.json

    def test_add_copy_login_delete_preserves_other_tenants(self):
        first = self.post('add')
        self.assertEqual(self.replies, [dict(op='iptables_redir', base=55001, ports=[41001])])
        self.assertFalse(first['warning'])
        addr = re.search(r'data-addr="([^"]+)"', first['html']).group(1)
        self.assertIn(addr, first['msg'])
        self.assertIn('href="' + addr + '"', first['html'])
        self.assertRegex(addr, r'^https://203\.0\.113\.17:41001/p[a-f0-9]{10}/login$')
        self.post('add', 'another')
        self.assertEqual(self.replies[-1]['ports'], [41001, 41002])
        t = self.limit['load_tenants']()[0]
        self.assertEqual(self.tenant.get(addr).status_code, 200)
        self.assertEqual(self.tenant.get(addr.replace(':41001', ':41002')).status_code, 404)
        self.assertEqual(self.tenant.get(addr.replace(t['path'], 'wrong')).status_code, 404)
        res = self.tenant.post(addr, data={'username': t['user'], 'password': t['pass']}, follow_redirects=True)
        self.assertIn('tenant-console', res.get_data(as_text=True))
        self.post('delete/' + t['id'])
        self.assertEqual(self.replies[-1]['ports'], [41002])
        self.assertEqual(self.tenant.get(addr).status_code, 404)

    def test_login_protection_integration_and_removal(self):
        created = self.post('add')
        addr = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        path = Path(self.limit['LOGIN_LOCK_PATH'])
        self.tenant.post(addr, data={'username':t['user'], 'password':'wrong'})
        self.assertEqual(len(json.loads(path.read_text())), 1)
        self.post('delete/' + t['id'])
        self.assertEqual(json.loads(path.read_text()), {})
        path.write_text('bad')
        second = self.post('add', 'other')
        addr = re.search(r'data-addr="([^"]+)"', second['html']).group(1)
        self.assertEqual(self.tenant.post(addr, data={}).status_code,503)
        self.assertEqual(path.read_text(),'bad')
        self.main['LOGIN_LOCK_PATH'] = str(self.ipfile.parent / 'login_lock.json')
        self.main['_verify_pw'] = lambda p, _: p == 'valid'
        client = self.main['app'].test_client()
        def login(pw):
            return client.post(self.main['PANEL_PREFIX']+'/login',base_url=ORIGIN,
                               data={'username':'admin','password':pw})
        for _ in range(3):
            self.assertEqual(login('wrong').status_code, 200)
        self.assertIn('已锁定',login('valid').get_data(as_text=True))
        Path(self.main['LOGIN_LOCK_PATH']).write_text('bad')
        self.assertEqual(login('valid').status_code,503)

    def admin(self, action, **kwargs):
        return self.client.post(self.main['PANEL_PREFIX'] + '/admin/' + action, base_url=ORIGIN,
                                headers={'X-HuiLang-Admin': '1'}, **kwargs)

    def test_interval_live_rows_and_ignored_legacy_rates(self):
        settings = self.main['billing'].settings
        self.assertEqual(settings(), dict(interval=5))
        self.main['billing'].CONFIG.write_text('{"interval":7,"factor":2,"tenant_factor":2}')
        self.assertEqual(settings(), dict(interval=7))
        html = self.post('add')['html']
        for field in ('billing_factor', 'tenant_factor', '双向估算', '计费方式', '倍率'):
            self.assertNotIn(field, html)
        for value in ['0', '31', '1.5', 'NaN']:
            self.assertEqual(self.admin('billing', data=dict(factor=2, tenant_factor=1, interval=value)).status_code, 400)
        self.assertTrue(self.admin('billing', data=dict(factor=2, tenant_factor=1, interval=3)).json['ok'])
        self.assertEqual(self.limit['billing'].interval(), 3)
        self.post('add', name='next')
        a, b = self.limit['load_tenants']()
        self.assertEqual(settings(), dict(interval=3))
        for t in (a, b):
            self.assertTrue({'billing_factor','billed_bytes','retired_billed'}.isdisjoint(t))
        rows = self.admin('usage', json=dict(scope='tenants')).json['rows']
        self.assertNotIn('factor', rows[a['id']])
        self.assertTrue({'pass','path','user','pass_hash'}.isdisjoint(rows[a['id']]))
        self.assertEqual(self.admin('usage', json=dict(scope='other')).status_code, 400)
        self.main['get_users'] = lambda: {'users':[dict(name='demo')]}
        self.main['traffic_store'].read_totals = lambda: {'demo':dict(up=12, down=3, billed=30),
                                                          'demo_hy2':dict(up=4, down=1, billed=5)}
        row = self.admin('usage', json=dict(scope='users')).json['rows']['demo']
        self.assertEqual(row, {'up':'16.0B', 'down':'4.0B', 'total':'20.0B'})

    def test_exact_quota_blocks_login_actions_but_allows_dashboard_and_admin_recovery(self):
        created = self.post('add', allowed=['fwd'])
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        home = login[:-len('login')]
        gib = self.main['billing'].GIB
        t.update(used_up=2*gib, used_down=6*gib, retired_up=gib, retired_down=4*gib,
                 billed_bytes=16*gib, billing_factor=2,
                 fwd=[dict(id='f', listen_port=22001, target_ip='example.org', target_port=80,
                           tcp=True, udp=True, used_up=gib, used_down=2*gib,
                           last_up=7, enabled=False)])
        self.limit['save_tenants']([t])
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        quota = 'setquota/' + t['id']
        self.assertEqual(self.tenant.get(home+'traffic').json['level'], 'warn')
        for bad in ('NaN','Infinity','0','-1','1e5000'):
            self.assertEqual(self.admin(quota, data=dict(quota_gb=bad)).status_code, 400)
        for gb, level in [('8.8','high'), ('8','full')]:
            self.assertTrue(self.admin(quota, data=dict(quota_gb=gb)).json['ok'])
            view = self.tenant.get(home+'traffic').json
            self.assertNotIn('factor', view)
            self.assertEqual((view['used_gb'],view['level']), (8,level))
        self.assertIn('已耗尽', self.tenant.get(home).get_data(as_text=True))
        self.assertEqual(self.tenant.post(home+'toggle/fwd/f').status_code,403)
        self.assertEqual(self.tenant.post(home+'add/fwd', headers={'X-Limit-Panel':'1'}).status_code,403)
        self.assertTrue(self.admin(quota, data=dict(quota_gb='8.1')).json['ok'])
        self.assertFalse(self.tenant.get(home+'traffic').json['blocked'])
        self.admin(quota, data=dict(quota_gb=7))
        self.assertTrue(self.admin('reset/'+t['id']).json['ok'])
        t, = self.limit['load_tenants']()
        self.assertEqual((t['enabled'],t['exhausted'],t['used_up'],t['used_down']), (True,False,0,0))
        self.assertEqual((t['retired_up'], t['retired_down']), (0,0))
        rule, = t['fwd']
        self.assertEqual((rule['enabled'],rule['used_up'],rule['used_down'],rule['last_up']), (False,0,0,7))

    def test_ip_fallback_excludes_admin_port_and_placeholder(self):
        self.ipfile.write_text('YOUR_SERVER_IP')
        added = self.post('add')
        self.assertIn('https://panel.example:41001/', added['msg'])
        self.ipfile.unlink()
        with self.main['app'].test_request_context('/', base_url=ORIGIN):
            self.assertIn(self.main['_limit_view']()[0]['addr'], added['msg'])

    def test_access_records_use_matched_port_and_not_forwarded_headers(self):
        result = self.post('add')
        addr = re.search(r'data-addr="([^"]+)"', result['html']).group(1)
        headers = {'X-Forwarded-For': '203.0.113.1'}
        self.tenant.get(addr, headers=headers)
        self.record.assert_called_with('tenant','127.0.0.1','visit','41001')
        self.tenant.post(addr,headers=headers,data={'username':'private','password':'private'})
        self.record.assert_called_with('tenant','127.0.0.1','login_fail','41001')
        self.tenant.get(addr.replace('41001','41002'))
        self.record.assert_called_with('tenant','127.0.0.1','not_found','')
        self.assertNotIn('private', str(self.record.call_args_list))
        self.assertEqual(self.tenant.post('/logs/access').status_code,404)

    def test_delayed_sync_retries_before_unrelated_service_failure(self):
        with self.assertLogs(self.main['app'].logger, 'ERROR'):
            response = self.post('add', fail=True)
        self.assertIn('已保存', response['warning'])
        self.assertEqual(len(self.limit['load_tenants']()), 1)
        tenants = self.limit['load_tenants']()
        tenants[0]['fwd'] = [dict(id='a1', listen_port=22333, target_ip='192.0.2.1',
                                 target_port=443, tcp=True, udp=True)]
        self.limit['save_tenants'](tenants)
        calls = []

        def helper(**req):
            calls.append(req)
            return {'ok': req['op'] != 'systemctl'}

        self.limit['_priv_reply'] = helper
        with self.assertLogs(self.limit['app'].logger, 'ERROR'), self.assertRaises(self.limit['ApplyError']):
            self.limit['_collect_once']()
        self.assertEqual(calls[0], self.replies[0])
        self.assertEqual(calls[1]['op'], 'systemctl')

    def test_new_account_has_no_implicit_grants_or_listener(self):
        self.post('add')
        self.assertEqual(self.limit['load_tenants']()[0]['allowed_protocols'], [])
        calls = []
        self.limit['_priv_reply'] = lambda **req: calls.append(req) or {'ok': True}
        self.limit['_collect_once']()
        self.assertEqual(calls, [self.replies[0]])

    def test_admin_grants_are_live_for_signed_in_tenant(self):
        data = self.post('add', name="A's group", allowed=['fwd', 'vless', 'vless'])
        tenant = self.limit['load_tenants']()[0]
        self.assertEqual(tenant['allowed_protocols'], ['vless', 'fwd'])
        login = re.search(r'data-addr="([^"]+)"', data['html']).group(1)
        page = self.tenant.post(login, data=dict(username=tenant['user'], password=tenant['pass']),
                                follow_redirects=True).get_data(as_text=True)
        self.assertIn('id="addVlessModal"', page)
        self.assertIn('id="addFwdModal"', page)
        self.assertNotIn('id="addHy2Modal"', page)
        endpoint = self.main['PANEL_PREFIX'] + '/admin/protocols/' + tenant['id']

        def change(protocols):
            return self.client.post(endpoint, base_url=ORIGIN, headers={'X-HuiLang-Admin':'1'},
                                    data={'allowed_protocols': protocols, 'name': 'ignored'})

        self.assertEqual(change(['vless', 'unknown']).status_code, 400)
        self.assertEqual(self.limit['load_tenants']()[0], tenant)
        self.assertTrue(change(['hy2']).json['ok'])
        home = login[:-len('login')]
        self.assertEqual(self.tenant.post(home+'add/vless', data={'port':21001},
                                          headers={'X-Limit-Panel':'1'}).status_code, 403)
        self.assertIn('id="addHy2Modal"', self.tenant.get(home).get_data(as_text=True))
        self.assertTrue(change([]).json['ok'])
        self.assertEqual(self.limit['load_tenants']()[0], dict(tenant, allowed_protocols=[]))
        self.assertEqual(self.main['_tenant_protocols']({}), ['vless','hy2','fwd'])
        self.assertEqual(self.main['_tenant_protocols']({'allowed_protocols': None}), [])


if __name__ == '__main__':
    unittest.main()
