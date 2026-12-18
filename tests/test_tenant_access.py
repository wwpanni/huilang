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
        code = path.read_text().replace('/opt/huilang/', str(base) + '/')
        exec(compile(code, str(path), 'exec'), ns)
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
                         get_users=lambda: {'users': []}, traffic_store=Mock(read_totals=lambda: {}),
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
