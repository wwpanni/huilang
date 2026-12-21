"""Exercise two tenant panels and the read-only feed with temporary data."""
import base64
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

if __package__:
    from .test_tenant_access import ROOT, load_panel
else:
    from test_tenant_access import ROOT, load_panel


A = 'https://panel.example:41001'
B = 'https://panel.example:41002'
API = A + '/private-a/subscription'
HEADERS = {'X-Limit-Panel': '1', 'Origin': A}


class TenantSubscriptionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        (base / 'limit/data').mkdir(parents=True)
        (base / 'limit/server_ip').write_text('203.0.113.10')
        for obj, name in ((subprocess, 'run'), (socket, 'socket')):
            guard = patch.object(obj, name, side_effect=AssertionError('Unexpected system operation'))
            guard.start()
            self.addCleanup(guard.stop)
        self.panel = load_panel(ROOT / 'limit/app.py', base)
        self.panel.update(apply_all=Mock(), sample_tenant=Mock(return_value=False))
        logs = patch.object(self.panel['access_log'], 'record')
        logs.start()
        self.addCleanup(logs.stop)
        self.read = self.panel['load_tenants']
        self.save = self.panel['save_tenants']
        self.save([dict(id='a', panel_port=41001, path='private-a', user='alice',
                        pass_hash=self.panel['sha256']('demo'), quota_bytes=1000,
                        used_up=10, used_down=20, vless=[dict(port=21001, uuid='a-id',
                            security='reality', remark='测试: A', short_id='00001234',
                            reality_public='demo-public', reality_private='never-export')],
                        hy2=[dict(id='h1', name='测试: A', port=30001, password='demo/pw', secret='never-export'),
                             dict(id='paused', port=30002, password='paused-pw', enabled=False)],
                        fwd=[dict(id='forward', listen_port=22001, target_ip='forward.example', target_port=443)]),
                   dict(id='b', panel_port=41002, path='private-b', user='bob',
                        pass_hash=self.panel['sha256']('demo'),
                        hy2=[dict(id='h2', port=30003, password='bob-only')])])
        self.client = self.panel['app'].test_client()
        self.reader = self.panel['app'].test_client()
        login = self.client.post(A + '/private-a/login', data=dict(username='alice', password='demo'))
        self.assertEqual(login.status_code, 302)

    def update(self, **fields):
        ts = self.read()
        ts[0].update(fields)
        self.save(ts)

    def request(self, action='list', **fields):
        return self.client.post(API, json=dict(action=action, **fields), headers=HEADERS)

    def issue(self, nodes='all'):
        result = self.request('create', nodes=nodes)
        self.assertEqual(result.status_code, 200, result.json)
        self.assertTrue(result.cache_control.no_store)
        self.assertRegex(result.json['path'], r'^/sub/[0-9a-f]{96}$')
        return result.json['path']

    def links(self, path):
        res = self.reader.get(A + path)
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.cache_control.no_store)
        self.assertNotIn('Set-Cookie', res.headers)
        return base64.b64decode(res.data, validate=True).decode().splitlines()

    def test_management_requires_own_session_path_and_origin(self):
        fields = dict(json={'action': 'create', 'nodes': 'all'}, headers=HEADERS)
        self.assertEqual(self.reader.post(API, **fields).status_code, 403)
        self.assertEqual(self.client.post(A + '/private-b/subscription', **fields).status_code, 403)
        self.assertEqual(self.client.post(B + '/private-b/subscription', json=fields['json'],
                                          headers=dict(HEADERS, Origin=B)).status_code, 403)
        for bad in ({}, dict(HEADERS, Origin=B), {**HEADERS, 'Sec-Fetch-Site': 'same-site'}):
            self.assertEqual(self.client.post(API, json=fields['json'], headers=bad).status_code, 403)
        data = self.request().json
        self.assertEqual([n['key'] for n in data['nodes']], ['vless:21001', 'hy2:h1'])
        for value in ['a-id', 'demo/pw', 'never-export', 'bob-only']:
            self.assertNotIn(value, str(data))
        for scope in [[], ['hy2:paused'], ['hy2:h2'], ['fwd:forward'], ['hy2:h1', 'hy2:h2']]:
            self.assertEqual(self.request('create', nodes=scope).status_code, 400)
        self.assertEqual(self.request().json['grants'], [])

    def test_two_tenants_cannot_read_or_revoke_each_others_feeds(self):
        a = self.issue()
        login = self.client.post(B + '/private-b/login', data=dict(username='bob', password='demo'))
        self.assertEqual(login.status_code, 302)
        response = self.client.post(B + '/private-b/subscription', headers=dict(HEADERS, Origin=B),
                                    json=dict(action='create', nodes='all'))
        b = response.json['path']
        self.assertNotEqual(a, b)
        self.assertNotIn('bob-only', str(self.links(a)))
        self.assertNotIn('a-id', self.reader.get(B + b + '?format=clash').get_data(as_text=True))
        self.assertIn('bob-only', self.reader.get(B + b + '?format=clash').get_data(as_text=True))
        for url in (B + a, A + b, A + a + '?format=invalid', A + a[:-1] + ('0' if a[-1] != '0' else '1')):
            self.assertEqual(self.reader.get(url).status_code, 404)
        self.assertEqual(self.request('revoke', id=response.json['grants'][0]['id']).status_code, 400)
        self.assertNotIn(a.split('/')[-1], Path(self.panel['TENANTS_PATH']).read_text())
        self.panel['apply_all'].assert_not_called()
        self.panel['sample_tenant'].assert_not_called()

    def test_formats_selection_and_revocation(self):
        auto, fixed = self.issue(), self.issue(['hy2:h1'])
        self.assertEqual(auto, self.issue())
        links = self.links(auto)
        self.assertEqual(len(links), 2)
        self.assertIn('vless://a-id@203.0.113.10:21001', links[0])
        self.assertIn('hysteria2://demo%2Fpw@203.0.113.10:30001', links[1])
        self.assertEqual(self.links(fixed + '?nodes=all'), [links[1]])
        text = self.reader.get(A + auto + '?format=clash').get_data(as_text=True)
        for expected in ['proxies:', 'short-id: "00001234"', 'name: "测试: A :30001"', 'password: "demo/pw"']:
            self.assertIn(expected, text)
        for expected in ['proxy-groups:', 'type: "select"', 'MATCH,🚀 节点选择']:
            self.assertIn(expected, text)
        for excluded in ['never-export', 'paused-pw', 'bob-only', 'forward.example', 'private-a']:
            self.assertNotIn(excluded, text)
        grants = self.request().json['grants']
        self.assertEqual(self.request('revoke', id=grants[1]['id']).status_code, 200)
        for suffix in ('', '?format=clash'):
            self.assertEqual(self.reader.get(A + fixed + suffix).status_code, 404)
        self.assertEqual(self.links(auto), links)
        self.assertNotEqual(self.issue(['hy2:h1']), fixed)
        self.panel['SERVER_IP'] = 'SERVER_IP'
        self.assertEqual(self.request('create', nodes='all').status_code, 503)
        self.assertEqual(self.reader.get(A + auto).status_code, 503)

    def test_held_tenant_or_paused_node(self):
        auto, fixed = self.issue(), self.issue(['hy2:h1'])
        for state in [dict(enabled=False), dict(exhausted=True), dict(used_down=990)]:
            self.update(**state)
            self.assertEqual(self.reader.get(A + auto).status_code, 404)
            self.assertTrue(self.request().json['reason'])
            self.assertEqual(self.request('create', nodes='all').status_code, 403)
            self.update(enabled=True, exhausted=False, used_down=20)
            self.assertEqual(len(self.links(auto)), 2)
        hy = self.read()[0]['hy2']
        hy[0]['enabled'], hy[1]['enabled'] = False, True
        self.update(hy2=hy)
        self.assertIn('paused-pw', self.links(auto)[1])
        self.assertEqual(self.reader.get(A + fixed).status_code, 404)
        self.update(enabled=False)
        self.assertTrue(self.request('revoke', id=self.request().json['grants'][0]['id']).json['ok'])
        self.update(enabled=True)
        self.assertEqual(self.reader.get(A + auto).status_code, 404)

    def test_deadline_blocks_both_formats_even_before_collection(self):
        auto = self.issue()
        self.update(expires_at=1)
        self.assertIn('到期', self.request().json['reason'])
        self.assertEqual(self.request('create', nodes='all').status_code, 403)
        for suffix in ('', '?format=clash'):
            self.assertEqual(self.reader.get(A + auto + suffix).status_code, 404)
        self.update(expires_at=0)
        self.assertEqual(len(self.links(auto)), 2)
        self.update(expires_at=1)
        self.assertTrue(self.request('revoke', id=self.request().json['grants'][0]['id']).json['ok'])
        self.update(expires_at=0)
        self.assertEqual(self.reader.get(A + auto).status_code, 404)

    def test_port_reuse_and_credential_rotation(self):
        auto, v, h = self.issue(), self.issue(['vless:21001']), self.issue(['hy2:h1'])
        self.client.post(A + '/private-a/del/vless/21001')
        self.update(vless=[dict(port=21001, uuid='replacement')])
        self.assertEqual(self.reader.get(A + v).status_code, 404)
        self.assertIn('replacement', self.links(auto)[0])
        new_v = self.issue(['vless:21001'])
        self.client.post(A + '/private-a/setsecret/hy2/h1', data={'newpass': 'changed'})
        for link in (auto, h):
            self.assertEqual(self.reader.get(A + link).status_code, 404)
        self.assertEqual(len(self.links(new_v)), 1)
        self.assertIn('changed', self.links(self.issue())[1])

    def test_format_auto_detection(self):
        path = self.issue()
        response = self.reader.get(A + path, headers={'User-Agent': 'clash-verge/v1.0'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get('Vary'), 'User-Agent')
        self.assertTrue(response.get_data(as_text=True).startswith('proxies:\n'))
        response = self.reader.get(A + path, headers={'User-Agent': 'v2rayN/7.0'})
        self.assertTrue(base64.b64decode(response.data, validate=True).decode().startswith('vless://'))
        response = self.reader.get(A + path + '?format=base64', headers={'User-Agent': 'Mihomo/1.19'})
        self.assertTrue(base64.b64decode(response.data, validate=True).decode().startswith('vless://'))
        response = self.reader.get(A + path + '?format=clash', headers={'User-Agent': 'v2rayN/7.0'})
        self.assertTrue(response.get_data(as_text=True).startswith('proxies:\n'))

    def test_subscription_userinfo_header(self):
        path = self.issue()
        for suffix in ('', '?format=clash'):
            response = self.reader.get(A + path + suffix)
            self.assertEqual(
                response.headers.get('Subscription-Userinfo'),
                'upload=10; download=20; total=1000; expire=0',
            )
        self.update(expires_at=4102444800)
        response = self.reader.get(A + path)
        self.assertEqual(
            response.headers.get('Subscription-Userinfo'),
            'upload=10; download=20; total=1000; expire=4102444800',
        )
