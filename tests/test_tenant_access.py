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
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch

import huilang_time as server_time


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://panel.example:15432'


def load_panel(path, base):
    ns = {'__name__': 'test_' + path.parent.name, '__file__': str(path)}
    with patch.dict(sys.modules), patch.object(sys, 'path', list(sys.path)), patch.object(threading.Thread, 'start'):
        sys.modules.pop('traffic_store', None)
        sys.modules.pop('billing', None)
        code = path.read_text().replace('/opt/huilang/', str(base) + '/')
        code = code.replace('/run/huilang-meter/', str(base / 'frames') + '/')
        exec(compile(code, str(path), 'exec'), ns)
    # Policy is shared by the two panels, never read or write the host policy.
    ns['billing'].CONFIG = base / 'billing.json'
    ns['app'].testing = True
    return ns


class TenantAccessTests(unittest.TestCase):
    def setUp(self):
        zone = patch.object(server_time, 'zone', return_value=server_time.ZoneInfo('Asia/Shanghai'))
        self.zone = zone.start()
        self.addCleanup(zone.stop)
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
        self.main.update(CONFIG_PATH=str(base / 'config.json'), _auth=lambda: ('admin', 'hash', ''),
                         _limit_on=lambda: True, _xray_running=lambda: True, _xray_version=lambda: '',
                         load_disabled=lambda: [], load_disabled_inbounds=lambda: [],
                         load_hy2_nodes=lambda: [],
                         get_users=lambda: {'users': []},
                         traffic_store=Mock(read_totals=lambda: {}, read_nodes=lambda: {}, user_key=lambda name: name),
                         _alloc_panel_port=lambda tenants, base: 41001 + len(tenants))
        self.ipfile = base / 'main/server_ip'
        self.ipfile.write_text('203.0.113.17')
        self.client = self.main['app'].test_client()
        self.tenant = self.limit['app'].test_client()
        with self.client.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time(), auth_tag=self.main['_auth_tag'](*self.main['_auth']()))
        self.replies = []

    def post(self, action, name='demo', fail=False, allowed=(), **fields):
        with patch.object(socket, 'socket') as factory:
            stream = factory.return_value.__enter__.return_value
            stream.makefile.return_value = io.BytesIO(b'{"ok":false,"err":"offline"}\n' if fail else b'{"ok":true}\n')
            response = self.client.post(self.main['PANEL_PREFIX'] + '/admin/' + action, base_url=ORIGIN,
                                        headers={'X-HuiLang-Admin': '1'},
                                        data={'name': name, 'quota_gb': '10', 'allowed_protocols': list(allowed), **fields})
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

    def test_calendar_term_expiry_quota_only_edit_and_renewal(self):
        billing = self.main['billing']
        clock = Mock()
        clock.time.return_value = server_time.wall(datetime(2028, 1, 31, 23, 15, 42))
        billing.time = self.limit['billing'].time = clock
        created = self.post('add', allowed=['vless'], validity='1m')
        self.assertIn('2028-02-29 23:15:42', created['html'])
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        end = t['expires_at']
        self.assertEqual(end, clock.time.return_value + 29 * 86400)
        key = 'setquota/' + t['id']
        home = login[:-len('login')]
        clock.time.return_value = end - 1
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        view = self.tenant.get(home + 'traffic').json
        self.assertFalse(view['blocked'])
        self.assertEqual(view['expiry_note'], '到期时间：2028-02-29 23:15:42（Asia/Shanghai）')
        clock.time.return_value = end
        self.assertIn('租户已到期', self.tenant.get(home).get_data(as_text=True))
        self.assertEqual(self.tenant.post(home + 'add/vless', headers={'X-Limit-Panel': '1'}).status_code, 403)
        self.assertEqual(self.tenant.post(home + 'toggle/vless/21001').status_code, 403)
        for params in [dict(quota_gb=11), dict(quota_gb=15, validity='keep')]:
            self.assertTrue(self.admin(key, data=params).json['ok'])
            held, = self.limit['load_tenants']()
            self.assertEqual(held['expires_at'], end)
            self.assertFalse(held['enabled'])
            self.assertFalse(held['exhausted'])
            self.assertTrue(held['expired'])
        self.assertTrue(self.admin('reset/' + t['id']).json['ok'])
        row = self.admin('usage', json=dict(scope='tenants')).json['rows'][t['id']]
        self.assertEqual((row['status'], row['pct'], row['expired']), ('已到期', 0, True))
        self.assertTrue(self.tenant.get(home + 'traffic').json['blocked'])
        clock.time.return_value += 86400
        for mode, expected in [('1m', '2028-04-01 23:15:42'), ('3m', '2028-07-01 23:15:42'),
                               ('6m', '2029-01-01 23:15:42'), ('12m', '2030-01-01 23:15:42'),
                               ('custom', '2028-11-04 10:30:00'), ('unlimited', '不限时')]:
            data = dict(quota_gb=15, validity=mode, until='2028-11-04T10:30')
            self.assertTrue(self.admin(key, data=data).json['ok'])
            view = self.tenant.get(home + 'traffic').json
            self.assertEqual(view['expiry'], expected)
            self.assertFalse(view['blocked'])

    def test_live_zone_change_updates_both_panels_without_mutating_the_ledger(self):
        timer = Mock()
        self.main['billing'].time = self.limit['billing'].time = timer
        timer.time.return_value = server_time.wall(datetime(2028, 2, 1, 0, 15))
        created = self.post('add', validity='3m', expected_zone='Asia/Shanghai')
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t['used_up'] = 19
        self.limit['save_tenants']([t])
        self.zone.return_value = server_time.ZoneInfo('UTC')
        admin = self.admin('usage', json=dict(scope='tenants')).json
        row = admin['rows'][t['id']]
        tenant = self.tenant.get(login[:-5] + 'traffic').json
        self.assertEqual((admin['zone'], tenant['zone']), ('UTC', 'UTC'))
        self.assertEqual(tenant['expiry_note'], '到期时间：2028-04-30 16:15:00（UTC）')
        self.assertEqual(row['renewal_dates']['1m'], '2028-05-30 16:15:00')
        for view in (row, tenant):
            self.assertEqual((view['expiry'], view['next_reset']),
                             ('2028-04-30 16:15:00', '2028-02-29 16:15:00'))
        stale = dict(name='stale', quota_gb=10, validity='custom', until='2028-10-31T18:15',
                     expected_zone='Asia/Shanghai', revision=row['revision'])
        for action in ('add', 'setquota/' + t['id']):
            self.assertFalse(self.admin(action, data=stale).json['ok'])
        self.assertEqual(self.limit['load_tenants'](), [t])

    def test_only_admin_sees_transfer_breakdown_by_default_before_and_after_reset(self):
        created = self.post('add', quota_gb=100)
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t.update(used_up=13 * 1024**2 // 2, used_down=13 * 1024**3 // 10)
        self.limit['save_tenants']([t])
        for expected in [('6.5MB', '1.3GB'), ('0.0B', '0.0B')]:
            admin = self.admin('usage', json={'scope': 'tenants'}).json['rows'][t['id']]
            tenant = self.tenant.get(login[:-5] + 'traffic').json
            self.assertEqual((admin['up_h'], admin['down_h']), expected)
            self.assertEqual(admin['used_h'], tenant['used_h'])
            self.assertFalse({'up_h', 'down_h'} & tenant.keys())
            html = self.tenant.get(login[:-5]).get_data(as_text=True)
            self.assertRegex(html, r'id="q-totals"[^>]* hidden>')
            for direction in ('up', 'down'):
                self.assertIn(f'id="q-{direction}"></strong>', html)
            if expected[0] != '0.0B':
                self.assertTrue(self.admin('reset/' + t['id']).json['ok'])

    def test_global_transfer_toggle_uses_each_tenant_ledger_and_follows_reset(self):
        created = self.post('add', quota_gb=100)
        self.assertNotRegex(created['html'], r'id="show-tenant-totals"[^>]* checked')
        self.post('add', name='second', quota_gb=100)
        a, b = self.limit['load_tenants']()
        a.update(used_up=13, used_down=29, retired_up=13, retired_down=29)
        b.update(used_up=600, used_down=110)
        self.limit['save_tenants']([a, b])
        def login(t):
            home = f"https://203.0.113.17:{t['panel_port']}/{t['path']}/"
            client = self.limit['app'].test_client()
            self.assertEqual(client.post(home + 'login', data=dict(username=t['user'], password=t['pass'])).status_code, 302)
            return client, home
        first, home = login(a)
        second, other = login(b)
        def switch(value):
            reply = self.admin('billing', data=dict(interval=9, sample_interval=2, show_tenant_totals=value)).json
            self.assertTrue(reply['ok'])
            checked = re.search(r'id="show-tenant-totals"[^>]* checked', reply['html'])
            self.assertEqual(bool(checked), value == '1')
            self.assertEqual(self.limit['billing'].settings(), dict(interval=9, sample_interval=2, show_tenant_totals=value == '1'))

        switch('1')
        self.assertEqual(self.limit['load_tenants'](), [a, b])
        for client, url, up, down in [(first, home, '13.0B', '29.0B'), (second, other, '600.0B', '110.0B')]:
            html = client.get(url).get_data(as_text=True)
            self.assertNotRegex(html, r'id="q-totals"[^>]* hidden>')
            self.assertIn(f'id="q-up">{up}</strong>', html)
            self.assertIn(f'id="q-down">{down}</strong>', html)
            response = client.get(url + 'traffic')
            self.assertIn('no-store', response.headers['Cache-Control'])
            self.assertEqual((response.json['up_h'], response.json['down_h']), (up, down))
        self.assertEqual(first.get(other + 'traffic').status_code, 403)
        self.assertFalse({'up_h', 'down_h'} & first.get(other + 'traffic').json.keys())
        switch('0')
        self.assertEqual(self.limit['load_tenants'](), [a, b])
        for client, url in [(first, home), (second, other)]:
            view = client.get(url + 'traffic?show_tenant_totals=1').json
            self.assertFalse({'up_h', 'down_h', 'used_up', 'used_down'} & view.keys())
            self.assertRegex(client.get(url).get_data(as_text=True), r'id="q-totals"[^>]* hidden>')
        a['used_up'] += 7
        self.limit['save_tenants']([a, b])
        self.assertEqual(first.get(home + 'traffic').json['used_h'], '49.0B')
        self.assertEqual(self.admin('usage', json={'scope':'tenants'}).json['rows'][a['id']]['up_h'], '20.0B')
        switch('1')
        self.assertEqual(first.get(home + 'traffic').json['up_h'], '20.0B')
        self.assertTrue(self.admin('reset/' + a['id']).json['ok'])
        after = first.get(home + 'traffic').json
        self.assertEqual((after['up_h'], after['down_h'], after['used_h']), ('0.0B',)*3)
        self.assertEqual(second.get(other + 'traffic').json['up_h'], '600.0B')

    def test_transfer_setting_requires_explicit_opt_in_and_preserves_legacy_saves(self):
        config = self.main['billing'].CONFIG
        for invalid in ['true', '1', 1, [], None]:
            config.write_text(json.dumps(dict(interval=8, show_tenant_totals=invalid)))
            self.assertEqual(self.limit['billing'].settings(), dict(interval=8, sample_interval=1, show_tenant_totals=False))
        config.write_text('{')
        self.assertFalse(self.limit['billing'].settings()['show_tenant_totals'])
        for invalid in ['on', 'true', '2', '', ['0', '1']]:
            self.assertEqual(self.admin('billing', data=dict(interval=5, show_tenant_totals=invalid)).status_code, 400)
            self.assertEqual(config.read_text(), '{')
        self.assertTrue(self.admin('billing', data=dict(interval=7, show_tenant_totals='1')).json['ok'])
        self.assertTrue(self.admin('billing', data=dict(interval=3)).json['ok'])
        self.assertIs(json.loads(config.read_text())['show_tenant_totals'], True)
        self.assertEqual(self.limit['billing'].settings(), dict(interval=3, sample_interval=1, show_tenant_totals=True))

    def test_monthly_quota_replaces_limit_without_adding_unused_balance(self):
        policy = self.limit['billing']
        clock = Mock()
        clock.time.return_value = server_time.wall(datetime(2028, 3, 1))
        policy.time = self.main['billing'].time = clock
        created = self.post('add', quota_gb=100, validity='1m')
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t.update(used_up=5 * policy.GIB, used_down=25 * policy.GIB)
        clock.time.return_value = t['expires_at'] + 1
        policy.reconcile(t)
        self.assertTrue(t['expired'])
        for reset, new_total, remaining in [(False, 100, 70), (False, 120, 90), (True, 100, 100)]:
            with self.subTest(reset=reset, total=new_total):
                self.limit['save_tenants']([t])
                def view():
                    return self.tenant.get(login[:-len('login')] + 'traffic').json
                self.assertTrue(view()['blocked'])
                if reset:
                    self.assertTrue(self.admin('reset/' + t['id']).json['ok'])
                    self.assertTrue(view()['blocked'])
                result = self.admin('setquota/' + t['id'], data=dict(quota_gb=new_total, validity='1m'))
                self.assertTrue(result.json['ok'])
                data = view()
                self.assertFalse(data['blocked'])
                self.assertEqual(data['quota_gb'], new_total)
                self.assertEqual(data['used_gb'], 0 if reset else 30)
                self.assertEqual(data['remaining_h'], '%d.0GB' % remaining)

    def test_prepaid_renewals_extend_and_apply_in_order_across_both_panels(self):
        policy, clock = self.limit['billing'], Mock()
        self.limit['_priv_reply'] = Mock(return_value={'ok': True})
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = server_time.wall(datetime(2028, 1, 19, 18, 30))
        created = self.post('add', quota_gb=100, validity='1m')
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t.update(used_up=10*policy.GIB, used_down=20*policy.GIB)
        self.limit['save_tenants']([t])
        key = 'setquota/' + t['id']
        first = t['expires_at']
        second = first + 29 * 86400
        def row():
            return self.admin('usage', json={'scope': 'tenants'}).json['rows'][t['id']]
        def view():
            return self.tenant.get(login[:-5] + 'traffic').json
        data = dict(quota_gb=200, validity='1m', renewal='reset', revision=row()['revision'])
        result = self.admin(key, data=data).json
        self.assertTrue(result['ok'])
        self.assertIn('下次重置：2028-02-19 18:30:00', result['html'])
        self.assertIn('下次重置：2028-02-19 18:30:00', self.tenant.get(login[:-5]).get_data(as_text=True))
        self.assertFalse(self.admin(key, data=data).json['ok'])  # double submit
        self.assertEqual(view()['expiry'], '2028-03-19 18:30:00')
        self.assertTrue(self.admin(key, data=dict(data, quota_gb=300, revision=row()['revision'])).json['ok'])
        self.assertEqual(row()['reset_count'], 2)
        self.assertEqual(row()['renewal_gb'], 300)
        clock.time.return_value = first - 1
        self.limit['_collect_once']()
        pending = view()
        self.assertNotIn('revision', pending)
        self.assertEqual(pending['expiry'], '2028-04-19 18:30:00')
        self.assertEqual(pending['reset_note'], row()['reset_note'])
        self.assertEqual((pending['quota_gb'], pending['used_gb'], pending['remaining_h']), (100, 30, '70.0GB'))
        for at, new_quota, following in [(first, 200, '2028-03-19 18:30:00'), (second, 300, '')]:
            clock.time.return_value = at
            self.limit['_collect_once']()
            admin, tenant = row(), view()
            self.assertEqual((admin['up_h'], admin['down_h']), ('0.0B', '0.0B'))
            self.assertFalse({'up_h', 'down_h'} & tenant.keys())
            for item in (admin, tenant):
                self.assertEqual((item['quota_gb'], item['used_gb'], item['next_reset']), (new_quota, 0, following))
                self.assertFalse(item['expired'])
            current, = self.limit['load_tenants']()
            current['used_down'] = 7 * policy.GIB
            self.limit['save_tenants']([current])
            self.limit['_collect_once']()
            self.assertEqual(view()['used_gb'], 7)  # same timestamp is not a second reset
        clock.time.return_value = current['expires_at']
        self.limit['_collect_once']()
        self.assertTrue(view()['blocked'])
        self.assertEqual(view()['used_gb'], 7)

    def test_immediate_renewal_replaces_prepaid_terms_and_reanchors_both_panels(self):
        policy, clock = self.limit['billing'], Mock()
        self.limit['_priv_reply'] = Mock(return_value={'ok': True})
        policy.time = self.main['billing'].time = clock

        def at(month, day, second=23):
            clock.time.return_value = server_time.wall(datetime(2028, month, day, 15, 40, second))

        at(1, 10, 11)
        created = self.post('add', quota_gb=100, validity='1m')
        self.assertIn('流量到期自动重置', created['html'])
        self.assertIn('流量立刻重置', created['html'])
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t.update(used_up=10*policy.GIB, used_down=90*policy.GIB, retired_up=10*policy.GIB)
        policy.reconcile(t)
        self.limit['save_tenants']([t])
        key = 'setquota/' + t['id']

        def row():
            return self.admin('usage', json={'scope': 'tenants'}).json['rows'][t['id']]

        def view():
            return self.tenant.get(login[:-5] + 'traffic').json

        for gb in (200, 300):
            paid = dict(quota_gb=gb, validity='1m', renewal='reset', revision=row()['revision'])
            self.assertTrue(self.admin(key, data=paid).json['ok'])
        self.assertTrue(view()['blocked'])
        self.assertEqual(row()['reset_count'], 2)
        at(1, 31)
        data = dict(quota_gb=75, validity='3m', renewal='immediate', revision=row()['revision'])
        saved = self.admin(key, data=data).json
        self.assertTrue(saved['ok'])
        self.assertIn('2028-01-31 15:40:23 至 2028-04-30 15:40:23', saved['msg'])
        self.assertFalse(self.admin(key, data=data).json['ok'])
        self.assertEqual(row()['reset_count'], 0)
        self.assertFalse(view()['blocked'])
        for item in (row(), view()):
            self.assertEqual((item['used_gb'], item['quota_gb'], item['remaining_h']), (0, 75, '75.0GB'))
            self.assertEqual(item['expiry'], '2028-04-30 15:40:23')
            self.assertEqual(item['next_reset'], '2028-02-29 15:40:23')
        current, = self.limit['load_tenants']()
        self.assertEqual((current['retired_up'], current['meter_epoch'], current['quota_day']), (0, 1, 31))
        self.assertNotIn('quota_resets', current)

        for month, day in [(2, 29), (3, 31)]:
            current, = self.limit['load_tenants']()
            current['used_down'] = 7*policy.GIB
            self.limit['save_tenants']([current])
            at(month, 10, 11)  # cancelled prepaid switch
            self.limit['_collect_once']()
            self.assertEqual((view()['used_gb'], row()['quota_gb']), (7, 75))
            at(month, day, 22)
            self.limit['_collect_once']()
            self.assertEqual(view()['used_gb'], 7)
            at(month, day)
            self.limit['_collect_once']()
            self.assertEqual((view()['used_gb'], row()['quota_gb']), (0, 75))
        self.assertEqual(view()['next_reset'], '')
        at(4, 30)
        self.limit['_collect_once']()
        self.assertTrue(view()['blocked'])

    def test_immediate_renewal_checks_revision_and_validity_before_replacing_plan(self):
        policy, clock = self.limit['billing'], Mock()
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = server_time.wall(datetime(2028, 1, 7))
        self.post('add', quota_gb=100, validity='12m')
        t, = self.limit['load_tenants']()
        t.update(used_down=30*policy.GIB)
        self.limit['save_tenants']([t])
        key = 'setquota/' + t['id']
        clock.time.return_value = server_time.wall(datetime(2028, 2, 2, 17, 28, 59))
        data = dict(quota_gb=150, validity='1m', renewal='immediate')
        self.assertFalse(self.admin(key, data=data).json['ok'])
        data['revision'] = policy.admin_usage(t, str)['revision']
        for invalid in [dict(validity='keep'), dict(validity='unlimited'), dict(revision='old'),
                        dict(next_quota_gb=200), dict(validity='custom', until='2028-01-31T18:15')]:
            self.assertFalse(self.admin(key, data={**data, **invalid}).json['ok'])
            self.assertEqual(self.limit['load_tenants'](), [t])
        self.assertTrue(self.admin(key, data=data).json['ok'])
        new, = self.limit['load_tenants']()
        view = policy.usage(new, str)
        self.assertEqual((view['expiry'], view['next_reset'], view['used_gb']), ('2028-03-02 17:28:59', '', 0))

    def test_custom_renewal_date_route_requires_date_and_reaches_tenant(self):
        policy, clock = self.limit['billing'], Mock()
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = server_time.wall(datetime(2028, 1, 7, 12, 30))
        created = self.post('add', quota_gb=100, validity='1m')
        self.assertIn('流量在指定每月重置日和时间重置', created['html'])
        self.assertIn('name="renewal_day"', created['html'])
        self.assertIn('name="renewal_time"', created['html'])
        t, = self.limit['load_tenants']()
        key = 'setquota/' + t['id']
        clock.time.return_value = server_time.wall(datetime(2028, 1, 10, 12))
        revision = policy.admin_usage(t, str)['revision']

        missing = self.admin(key, data=dict(quota_gb=200, validity='3m', renewal='date',
                                            revision=revision)).json
        self.assertFalse(missing['ok'])
        self.assertEqual(self.limit['load_tenants'](), [t])

        result = self.admin(key, data=dict(quota_gb=200, validity='3m', renewal='date',
                                           renewal_day='15', renewal_time='12:00', revision=revision)).json
        self.assertTrue(result['ok'], result)
        new, = self.limit['load_tenants']()
        self.assertEqual(policy.usage(new, str)['expiry'], '2028-05-07 12:30:00')
        self.assertEqual(new['quota_resets'][0]['at'],
                         server_time.wall(datetime.fromisoformat('2028-01-15T12:00:00')))
        self.assertEqual(new['quota_resets'][0]['day'], 15)
        self.assertEqual(new['quota_resets'][0]['time'], '12:00:00')

    def test_keep_route_adjusts_monthly_reset_day_and_time(self):
        policy, clock = self.limit['billing'], Mock()
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = server_time.wall(datetime(2028, 1, 7, 12, 30))
        created = self.post('add', quota_gb=100, validity='3m')
        self.assertIn('data-reset-day="7"', created['html'])
        self.assertIn('data-reset-time="12:30"', created['html'])
        t, = self.limit['load_tenants']()
        key = 'setquota/' + t['id']
        clock.time.return_value = server_time.wall(datetime(2028, 1, 10, 12))
        before = policy.usage(t, str)
        revision = policy.admin_usage(t, str)['revision']
        result = self.admin(key, data=dict(quota_gb=100, validity='keep', renewal='keep',
                                           renewal_day='15', renewal_time='12:00',
                                           revision=revision)).json
        self.assertTrue(result['ok'], result)
        new, = self.limit['load_tenants']()
        self.assertEqual(policy.usage(new, str)['expiry'], before['expiry'])
        self.assertEqual(policy.usage(new, str)['next_reset'], '2028-01-15 12:00:00')
        self.assertEqual(policy.usage(new, str)['used_gb'], before['used_gb'])

    def test_edit_next_quota_after_renewal_updates_both_panels_without_buying_another_term(self):
        policy, clock = self.limit['billing'], Mock()
        self.limit['_priv_reply'] = Mock(return_value={'ok': True})
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = server_time.wall(datetime(2028, 1, 19, 18, 30))
        created = self.post('add', quota_gb=100, validity='1m')
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t['used_down'] = 30 * policy.GIB
        self.limit['save_tenants']([t])
        key = 'setquota/' + t['id']

        def row():
            return self.admin('usage', json={'scope': 'tenants'}).json['rows'][t['id']]

        def view():
            return self.tenant.get(login[:-5] + 'traffic').json

        self.assertIsNone(view()['next_quota_gb'])
        self.assertTrue(self.admin(key, data=dict(quota_gb=200, validity='1m', renewal='reset',
                                                  revision=row()['revision'])).json['ok'])
        self.assertEqual(view()['next_quota_gb'], 200)
        self.assertIn('重置后流量：200 GB', self.tenant.get(login[:-5]).get_data(as_text=True))
        for gb in (90.5, 200):
            edit = dict(quota_gb=100, next_quota_gb=gb, validity='keep', revision=row()['revision'])
            saved = self.admin(key, data=edit).json
            self.assertTrue(saved['ok'])
            self.assertIn('data-next-quota-gb="%s"' % gb, saved['html'])
            self.assertFalse(self.admin(key, data=edit).json['ok'])
            for item in (row(), view()):
                self.assertEqual((item['quota_gb'], item['used_gb'], item['remaining_h']), (100, 30, '70.0GB'))
                self.assertEqual(item['next_reset'], '2028-02-19 18:30:00')
                self.assertEqual(item['next_quota_gb'], gb)
                self.assertEqual(item['expiry'], '2028-03-19 18:30:00')
                self.assertIn('重置后流量：%s GB' % gb, item['reset_note'])
        clock.time.return_value = t['expires_at']
        self.limit['_collect_once']()
        after = view()
        self.assertEqual((after['quota_gb'], after['used_gb'], after['remaining_h']), (200, 0, '200.0GB'))
        self.assertIsNone(after['next_quota_gb'])
        self.assertNotIn('重置后流量：', self.tenant.get(login[:-5]).get_data(as_text=True).split('<script>')[0])

    def test_invalid_next_quota_edits_cannot_change_the_current_period(self):
        policy, clock = self.limit['billing'], Mock()
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = 1800000000
        self.post('add', quota_gb=100, validity='3m')
        t, = self.limit['load_tenants']()
        key = 'setquota/' + t['id']
        data = dict(quota_gb=120, next_quota_gb=200, validity='keep', revision=policy.admin_usage(t, str)['revision'])
        for invalid in [dict(next_quota_gb=x) for x in ('', '0', '-100', 'NaN', '0.001', '1e90')] + [
                dict(validity='1m'), dict(validity='unlimited'), dict(revision='')]:
            self.assertFalse(self.admin(key, data={**data, **invalid}).json['ok'])
            self.assertEqual(self.limit['load_tenants'](), [t])
        clock.time.return_value = t['quota_next']
        self.assertFalse(self.admin(key, data=data).json['ok'])
        self.assertEqual(self.limit['load_tenants'](), [t])

    def test_quarter_then_prepaid_year_switches_only_at_original_deadline(self):
        policy, clock = self.limit['billing'], Mock()
        self.limit['_priv_reply'] = Mock(return_value={'ok': True})
        policy.time = self.main['billing'].time = clock

        def at(year, month, day):
            clock.time.return_value = server_time.wall(datetime(year, month, day, 18, 30, 7))

        at(2028, 1, 31)
        created = self.post('add', quota_gb=100, validity='3m')
        self.assertIn('下次重置：2028-02-29 18:30:07', created['html'])
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        self.tenant.post(login, data=dict(username=t['user'], password=t['pass']))
        t['used_down'] = 30 * policy.GIB
        self.limit['save_tenants']([t])
        key = 'setquota/' + t['id']

        def row():
            return self.admin('usage', json={'scope': 'tenants'}).json['rows'][t['id']]

        self.assertEqual(row()['expiry'], '2028-04-30 18:30:07')
        self.assertEqual(row()['renewal_day'], 31)
        paid = dict(quota_gb=150, validity='12m', renewal='reset', revision=row()['revision'])
        self.assertTrue(self.admin(key, data=paid).json['ok'])
        revision = row()['revision']
        for month, day, gb, used, following in [
                (1, 31, 100, 30, '02-29'), (2, 29, 100, 0, '03-31'),
                (3, 31, 100, 0, '04-30'), (4, 30, 150, 0, '05-31'), (5, 31, 150, 0, '06-30')]:
            at(2028, month, day)
            self.limit['_collect_once']()
            admin = row()
            view = self.tenant.get(login[:-5] + 'traffic').json
            self.assertEqual(admin['reset_note'], view['reset_note'])
            self.assertIn('GB/月', view['reset_note'])
            for item in (admin, view):
                self.assertEqual(item['expiry'], '2029-04-30 18:30:07')
                self.assertEqual(item['next_reset'], '2028-' + following + ' 18:30:07')
                self.assertEqual((item['quota_gb'], item['used_gb']), (gb, used))
            if month == 2:
                stale = dict(quota_gb=99, validity='keep', revision=revision)
                self.assertFalse(self.admin(key, data=stale).json['ok'])
            current, = self.limit['load_tenants']()
            self.assertEqual(current.get('meter_epoch', 0), month - 1)
            current['used_down'] = 7 * policy.GIB
            self.limit['save_tenants']([current])

    def test_expired_renewal_reset_or_keep_and_stale_dialog(self):
        policy, clock = self.limit['billing'], Mock()
        policy.time = self.main['billing'].time = clock
        clock.time.return_value = 1000
        self.post('add', quota_gb=100, validity='1m')
        t, = self.limit['load_tenants']()
        t.update(used_up=100 * policy.GIB, retired_up=100 * policy.GIB)
        before = policy.admin_usage(t, str)['revision']
        clock.time.return_value = t['expires_at']
        policy.reconcile(t)
        key = 'setquota/' + t['id']
        self.limit['save_tenants']([t])
        for bad in [dict(renewal='unknown'), dict(renewal='reset', validity='keep'),
                    dict(renewal='reset', validity='unlimited'), dict(renewal='reset', revision=before)]:
            self.assertFalse(self.admin(key, data={'quota_gb': 100, 'validity': '1m', **bad}).json['ok'])
            self.assertEqual(self.limit['load_tenants'](), [t])
        for choice in ('keep', 'reset'):
            self.limit['save_tenants']([t])
            self.assertTrue(self.admin(key, data=dict(quota_gb=100, validity='1m', renewal=choice)).json['ok'])
            new, = self.limit['load_tenants']()
            self.assertFalse(policy.expired(new))
            self.assertNotIn('quota_resets', new)
            self.assertEqual(new['enabled'], choice == 'reset')
            self.assertEqual(new['retired_up'], 0 if choice == 'reset' else 100*policy.GIB)
            self.assertEqual(policy.used_bytes(new), new['retired_up'])

    def test_pending_resets_survive_quota_edit_and_manual_reset_but_not_shorter_deadline(self):
        policy = self.main['billing']
        self.post('add', validity='custom', until='2090-01-31T09:00')
        t, = self.limit['load_tenants']()
        key = 'setquota/' + t['id']
        def edit(gb, mode, renewal='keep', until=''):
            return self.admin(key, data=dict(quota_gb=gb, validity=mode, renewal=renewal, until=until)).json['ok']
        self.assertFalse(edit(100, 'custom', 'reset', '2090-01-30T09:00'))
        self.assertTrue(edit(100, '1m', 'reset'))
        self.assertTrue(edit(150, 'custom', 'reset', '2090-03-31T09:00'))
        self.assertTrue(edit(20, 'keep'))
        self.assertTrue(self.admin('reset/' + t['id']).json['ok'])
        a, = self.limit['load_tenants']()
        self.assertEqual(a['quota_bytes'], 20*policy.GIB)
        self.assertEqual(len(a['quota_resets']), 2)
        self.assertEqual(policy.admin_usage(a, str)['last_reset'], '2090-02-28 09:00:00')
        self.assertTrue(edit(20, 'custom', until='2090-02-28T09:00'))
        a, = self.limit['load_tenants']()
        self.assertEqual(len(a['quota_resets']), 1)
        self.assertTrue(edit(20, 'unlimited'))
        a, = self.limit['load_tenants']()
        self.assertNotIn('quota_resets', a)

    def test_bad_terms_do_not_create_or_change_tenant(self):
        fields = [dict(validity='0m'), dict(validity='forever'), dict(validity='custom'),
                  dict(validity='custom', until='2030-02-30T00:00'),
                  dict(validity='custom', until='2000-01-01T00:00')]
        for bad in fields + [dict(validity='keep')]:
            self.assertEqual(self.admin('add', data=dict(name='bad', quota_gb=10, **bad)).status_code, 400)
        self.assertEqual(self.limit['load_tenants'](), [])
        self.post('add', validity='custom', until='2099-08-08T13:30')
        before, = self.limit['load_tenants']()
        for bad in fields:
            result = self.admin('setquota/' + before['id'], data=dict(quota_gb=90, **bad))
            self.assertEqual(result.status_code, 400)
        self.assertEqual(self.limit['load_tenants'](), [before])

    def test_renewal_keeps_consumption_and_cannot_release_quota_hold(self):
        self.post('add')
        t, = self.limit['load_tenants']()
        self.assertEqual(t['expires_at'], 0)
        t.update(used_down=t['quota_bytes'], expires_at=1)
        self.limit['billing'].reconcile(t)
        self.limit['save_tenants']([t])
        key = 'setquota/' + t['id']
        for mode in ['1m', 'unlimited']:
            self.assertTrue(self.admin(key, data=dict(quota_gb=10, validity=mode)).json['ok'])
            held, = self.limit['load_tenants']()
            self.assertEqual(held['used_down'], t['quota_bytes'])
            self.assertTrue(held['exhausted'])
            self.assertFalse(held.get('expired'))
            self.assertFalse(held['enabled'])
        self.assertTrue(self.admin(key, data=dict(quota_gb=11)).json['ok'])
        self.assertTrue(self.limit['load_tenants']()[0]['enabled'])

    def test_interval_live_rows_and_ignored_legacy_rates(self):
        settings = self.main['billing'].settings
        self.assertEqual(settings(), dict(interval=5, sample_interval=1, show_tenant_totals=False))
        self.main['billing'].CONFIG.write_text('{"interval":7,"factor":2,"tenant_factor":2}')
        self.assertEqual(settings(), dict(interval=7, sample_interval=1, show_tenant_totals=False))
        html = self.post('add')['html']
        for field in ('billing_factor', 'tenant_factor', '双向估算', '计费方式', '倍率'):
            self.assertNotIn(field, html)
        for value in ['0', '31', '1.5', 'NaN']:
            self.assertEqual(self.admin('billing', data=dict(factor=2, tenant_factor=1, interval=value)).status_code, 400)
            self.assertEqual(self.admin('billing', data=dict(sample_interval=value, interval=5)).status_code, 400)
        self.assertEqual(self.admin('billing', data=dict(sample_interval=6, interval=5)).status_code, 400)
        self.assertEqual(settings(), dict(interval=7, sample_interval=1, show_tenant_totals=False))
        self.assertTrue(self.admin('billing', data=dict(sample_interval=2, interval=5)).json['ok'])
        self.assertEqual(self.limit['billing'].settings(), dict(interval=5, sample_interval=2, show_tenant_totals=False))
        self.assertTrue(self.admin('billing', data=dict(factor=2, tenant_factor=1, interval=3)).json['ok'])
        self.assertEqual(self.limit['billing'].interval(), 3)
        self.post('add', name='next')
        a, b = self.limit['load_tenants']()
        self.assertEqual(settings(), dict(interval=3, sample_interval=1, show_tenant_totals=False))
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
        ranked = self.admin('usage', json=dict(scope='users', include_bytes=True)).json['rows']['demo']
        self.assertEqual(ranked, dict(row, total_bytes=20))

    def test_exact_quota_blocks_login_actions_but_allows_dashboard_and_admin_recovery(self):
        created = self.post('add', allowed=['vless'])
        login = re.search(r'data-addr="([^"]+)"', created['html']).group(1)
        t, = self.limit['load_tenants']()
        home = login[:-len('login')]
        gib = self.main['billing'].GIB
        t.update(used_up=2*gib, used_down=6*gib, retired_up=gib, retired_down=4*gib,
                 billed_bytes=16*gib, billing_factor=2,
                 vless=[dict(port=21001, uuid='demo', used_up=gib, used_down=2*gib,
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
        self.assertEqual(self.tenant.post(home+'toggle/vless/21001').status_code,403)
        self.assertEqual(self.tenant.post(home+'add/vless', headers={'X-Limit-Panel':'1'}).status_code,403)
        self.assertTrue(self.admin(quota, data=dict(quota_gb='8.1')).json['ok'])
        self.assertFalse(self.tenant.get(home+'traffic').json['blocked'])
        self.admin(quota, data=dict(quota_gb=7))
        self.assertTrue(self.admin('reset/'+t['id']).json['ok'])
        t, = self.limit['load_tenants']()
        self.assertEqual((t['enabled'],t['exhausted'],t['used_up'],t['used_down']), (True,False,0,0))
        self.assertEqual((t['retired_up'], t['retired_down']), (0,0))
        rule, = t['vless']
        self.assertEqual((rule['enabled'],rule['used_up'],rule['used_down'],rule['last_up']), (False,0,0,7))

    def test_admin_reset_before_first_tenant_sync_does_not_restore_legacy_usage(self):
        self.post('add')
        t, = self.limit['load_tenants']()
        old = dict(id='old', listen_port=22001, used_up=50, used_down=100)
        t.update(allowed_protocols=['vless','fwd'], used_up=60, used_down=120,
                 retired_up=10, retired_down=20, fwd=[old])
        self.limit['save_tenants']([t])
        loaded, = self.main['_limit_load']()
        self.assertEqual(loaded['allowed_protocols'], ['vless'])
        self.assertEqual((loaded['retired_up'], loaded['retired_down']), (60, 120))
        self.assertTrue(self.admin('reset/' + t['id']).json['ok'])
        for load in (self.main['_limit_load'], self.limit['load_tenants']):
            row, = load()
            self.assertNotIn('fwd', row)
            self.assertEqual(row['retired_fwd'], [old])
            self.assertEqual((row['retired_up'], row['retired_down'], row['used_up'], row['used_down']), (0,0,0,0))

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
        self.record.assert_not_called()
        self.tenant.post(addr,headers=headers,data={'username':'private','password':'private'})
        self.tenant.get(addr.replace('41001','41002'))
        self.assertEqual(self.tenant.post('/logs/access').status_code,404)
        self.record.assert_called_once_with('tenant','127.0.0.1','login_fail','41001')
        self.assertNotIn('private', str(self.record.call_args_list))

    def test_delayed_sync_retries_before_unrelated_service_failure(self):
        with self.assertLogs(self.main['app'].logger, 'ERROR'):
            response = self.post('add', fail=True)
        self.assertIn('已保存', response['warning'])
        self.assertEqual(len(self.limit['load_tenants']()), 1)
        tenants = self.limit['load_tenants']()
        tenants[0]['vless'] = [dict(port=21001, uuid='demo')]
        self.limit['_active'] = lambda unit: False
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

    def test_node_stats_switch_is_per_tenant_and_defaults_off(self):
        first = self.post('add', name='first')
        self.assertNotRegex(first['html'], r'data-id="[^"]+"[^>]* checked')
        self.post('add', name='second')
        a, b = self.limit['load_tenants']()
        self.assertFalse(a['show_node_stats'])
        self.assertFalse(b['show_node_stats'])
        self.assertFalse(self.main['_limit_view']()[0]['show_node_stats'])
        reply = self.admin('node_stats/' + a['id'], data={'show_node_stats': '1'}).json
        self.assertTrue(reply['ok'])
        a, b = self.limit['load_tenants']()
        self.assertTrue(a['show_node_stats'])
        self.assertFalse(b['show_node_stats'])
        self.assertRegex(reply['html'], rf'data-id="{a["id"]}"[^>]* checked')
        self.assertNotRegex(reply['html'], rf'data-id="{b["id"]}"[^>]* checked')
        self.assertTrue(self.admin('node_stats/' + a['id'], data={'show_node_stats': '0'}).json['ok'])
        self.assertFalse(self.limit['load_tenants']()[0]['show_node_stats'])
        for bad in ('', 'yes', ['1', '1']):
            result = self.admin('node_stats/' + a['id'], data={'show_node_stats': bad})
            self.assertEqual(result.status_code, 400)

    def test_admin_grants_are_live_for_signed_in_tenant(self):
        data = self.post('add', name="A's group", allowed=['vless', 'vless'])
        tenant = self.limit['load_tenants']()[0]
        self.assertEqual(tenant['allowed_protocols'], ['vless'])
        login = re.search(r'data-addr="([^"]+)"', data['html']).group(1)
        page = self.tenant.post(login, data=dict(username=tenant['user'], password=tenant['pass']),
                                follow_redirects=True).get_data(as_text=True)
        self.assertIn('id="addVlessModal"', page)
        self.assertNotIn('id="addFwdModal"', page)
        self.assertNotIn('id="addHy2Modal"', page)
        endpoint = self.main['PANEL_PREFIX'] + '/admin/protocols/' + tenant['id']

        def change(protocols):
            return self.client.post(endpoint, base_url=ORIGIN, headers={'X-HuiLang-Admin':'1'},
                                    data={'allowed_protocols': protocols, 'name': 'ignored'})

        self.assertEqual(change(['vless', 'unknown']).status_code, 400)
        self.assertEqual(change(['fwd']).status_code, 400)
        self.assertEqual(self.limit['load_tenants']()[0], tenant)
        self.assertTrue(change(['hy2']).json['ok'])
        home = login[:-len('login')]
        self.assertEqual(self.tenant.post(home+'add/vless', data={'port':21001},
                                          headers={'X-Limit-Panel':'1'}).status_code, 403)
        self.assertIn('id="addHy2Modal"', self.tenant.get(home).get_data(as_text=True))
        self.assertTrue(change([]).json['ok'])
        self.assertEqual(self.limit['load_tenants']()[0], dict(tenant, allowed_protocols=[]))
        self.assertEqual(self.main['_tenant_protocols']({}), ['vless','hy2'])
        self.assertEqual(self.main['_tenant_protocols']({'allowed_protocols': None}), [])


if __name__ == '__main__':
    unittest.main()
