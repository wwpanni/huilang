"""Exercise the node lifecycle using only temporary files and simulated services."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

import node_firewall as fw
if __package__:
    from .test_tenant_access import ORIGIN, ROOT, load_panel
else:
    from test_tenant_access import ORIGIN, ROOT, load_panel


class FirewallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.tracker = self.base / 'ports.json'
        self.mock(fw, '_LOCK', str(self.base / 'node.lock'))
        self.mock(fw.shutil, 'which', Mock(return_value='ufw'))
        self.run = Mock(return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.mock(subprocess, 'run', self.run)
        self.ufw = Mock()
        self.mock(fw, '_ufw', self.ufw)

    def mock(self, obj, key, value):
        p = patch.object(obj, key, value)
        p.start()
        self.addCleanup(p.stop)

    def test_only_active_owner_with_wildcard_listener_can_open_port(self):
        self.run.side_effect = [Mock(stdout='Id=xray.service\nActiveState=active\nMainPID=401\n\n'
                                           'Id=huilang-hysteria@one.service\nActiveState=failed\nMainPID=402\n'),
                                Mock(stdout='tcp LISTEN 0 20 *:443 *:* users:(("xray",pid=401,fd=3))\n'
                                            'tcp LISTEN 0 20 127.0.0.1:10085 *:* users:(("xray",pid=401,fd=4))\n'
                                            'tcp LISTEN 0 20 *:21234 *:* users:(("other",pid=404,fd=5))\n'
                                            'udp UNCONN 0 0 [::]:443 *:* users:(("hy2",pid=402,fd=6))\n')]
        self.assertEqual(fw._listeners(False), {(443,'tcp'): 'xray.service'})

    def test_main_reservations_include_paused_and_unbound(self):
        (self.base/'config.json').write_text('{"inbounds":[{"protocol":"vless","port":21111}]}')
        (self.base/'disabled_inbounds.json').write_text('[{"protocol":"vless","port":21112}]')
        (self.base/'hy2_nodes.json').write_text('[{"port":30002,"users":[]}]')
        self.assertEqual(fw.main_ports('tcp', self.base), {21111, 21112})
        self.assertEqual(fw.main_ports('udp', self.base), {30002})

    def test_tenant_label_verified_on_realistic_numbered_output(self):
        desired = {}
        fw.add_node(desired, 'vless', dict(port=21000, remark='节点甲', ui_creator='小张'), tenant=True)
        label = 'HL VLESS-REALITY 节点甲 · 租户:小张'
        self.assertEqual(desired, {(21000, 'tcp'): label})
        start = 'Status: active\n[ 1] 22/tcp   LIMIT IN   Anywhere\n'
        result = start + ('[ 2] 21000/tcp      ALLOW IN    Anywhere       # %s\n'
                          '[ 3] 21000/tcp (v6) ALLOW IN    Anywhere (v6)  # %s\n') % (label, label)
        self.ufw.side_effect = [start, 'Rule added', result, result, '', '']
        fw.change('allow', 21000, 'tcp', label, tenant=True)
        fw.change('delete', 21000, 'tcp', label, tenant=True)
        self.assertEqual(self.ufw.call_args_list, [call('status', 'numbered'),
                         call('allow', '21000/tcp', 'comment', label), call('status', 'numbered'),
                         call('status', 'numbered'), call('--force', 'delete', '3'), call('--force', 'delete', '2')])

    def test_edited_rule_not_removed_or_overwritten(self):
        label = 'HL Hysteria2 东京 · 管理员:jack'
        self.ufw.return_value = ('Status: active\n[ 1] 443/udp ALLOW IN Anywhere # 部署保留\n'
                                 '[ 2] 443/udp (v6) ALLOW IN Anywhere (v6) # %s\n' % label)
        with self.assertRaises(fw.RuleConflict):
            fw.change('allow', 443, 'udp', label)
        fw.change('delete', 443, 'udp', label)
        self.assertEqual(self.ufw.call_args_list, [call('status', 'numbered')] * 2 + [call('--force', 'delete', '2')])

    def test_paused_tenant_only_withdraws_unchanged_tracked_nodes(self):
        label = 'HL VLESS-REALITY 节点 · 租户:甲'
        self.tracker.write_text(json.dumps([[p, 'tcp', label] for p in (21001, 21002, 21003, 22)]))
        original = self.tracker.read_bytes()
        rules = [dict(to=f'{p}/tcp', direction='IN', action='ALLOW', **{'from':'Anywhere'},
                      comment=label if p != 21002 else '手动备注') for p in (21001, 21002, 21003, 21004, 22)]
        with patch.object(fw, 'change') as change:
            fw.withdraw_paused(self.tracker, rules, {(21003, 'tcp')})
            change.assert_called_once_with('delete', 21001, 'tcp', label, tenant=True)
        self.assertEqual(self.tracker.read_bytes(), original)

    def test_preexisting_scoped_rules_never_become_public(self):
        for spec in ['12222', '12222/tcp', '12000:12300/tcp', '127.0.0.1 22,12222/tcp on eth0']:
            self.ufw.return_value = 'Status: active\n[ 1] %s ALLOW IN 192.0.2.1 # private\n' % spec
            with self.assertRaises(fw.RuleConflict):
                fw.change('allow', 12222, 'tcp', 'HL VLESS-REALITY 一 · 管理员:alex')
        self.assertNotIn('allow', [x.args[0] for x in self.ufw.call_args_list])
        self.assertFalse(fw.covers_port('12222/udp', 12222, 'tcp'))
        self.assertFalse(fw.covers_port('22/tcp on eth0', 2, 'tcp'))

    def test_tenant_scope_and_untrusted_text(self):
        desired = {}
        fw.add_node(desired, 'hy2', dict(port=30001, name='东\n京#<a>"' + '甲'*100,
                                         ui_creator='模 拟\r用户:'+'乙'*100), tenant=True)
        label = desired[30001, 'udp']
        self.assertLessEqual(len(label), 60)
        self.assertNotRegex(label, '[<>"#\n\r]')
        for action, port, proto, text in [('delete', 22, 'tcp', label), ('allow', 30001, 'tcp', label),
                ('allow', 21000, 'tcp', label), ('allow', 22000, 'udp', label), ('allow', 30001, 'udp', label.replace('租户:', '管理员:')),
                ('allow', 30001, 'udp', label + '\n'), ('insert', 30001, 'udp', label)]:
            with self.assertRaises(ValueError):
                fw.change(action, port, proto, text, tenant=True)
        self.ufw.assert_not_called()

    def test_legacy_rules_are_preserved_and_partial_changes_are_tracked(self):
        self.tracker.write_text('[[443,"tcp"],[443,"udp"]]')
        desired = {}
        fw.add_node(desired, 'vless', dict(port=443))
        for port in (21010, 21011):
            fw.add_node(desired, 'vless', dict(port=port, name='测试', ui_creator='小李'), tenant=True)
        apply = Mock(side_effect=[None, RuntimeError('error')])
        with self.assertRaises(RuntimeError):
            fw.reconcile(self.tracker, desired, apply)
        label = 'HL VLESS-REALITY 测试 · 租户:小李'
        self.assertEqual(apply.call_args_list, [call('allow', p, 'tcp', label) for p in (21010, 21011)])
        rollback = Mock()
        fw.reconcile(self.tracker, {}, rollback)
        rollback.assert_called_once_with('delete', 21010, 'tcp', label)
        self.assertEqual(json.loads(self.tracker.read_text()), [])

    def test_retired_tenant_ports_are_delete_only_and_scoped(self):
        label = 'HL 端口转发 测试 · 租户:小李'
        with self.assertRaises(ValueError):
            fw.add_node({}, 'fwd', dict(listen_port=22010), tenant=True)
        for action, port in [('allow', 22010), ('delete', 22), ('delete', 21001)]:
            with self.assertRaises(ValueError):
                fw.change(action, port, 'tcp', label, tenant=True)
        self.ufw.assert_not_called()
        self.ufw.return_value = ('Status: active\n[ 1] 22010/tcp ALLOW IN Anywhere # 手动设置\n'
                                 '[ 2] 22010/tcp ALLOW IN Anywhere # %s\n' % label)
        fw.change('delete', 22010, 'tcp', label, tenant=True)
        self.assertEqual(self.ufw.call_args_list, [call('status','numbered'), call('--force','delete','2')])

    def test_upgrade_withdraws_only_tracked_admin_forwards(self):
        label = 'HL 端口转发 测试 · 管理员:小李'
        keep = [[443, 'tcp', 'HL VLESS-REALITY 测试 · 管理员:小李'], [1234, 'udp', None]]
        self.tracker.write_text(json.dumps(keep + [[22010, proto, label] for proto in ('tcp', 'udp')]))
        with patch.object(fw, 'change') as change:
            fw.retire_forwards(self.tracker)
            fw.retire_forwards(self.tracker)
            self.assertEqual(change.call_args_list, [call('delete', 22010, proto, label) for proto in ('tcp', 'udp')])
        self.assertEqual(json.loads(self.tracker.read_text()), keep)

    def test_unrelated_conflict_does_not_block_new_rules_or_repeat_them(self):
        apply = Mock(side_effect=[fw.RuleConflict('private'), None])
        with self.assertRaises(fw.RuleConflict):
            fw.reconcile(self.tracker, {(443,'tcp'): 'old', (12345,'tcp'): 'new'}, apply)
        fw.reconcile(self.tracker, {(12345,'tcp'): 'new'}, apply)
        self.assertEqual(json.loads(self.tracker.read_text()), [[12345,'tcp','new']])
        self.assertEqual(apply.call_count, 2)


class AdminInstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / 'main').mkdir()
        (root / 'limit/data').mkdir(parents=True)
        (root / 'limit/panel_port').write_text('59310')
        self.tenants = root / 'limit/data/tenants.json'
        self.tenants.write_text('{"tenants":[]}')
        self.rules = {}
        def change(action, port, proto, comment):
            if action == 'allow':
                self.rules[port, proto] = comment
            else:
                self.assertEqual(self.rules.pop((port, proto)), comment)
        for p in (patch.object(socket, 'socket'), patch.object(subprocess, 'run', side_effect=AssertionError),
                  patch.object(fw, 'ready_ports', side_effect=lambda units: set(units)),
                  patch.object(fw, '_LOCK', str(root/'fw.lock')), patch.object(fw, 'change', side_effect=change)):
            p.start()
            self.addCleanup(p.stop)
        m = self.main = load_panel(ROOT / 'app.py', root)
        for key in ['DISABLED_PATH','DISABLED_INBOUNDS_PATH','HY2_NODES_PATH','USERS_PATH','CONFIG_PATH']:
            path = root / key
            path.write_text({'USERS_PATH':'{"users":[]}', 'CONFIG_PATH':'{"inbounds":[]}'}.get(key, '[]'))
            m[key] = str(path)
        m['_ufw_state'] = lambda: ('active', [{'to': f'{p}/{proto}', 'direction':'IN', 'action':'ALLOW',
                                              'from':'Anywhere', 'comment': label}
                                             for (p,proto),label in self.rules.items()])
        m.update(_auth=lambda: ('小林', 'hash', ''), _panel_port=lambda: 15432, _limit_on=lambda: False,
                 _xray_running=lambda: True, _xray_version=lambda: '', _xray_json_opts=lambda: (0o600,None),
                 traffic_store=Mock(read_totals=lambda: {}, read_nodes=lambda: {}, user_key=lambda name: name),
                 _xray_restart_sync=lambda: (True, None), _settle_before_change=Mock(),
                 gen_reality_keys=lambda: ('private', 'public'), apply_hy2_node=Mock(return_value=(True, None)))
        self.client = m['app'].test_client()
        with self.client.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time(), auth_tag=m['_auth_tag'](*m['_auth']()))

    def post(self, path, **form):
        reply = self.client.post(self.main['PANEL_PREFIX'] + '/' + path, base_url=ORIGIN,
                                 headers={'X-HuiLang-Admin': '1'}, data=form)
        self.assertEqual(reply.status_code, 200)
        return reply.json

    def test_node_pool_api_read_save_and_affects_rand_site(self):
        base = self.main['PANEL_PREFIX'] + '/node-template'
        headers = {'X-HuiLang-Admin': '1'}
        initial = self.client.post(base, base_url=ORIGIN, headers=headers, json={'action': 'get'}).json
        self.assertTrue(initial['ok'])
        self.assertEqual(initial['sites'], initial['defaults'])

        bad = self.client.post(base, base_url=ORIGIN, headers=headers,
                               json={'action': 'save', 'sites': 'a.example.com\n127.0.0.1\nbad host!'})
        self.assertTrue(bad.json['ok'])
        self.assertEqual(bad.json['sites'], ['a.example.com'])

        after = self.client.post(base, base_url=ORIGIN, headers=headers, json={'action': 'get'}).json
        self.assertEqual(after['sites'], ['a.example.com'])
        # _rand_site now draws only from the saved pool
        for _ in range(5):
            self.assertEqual(self.main['_rand_site'](), 'a.example.com')

        cleared = self.client.post(base, base_url=ORIGIN, headers=headers,
                                   json={'action': 'save', 'sites': ''}).json
        self.assertTrue(cleared['ok'])
        self.assertIn(self.main['_rand_site'](), initial['defaults'])

    def test_admin_add_node_labels_and_empty_states(self):
        response = self.client.get(self.main['PANEL_PREFIX'] + '/', base_url=ORIGIN)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertNotIn('安装节点', html)
        self.assertEqual(html.count('>+ 添加节点</button>'), 2)
        self.assertEqual(html.count('>添加节点</button>'), 2)
        for protocol in ('VLESS-REALITY', 'Hysteria2'):
            self.assertIn(f'添加 {protocol} 节点</h3>', html)
            self.assertIn(f'暂无 {protocol} 节点。添加后', html)

    def test_first_install_and_pause_delete_only_own_rules(self):
        v = self.post('inbound/add', remark='主节点', port=443, ui_creator='伪造')
        self.assertTrue(v['ok'], v['msg'])
        self.assertIn('已添加 VLESS-REALITY 节点', v['msg'])
        h = self.post('hy2node/add', name='二号', port=443)
        self.assertTrue(h['ok'], h['msg'])
        self.assertIn('已添加 Hysteria2 节点', h['msg'])
        self.assertIn('待绑定用户', h['html'])
        self.assertFalse(h['warning'])
        self.assertNotIn('fwd', h)
        self.assertNotIn('端口转发', h['html'])
        fw.change.assert_called_once_with('allow', 443, 'tcp', 'HL VLESS-REALITY 主节点 · 管理员:小林')
        self.assertTrue(self.post('user/add', name='test', nodes='hy2:hy2-443')['ok'])
        fw.change.assert_called_with('allow', 443, 'udp', 'HL Hysteria2 二号 · 管理员:小林')
        self.assertTrue(self.post('inbound/toggle/443')['ok'])
        self.assertEqual(set(self.rules), {(443, 'udp')})
        self.assertFalse(self.post('inbound/add', port=443)['ok'])
        self.assertTrue(self.post('inbound/delete/443')['ok'])
        self.assertEqual(fw.change.call_count, 3)
        fw.change.assert_called_with('delete', 443, 'tcp', 'HL VLESS-REALITY 主节点 · 管理员:小林')

    def test_node_names_are_unique_across_protocols(self):
        self.assertTrue(self.post('inbound/add', remark='同名节点', port=443)['ok'])
        duplicate = self.post('hy2node/add', name='同名节点', port=12300)
        self.assertFalse(duplicate['ok'])
        self.assertIn('已有同名节点', duplicate['msg'])
        self.assertTrue(self.post('hy2node/add', name='另一个节点', port=12300)['ok'])
        duplicate = self.post('inbound/add', remark='另一个节点', port=444)
        self.assertFalse(duplicate['ok'])
        self.assertIn('已有同名节点', duplicate['msg'])

    def test_hy2_first_binding_and_last_unbinding_refresh_status(self):
        self.assertTrue(self.post('hy2node/add', name='demo', port=12300)['ok'])
        self.main['apply_hy2_node'].assert_not_called()
        self.assertFalse(self.post('user/add', name='test', nodes='hy2:fake')['ok'])
        user = self.post('user/add', name='test', nodes='hy2:hy2-12300', _request_id='1'*32)
        self.assertTrue(user['ok'], user['msg'])
        self.assertEqual(user['hy2Waiting'], [])
        self.main['apply_hy2_node'].assert_called_once()
        self.assertEqual(set(self.rules), {(12300,'udp')})
        paused = self.post('user/toggle/test', disabled='1', _request_id='2'*32)
        self.assertEqual(paused['hy2Waiting'], ['hy2-12300'])
        self.assertEqual(fw.change.call_count, 2)
        self.assertFalse(self.rules)

    def test_not_listening_or_ufw_off_then_manual_recovery(self):
        with patch.object(fw, 'ready_ports', return_value=set()):
            v = self.post('inbound/add', remark='主节点', port=443)
            self.assertTrue(v['ok'], v['msg'])
            self.assertIn('监听', v['warning'])
        with patch.dict(self.main, _ufw_state=lambda: ('inactive', [])):
            self.assertIn('未启用', self.post('firewall/reconcile')['msg'])
        fw.change.assert_not_called()
        self.assertTrue(self.post('firewall/reconcile')['ok'])
        self.assertEqual(set(self.rules), {(443,'tcp')})
        self.rules.clear()
        self.assertTrue(self.post('firewall/reconcile')['ok'])
        self.assertTrue(self.post('firewall/reconcile')['ok'])
        self.assertEqual(fw.change.call_count, 2)

    def test_tenant_reservations_and_other_listeners_block_install(self):
        self.tenants.write_text(json.dumps({'tenants':[dict(id='one', panel_port=41234, path='a',
                                                           hy2=[dict(port=30001, enabled=False)])]}))
        for port in (10085, 10185, 15432, 59310, 41234):
            self.assertFalse(self.post('inbound/add', port=port)['ok'])
        self.assertFalse(self.post('hy2node/add', name='demo', port=30001)['ok'])
        socket.socket.return_value.__enter__.return_value.bind.side_effect = OSError('busy')
        self.assertFalse(self.post('inbound/add', port=443)['ok'])
        self.assertFalse(self.post('inbound/add', port=443, security='none')['ok'])
        fw.change.assert_not_called()

    def test_admin_limits_validate_both_protocols_without_truncating_inventory(self):
        tenant = dict(id='one', panel_port=41234, path='a', allowed_protocols=['vless'], vless=[dict(port=21001)])
        self.tenants.write_text(json.dumps({'tenants':[tenant]}))
        for value in ('-1', '1001', '0.5', '', ['1','2']):
            self.assertFalse(self.post('admin/protocols/one', limit_vless=value)['ok'])
            self.assertEqual(self.main['_limit_load']()[0], tenant)
        self.assertTrue(self.post('admin/protocols/one', limit_vless='0',limit_hy2='3',allowed_protocols=['vless','hy2'])['ok'])
        latest = self.main['_limit_load']()[0]
        self.assertEqual(latest['node_limits'], dict(vless=0,hy2=3))
        self.assertEqual(latest['vless'], tenant['vless'])
        self.assertTrue(self.post('admin/protocols/one',allowed_protocols='hy2')['ok'])
        self.assertEqual(self.main['_limit_load']()[0]['node_limits'], latest['node_limits'])

    def test_failure_is_reported_without_claiming_firewall_success(self):
        fw.change.side_effect = fw.RuleConflict('有手动规则')
        self.assertTrue(self.post('hy2node/add', name='demo', port=12300)['ok'])
        with self.assertLogs(self.main['app'].logger, 'ERROR'):
            result = self.post('user/add', name='test', nodes='hy2:hy2-12300')
        self.assertTrue(result['ok'])
        self.assertIn('有手动规则', result['warning'])
        self.assertEqual(len(self.main['load_hy2_nodes']()), 1)


if __name__ == '__main__':
    unittest.main()
