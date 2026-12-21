"""Exercise the tenant Flask views with isolated data and no services or network."""
import contextlib
import itertools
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


URL = 'https://panel.example:41001/tenant/'
PORTS = {'vless': 21001, 'hy2': 30001}
MODALS = {'vless': 'addVlessModal', 'hy2': 'addHy2Modal'}


class TenantProtocolTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        (base / 'limit/data').mkdir(parents=True)
        (base / 'limit/panel_port').write_text('55001')
        for obj, name in ((subprocess, 'run'), (socket, 'socket')):
            guard = patch.object(obj, name, side_effect=AssertionError('Unexpected system operation'))
            guard.start()
            self.addCleanup(guard.stop)
        self.panel = load_panel(ROOT / 'limit/app.py', base)
        logs = patch.object(self.panel['access_log'], 'record')
        logs.start()
        self.addCleanup(logs.stop)
        self.apply = Mock()
        self.xray = Mock(return_value=Mock(returncode=0, stdout='PrivateKey: priv\nPassword (PublicKey): pub', stderr=''))
        self.panel.update(apply_all=self.apply, _port_free=Mock(return_value=True), _run=self.xray,
                          sample_tenant=Mock(return_value=False))
        self.read = self.panel['load_tenants']
        self.save = self.panel['save_tenants']
        self.save([dict(id='one', name='租户甲', panel_port=41001, path='tenant', user='demo',
                        pass_hash=self.panel['sha256']('password'), quota_bytes=1024,
                        used_up=1, used_down=2, vless=[], hy2=[]),
                   dict(id='two', name='乙', panel_port=41002, path='other', api_port=10185)])
        self.client = self.panel['app'].test_client()
        login = self.client.post(URL + 'login', data=dict(username='demo', password='password'))
        self.assertEqual(login.status_code, 302)

    def update(self, **fields):
        tenants = self.read()
        tenants[0].update(fields)
        self.save(tenants)

    def page(self):
        return self.client.get(URL).get_data(as_text=True)

    def add(self, kind, **fields):
        data = dict(port=PORTS[kind], allowed_protocols=list(PORTS), ui_creator='forged', security='none')
        data.update(fields)
        return self.client.post(URL + 'add/' + kind, data=data, headers={'X-Limit-Panel': '1'},
                                follow_redirects=True)

    def test_node_stats_are_hidden_by_default_and_follow_tenant_setting(self):
        self.add('vless')
        html = self.page()
        self.assertRegex(html, r'class="node-usage"[^>]* hidden')
        self.assertRegex(html, r'class="node-speed"[^>]* hidden')
        self.update(show_node_stats=True)
        html = self.page()
        self.assertNotRegex(html, r'class="node-usage"[^>]* hidden')
        self.assertNotRegex(html, r'class="node-speed"[^>]* hidden')

    def test_tenant_login_branding_and_form_stay_separate(self):
        response = self.panel['app'].test_client().get(URL + 'login')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('租户登录', html)
        self.assertIn('action="/tenant/login"', html)
        self.assertIn('autocomplete="current-password"', html)
        self.assertIn('id="reveal"', html)
        self.assertNotIn('管理员登录', html)
        self.assertNotIn('X-HuiLang-Admin', html)
        self.assertNotIn('id="quota-panel"', html)

    def test_node_names_are_unique_per_tenant(self):
        added = self.add('vless', remark='同名节点')
        self.assertIn('节点已添加', added.get_data(as_text=True))
        duplicate = self.add('hy2', name='同名节点')
        self.assertIn('节点名称「同名节点」已存在', duplicate.get_data(as_text=True))
        self.assertEqual(len(self.read()[0]['vless']), 1)
        self.assertEqual(len(self.read()[0]['hy2']), 0)

        tenants = self.read()
        tenants[1].update(
            user='other', pass_hash=self.panel['sha256']('password'),
            quota_bytes=1024, used_up=0, used_down=0,
            allowed_protocols=['vless', 'hy2'], vless=[], hy2=[],
        )
        self.save(tenants)
        other = self.panel['app'].test_client()
        login = other.post('https://panel.example:41002/other/login',
                           data=dict(username='other', password='password'))
        self.assertEqual(login.status_code, 302)
        response = other.post(
            'https://panel.example:41002/other/add/vless',
            data=dict(port=21002, remark='同名节点'),
            headers={'X-Limit-Panel': '1'},
            follow_redirects=True,
        )
        self.assertIn('节点已添加', response.get_data(as_text=True))
        tenants = self.read()
        self.assertEqual(len(tenants[0]['vless']), 1)
        self.assertEqual(len(tenants[1]['vless']), 1)

    def test_tenant_sni_pool_comes_from_shared_template(self):
        import node_template as nt
        path = self.panel['NODE_TEMPLATE_PATH']
        nt.save(path, ['www.example.com'])
        # The dashboard renders the shared pool for the "换" button.
        html = self.page()
        self.assertIn('const SITES = ["www.example.com"]', html)
        self.assertNotIn('"www.microsoft.com"', html.split('const SITES =')[1].split(';')[0])
        # _rand_site also draws from the shared pool.
        for _ in range(5):
            self.assertEqual(self.panel['_rand_site'](), 'www.example.com')
        # Tenant panel has no write endpoint for the pool.
        self.assertFalse(any(r.rule == '/<pt>/node-template' for r in self.panel['app'].url_map.iter_rules()))

    def test_legacy_dashboard_and_all_grant_combinations(self):
        html = self.page()
        self.assertIn('class="console tenant-console"', html)
        self.assertIn('id="themeBtn"', html)
        self.assertIn('VLESS-REALITY', html)
        self.assertIn('Hysteria2', html)
        self.assertNotIn('安装节点', html)
        self.assertIn('<h3>添加 VLESS-REALITY 节点</h3>', html)
        self.assertIn('<h3>添加 Hysteria2 节点</h3>', html)
        self.assertNotIn('端口转发', html)
        self.assertNotIn('在 UFW 放行', html)
        self.assertNotIn('备注节点名称和租户名称', html)
        self.assertEqual(html.count('id="subscription-modal"'), 1)
        self.assertNotIn('renderSection', html)
        self.assertNotIn('class="menu-toggle"', html)
        self.assertNotIn('id="sidebar"', html)
        self.assertIn("replaceWith(dom.getElementById('tenant-content'))", html)
        for kind in PORTS:
            self.assertIn('aria-controls="%s"' % MODALS[kind], html)
            self.assertIn('action="/tenant/add/%s"' % kind, html)
        for selected in itertools.product((False, True), repeat=len(PORTS)):
            allowed = list(itertools.compress(PORTS, selected))
            self.update(allowed_protocols=allowed)
            html = self.page()
            self.assertLess(html.index('id="quota-panel"'), html.index('id="node-guide"'))
            self.assertNotIn('id="speed-panel"', html)
            self.assertNotIn('>复制订阅</button>', html)
            self.assertNotIn('>管理已有订阅</button>', html)
            self.assertEqual('创建你的第一个节点' in html, bool(allowed))
            self.assertEqual(html.count('>添加节点</button>'), len(allowed))
            for kind, modal in MODALS.items():
                with self.subTest(allowed=allowed, kind=kind):
                    self.assertEqual('aria-controls="%s"' % modal in html, kind in allowed)
                    self.assertEqual("openAdd('%s')" % modal in html, kind in allowed)
                    self.assertEqual('id="%s"' % modal in html, kind in allowed)
                    self.assertEqual('action="/tenant/add/%s"' % kind in html, kind in allowed)

    def test_guide_returns_only_after_last_node_is_deleted(self):
        self.assertIn('id="node-guide"', self.add('vless', port=1).get_data(as_text=True))
        html = self.add('vless').get_data(as_text=True)
        self.assertNotIn('id="node-guide"', html)
        self.assertIn('id="speed-panel"', html)
        for kind in PORTS:
            actions = html.split('id="%s-panel"' % kind, 1)[1].split('class="node-actions">', 1)[1].split('</div>', 1)[0]
            self.assertLess(actions.index('>复制订阅</button>'), actions.index('>添加节点</button>'))
        self.add('hy2')
        key = self.read()[0]['hy2'][0]['id']
        self.client.post(URL + 'toggle/hy2/' + key, data={'enabled': '0', 'request_id': '1' * 32})
        self.update(subscriptions=[dict(id='a' * 32, nodes='all')])
        paused = self.client.post(URL + 'del/vless/21001', follow_redirects=True).get_data(as_text=True)
        self.assertIn('class="node-card paused"', paused)
        self.assertNotIn('id="node-guide"', paused)
        empty = self.client.post(URL + 'del/hy2/' + key, follow_redirects=True).get_data(as_text=True)
        self.assertIn('id="node-guide"', empty)
        self.assertIn('>管理已有订阅</button>', empty)
        self.assertNotIn('id="speed-panel"', empty)
        self.assertNotIn('id="node-guide"', self.add('hy2').get_data(as_text=True))

    def test_empty_guide_respects_node_limits_and_holds(self):
        self.update(node_limits={'vless': 0, 'hy2': 1})
        html = self.page()
        self.assertIn('aria-controls="addHy2Modal"', html)
        self.assertNotIn('addVlessModal', html)
        for state, reason in ((dict(node_limits={'vless': 0, 'hy2': 0}), '调整节点上限'),
                              (dict(allowed_protocols=[]), '暂未获得新增'),
                              (dict(enabled=False), '账号已停用'),
                              (dict(expires_at=1), '账号已到期'),
                              (dict(used_down=1023), '流量已用尽')):
            with self.subTest(state=state):
                defaults = dict(node_limits={}, allowed_protocols=list(PORTS), enabled=True, expires_at=0)
                self.update(**{**defaults, **state})
                html = self.page()
                guide = html.split('id="node-guide"', 1)[1].split('</section>', 1)[0]
                self.assertIn(reason, guide)
                self.assertNotIn('openAdd(', guide)
                self.assertNotIn('/tenant/add/', html)
        self.apply.assert_not_called()

    def test_old_grants_keep_only_node_permissions_and_retired_endpoints_are_gone(self):
        self.update(allowed_protocols=['fwd', 'hy2'], fwd=[dict(id='demo', listen_port=22001, target_ip='unused.example')])
        html = self.page()
        self.assertIn('addHy2Modal', html)
        for marker in ['addFwdModal', 'fwd-panel', '端口转发', 'unused.example', 'addVlessModal']:
            self.assertNotIn(marker, html)
        for endpoint in ['add/fwd', 'toggle/fwd/demo', 'del/fwd/demo', 'setsecret/fwd/demo']:
            self.assertEqual(self.client.post(URL + endpoint, headers={'X-Limit-Panel': '1'}).status_code, 404)
        self.assertEqual(self.client.get(URL + 'yaml/fwd/demo').status_code, 404)
        self.assertEqual(set(self.client.get(URL + 'traffic').json['rows']), set(PORTS))
        self.apply.assert_not_called()

    def test_denied_disabled_exhausted_and_invalid_data_cannot_install(self):
        for bad in ([], None, 'vless', {'vless': True}, ['vless', 'unknown'], ['hy2', []]):
            self.update(allowed_protocols=bad)
            self.assertIn('暂未获得新增', self.page())
            for kind in PORTS:
                self.assertEqual(self.add(kind).status_code, 403)
        for state in (dict(enabled=False), dict(exhausted=True), dict(used_down=1023)):
            self.update(**{'enabled': True, 'exhausted': False, 'allowed_protocols': list(PORTS), **state})
            self.assertNotIn('/tenant/add/', self.page())
            for kind in PORTS:
                self.assertEqual(self.add(kind).status_code, 403)
        direct = self.client.post(URL + 'add/hy2', data=dict(port=30001))
        self.assertEqual(direct.status_code, 403)
        self.assertIn('流量配额已耗尽', direct.get_data(as_text=True))
        self.xray.assert_not_called()
        self.apply.assert_not_called()
        self.panel['_port_free'].assert_not_called()

    def test_partial_grants_and_api_port_on_first_xray_install(self):
        for kind in ('hy2', 'vless'):
            self.update(allowed_protocols=[kind])
            for denied in PORTS.keys() - {kind}:
                reply = self.add(denied)
                self.assertEqual(reply.status_code, 403)
                self.assertIn('未获授权', reply.json['msg'])
            html = self.add(kind).get_data(as_text=True)
            self.assertIn('data-ok="1"', html)
            self.assertIn('id="quota-panel"', html)
            self.assertIn('id="%s-panel"' % kind, html)
            api_port = self.apply.call_args.args[0][0].get('api_port')
            self.assertEqual(api_port, None if kind == 'hy2' else 10186)
        tenant = self.read()[0]
        for kind in PORTS:
            self.assertEqual(len(tenant[kind]), 1)
            self.assertEqual(tenant[kind][0]['ui_creator'], '租户甲')
        vless = tenant['vless'][0]
        self.assertEqual(vless['security'], 'reality')
        self.assertEqual((vless['reality_private'], vless['reality_public']), ('priv', 'pub'))
        self.assertEqual(tenant['hy2'][0]['listen'], '127.0.0.1:31001')
        self.assertEqual(self.apply.call_count, 2)

    def test_install_requires_tenant_panel_and_same_origin(self):
        for headers in [{}, {'X-Limit-Panel': '1', 'Origin': 'https://other.example'},
                        {'X-Limit-Panel': '1', 'Sec-Fetch-Site': 'same-site'}]:
            self.assertEqual(self.client.post(URL + 'add/hy2', headers=headers, data={'port':30001}).status_code, 403)
        self.apply.assert_not_called()

    def _mock_firewall(self, rules, fail=False):
        def handle(op, **data):
            if op == 'node_status':
                keys = [(p, proto) for p, proto, _, _ in data['nodes']]
                return {'ok':True, 'out':dict(state='active', ready=keys, seen=list(rules.keys() & set(keys)))}
            self.assertEqual(op, 'ufw')
            if fail:
                return {'ok':False}
            key = data['port'], data['proto']
            if data['action'] == 'allow':
                rules[key] = data['comment']
            else:
                self.assertEqual(rules.pop(key), data['comment'])
            return {'ok':True}
        self.panel['_priv_reply'] = Mock(side_effect=handle)
        return self.panel['_priv_reply']

    def test_firewall_helper_retries_without_losing_saved_nodes(self):
        self.apply.side_effect = self.panel['_sync_node_rules']
        rules = {}
        helper = self._mock_firewall(rules)
        self.add('vless', remark='节点 A')
        helper.assert_called_with(op='ufw', action='allow', port=21001, proto='tcp',
                                       comment='HL VLESS-REALITY 节点 A · 租户:租户甲')
        helper = self._mock_firewall(rules, fail=True)
        with self.assertLogs(self.panel['app'].logger, 'ERROR'):
            response = self.add('hy2', name='节点 B')
        self.assertEqual(response.status_code, 200)
        self.assertIn('防火墙未同步', response.get_data(as_text=True))
        self.assertEqual(len(self.read()[0]['hy2']), 1)
        self.assertEqual(len(self.read()[0]['vless']), 1)
        helper.assert_called_with(op='ufw', action='allow', port=30001, proto='udp',
                                  comment='HL Hysteria2 节点 B · 租户:租户甲')
        self._mock_firewall(rules)
        self.panel['_sync_node_rules'](self.read())
        self.assertEqual(set(rules), {(21001,'tcp'),(30001,'udp')})

    def test_quota_and_expiry_close_ports_then_restore_only_enabled_nodes(self):
        self.add('vless')
        self.add('hy2')
        rules = {}
        self._mock_firewall(rules)
        tenants = self.read()
        tenant = tenants[0]
        sync = self.panel['_sync_node_rules']
        sync(tenants)
        self.assertEqual(set(rules), {(21001,'tcp'),(30001,'udp')})
        tenant['vless'][0]['enabled'] = False
        sync(tenants)
        self.assertEqual(set(rules), {(30001,'udp')})
        for check in ['exhausted', 'expired']:
            with patch.object(self.panel['billing'], check, return_value=True):
                sync(tenants)
                self.assertFalse(rules)
            sync(tenants)
            self.assertEqual(set(rules), {(30001,'udp')})
        tenant['hy2'].clear()
        sync(tenants)
        self.assertFalse(rules)

    def test_existing_nodes_remain_manageable_after_revocation(self):
        for kind in PORTS:
            self.add(kind)
        self.update(allowed_protocols=[])
        html = self.page()
        self.assertNotIn('/tenant/add/', html)
        self.assertEqual(html.count('>复制订阅</button>'), len(PORTS))
        self.assertEqual(html.count('>运行中</span>'), len(PORTS))
        self.assertEqual(html.count('data-label="已用流量"'), len(PORTS))
        self.assertIn('security=reality', html)
        self.assertIn('hysteria2://', html)
        self.assertEqual(set(self.client.get(URL + 'traffic').json['rows']), set(PORTS))
        for i, kind in enumerate(PORTS):
            node = self.read()[0][kind][0]
            key = '%s/%s' % (kind, node['port'] if kind == 'vless' else node['id'])
            self.assertTrue(node['enabled'])
            toggle = self.client.post(URL + 'toggle/' + key, data={'enabled': '0', 'request_id': '%032x' % i})
            self.assertFalse(toggle.json['enabled'])
            if kind == 'hy2':
                self.client.post(URL + 'setsecret/' + key, data=dict(newpass='changed'))
                self.assertIn('password: "changed"', self.client.get(URL + 'yaml/' + key).get_data(as_text=True))
            deleted = self.client.post(URL + 'del/' + key, follow_redirects=True).get_data(as_text=True)
            self.assertIn('id="quota-panel"', deleted)
            self.assertNotIn('id="%s-panel"' % kind, deleted)

    def test_quota_request_stays_independent_of_live_rates(self):
        self.add('vless')
        self.panel['billing'].save(30)
        before = self.read()
        counters = self.panel['_port_frame'] = Mock(side_effect=AssertionError('unexpected live read'))
        html = self.page()
        for marker in ('id="speed-panel"', 'id="speed-up"', 'id="speed-down"', 'class="speed-up"', 'class="speed-down"'):
            self.assertIn(marker, html)
        self.assertIn('id="q-expiry">有效期：不限时', html)
        data = self.client.get(URL + 'traffic').json
        self.assertFalse({'rate_up', 'rate_down'} & data.keys())
        self.assertEqual((data['used_h'], data['expiry_note'], data['interval']), ('3.0B', '有效期：不限时', 30))
        counters.assert_not_called()
        self.assertEqual(self.read(), before)
        other = self.client.get('https://panel.example:41002/other/traffic')
        self.assertEqual(other.status_code, 403)
        self.assertFalse({'rows', 'up_h', 'down_h'} & other.json.keys())

    @contextlib.contextmanager
    def speed_frames(self):
        """Freeze both clocks and replace only the shared port snapshot reader."""
        live = self.panel['live_speed']
        clock = Mock(wraps=self.panel['time'])
        clock.monotonic.return_value = 10
        clock.time.side_effect = lambda: 1700000000 + clock.monotonic()
        reader = Mock()
        with patch.object(live, 'time', clock), patch.object(live.speed_history, 'time', clock), \
                patch.dict(self.panel, time=clock, _port_frame=reader):
            yield reader

    def speed_round(self, at, samples):
        self.panel['time'].monotonic.return_value = at
        self.panel['_port_frame'].return_value = (at, samples, '')
        self.panel['_speed_once']()

    def speed_owners(self, tenant):
        _, nodes = self.panel['_speed_spec'](tenant)
        return {(kind, key): owner for kind, key, _port, owner in nodes}

    def test_speed_history_never_selects_or_changes_another_tenant(self):
        archive = self.panel['_speed_archive']
        live = self.panel['live_speed']
        self.add('vless')
        tenants = self.read()
        tenants[1].update(vless=[dict(port=21002, uuid='two')])
        self.save(tenants)
        own = self.speed_owners(tenants[0])['vless', '21001']
        other = self.speed_owners(tenants[1])['vless', '21002']
        ledger = Path(self.panel['TENANTS_PATH']).read_bytes()
        path = URL + 'speed?span=300&points=500&tid=two&action=clear&background=true'
        with self.speed_frames() as reader:
            archive.change(dict(action='save', retention=86400))
            self.assertEqual(self.client.get(path).json['history'], [])  # Before a single poll.
            for query in ('span=', 'span=-1', 'span=10&points=1001', 'span=300&end=nan'):
                self.assertEqual(self.client.get(URL + 'speed?' + query).status_code, 400)
            self.assertEqual(self.panel['app'].test_client().get(path).status_code, 403)
            self.assertEqual(self.client.get(path, headers={'Sec-Fetch-Site': 'cross-site'}).status_code, 403)
            self.assertEqual(self.client.get('https://panel.example:41002/other/speed?span=300').status_code, 403)
            self.assertEqual(self.client.get(URL + 'manage/speed?span=300').status_code, 403)
            self.assertEqual(self.client.get(URL + 'speed?tid=two').json, live.empty())
            reader.assert_not_called()
            for at in (11, 12):
                self.speed_round(at, {own: ('g1', at * 17, at * 3), other: ('g2', at * 111, at * 222)})
            window = self.client.get(path)
            self.assertTrue(window.cache_control.no_store)
            self.assertEqual(window.json['retention'], 86400)
            self.assertEqual(window.json['history'][-1][2:], [17, 3])
            self.assertEqual(self.client.get(path).json['history'], window.json['history'])
            self.assertEqual(reader.call_count, 2)
            self.assertEqual(Path(self.panel['TENANTS_PATH']).read_bytes(), ledger)
            self.update(enabled=False)
            self.assertEqual(self.client.get(path).json, live.empty())
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())

    def test_speed_history_persists_across_edits_and_restart_until_cleared(self):
        self.add('vless')
        live = self.panel['live_speed']
        archive = self.panel['_speed_archive']
        owner = self.speed_owners(self.read()[0])['vless', '21001']
        with self.speed_frames():
            for at in (10, 11):
                self.speed_round(at, {owner: ('g1', at * 7, at * 8)})
            initial = self.client.get(URL + 'speed').json
            self.update(runtime_epoch=1, api_port=10190)
            self.speed_round(12, {owner: ('g1', 84, 96)})
            edited = self.client.get(URL + 'speed?since=' + initial['cursor']).json
            self.assertTrue(edited['reset'])
            self.assertEqual([row[2:] for row in edited['history']], [[None, None]])
            path = URL + 'speed?span=300&points=500&end=' + str(initial['now_ms'])
            self.assertEqual(self.client.get(path).json['history'][-1][2:], [7, 8])
            archive.flush()
            reopened = live.speed_history.Archive(archive.path, archive.config)
            reader = live.Monitor(archive=reopened)
            with patch.dict(self.panel, _speed_monitor=reader):
                self.assertEqual(self.client.get(path).json['history'][-1][2:], [7, 8])
                self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            self.panel['time'].monotonic.return_value = 13
            archive.change({'action': 'clear'})
            self.assertEqual(self.client.get(path).json['history'], [])
            cleared = self.client.get(URL + 'speed?since=' + edited['cursor']).json
            self.assertTrue(cleared['reset'])
            self.assertEqual(cleared['history'], [])
            self.assertNotEqual(cleared['generation'], edited['generation'])

    def test_speed_scope_and_metering_are_independent(self):
        for kind in PORTS:
            self.add(kind)
        t = self.read()[0]
        h = t['hy2'][0]
        owners = self.speed_owners(t)
        vless, hy2 = owners['vless', '21001'], owners['hy2', h['id']]
        self.assertNotEqual(vless, hy2)
        path = Path(self.panel['TENANTS_PATH'])
        ledger = path.read_bytes()
        live = self.panel['live_speed']
        with self.speed_frames() as reader:
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            reader.assert_not_called()
            self.speed_round(25, {vless: ('g1', 10, 20), hy2: ('g2', 0, 10)})
            self.speed_round(26, {vless: ('g1', 15, 25), hy2: ('g2', 20, 45), 'foreign': ('g3', 9999, 9999)})
            r = self.client.get(URL + 'speed?tid=two&port=21002')
            self.assertTrue(r.cache_control.no_store)
            self.assertEqual(r.json['sample_interval'], 1)
            self.assertEqual((r.json['up'], r.json['down']), (25, 40))
            self.assertEqual(r.json['rows'], dict(vless={'21001': dict(up=5, down=5)},
                                                  hy2={h['id']: dict(up=20, down=35)}))
            self.assertEqual([row[2:] for row in r.json['history']], [[None, None], [25, 40]])
            self.assertTrue(r.json['reset'])
            for private in (h['secret'], h['listen'], t['vless'][0]['uuid'], vless, hy2, '"21002"'):
                self.assertNotIn(private, r.get_data(as_text=True))
            self.assertEqual(self.client.get(URL + 'speed').json, r.json)
            cursor = r.json['cursor']
            self.assertEqual(self.client.get(URL + 'speed?since=' + cursor).json['history'], [])
            self.assertEqual(reader.call_count, 2)
            self.speed_round(27, {vless: ('g1', 17, 28), hy2: ('g2', 22, 47)})
            delta = self.client.get(URL + 'speed?since=' + cursor).json
            self.assertFalse(delta['reset'])
            self.assertEqual([row[2:] for row in delta['history']], [[4, 5]])
            self.speed_round(28, {hy2: ('g2', 24, 48)})
            partial = self.client.get(URL + 'speed').json
            self.assertEqual(partial['rows']['hy2'][h['id']], dict(up=2, down=1))
            self.assertEqual(partial['rows']['vless']['21001'], dict(up=None, down=None))
            self.assertEqual((partial['up'], partial['down']), (None, None))
            self.assertEqual(path.read_bytes(), ledger)
            self.update(exhausted=True)
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            self.speed_round(29, {vless: ('g1', 20, 30), hy2: ('g2', 24, 48)})
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())

    def test_speed_replay_outage_and_new_generation_do_not_create_spikes(self):
        self.add('vless')
        owner = self.speed_owners(self.read()[0])['vless', '21001']
        with self.speed_frames():
            self.speed_round(10, {owner: ('first', 1, 2)})
            # The 250 ms poll may encounter the same frame several times.
            self.speed_round(10, {owner: ('first', 9999, 9999)})
            self.speed_round(11, {owner: ('first', 10, 15)})
            self.speed_round(12, {})
            self.speed_round(13, {owner: ('first', 9010, 9015)})
            self.speed_round(14, {owner: ('next', 15000, 16000)})
            self.speed_round(15, {owner: ('next', 15001, 16002)})
            self.speed_round(16, {owner: ('next', 0, 1)})
            self.speed_round(17, {owner: ('next', 0, 1)})
            self.speed_round(30, {owner: ('next', 40, 50)})
            self.speed_round(31, {owner: ('next', 46, 57)})
            result = self.client.get(URL + 'speed').json
            gap = [None, None]
            self.assertEqual([row[2:] for row in result['history']],
                             [gap, [9, 13], gap, gap, gap, [1, 2], gap, [0, 0], gap, [6, 7]])

    def test_speed_window_survives_six_minutes_without_viewers(self):
        self.add('vless')
        tenant = self.read()[0]
        owner = self.speed_owners(tenant)['vless', '21001']
        with self.speed_frames() as reader:
            for at in range(1, 362):
                self.speed_round(at, {owner: ('g1', at * 2, at * 7)})
            # No viewers or billing ticks. The graph retains the last five minutes.
            data = self.client.get(URL + 'speed').json
            self.assertEqual([data['now_ms'] - p[0] for p in data['history']], list(range(300000, -1, -1000)))
            self.assertTrue(all(p[2:] == [2, 7] for p in data['history']))
            self.assertEqual(data['rows']['vless']['21001'], dict(up=2, down=7))
            self.assertEqual(reader.call_count, 361)
            self.assertEqual(self.read()[0], tenant)

    def test_speed_owners_are_reconciled_without_requests_and_never_share_history(self):
        self.add('vless')
        tenants = self.read()
        tenants[1].update(vless=[dict(port=21002, uuid='two')])
        self.save(tenants)
        live = self.panel['live_speed']
        monitor = self.panel['_speed_monitor']
        first = self.speed_owners(tenants[0])['vless', '21001']
        second = self.speed_owners(tenants[1])['vless', '21002']
        self.assertNotEqual(first, second)
        with self.speed_frames() as reader:
            for at in (10, 11, 12):
                self.speed_round(at, {first: ('g1', at * 3, 0), second: ('g2', at * 1000, 0)})
            self.assertEqual(reader.call_count, 3)  # One batch per tick, not per tenant.
            foreign = monitor.snapshot('two', self.panel['_speed_spec'](tenants[1]))
            self.assertEqual(foreign['up'], 1000)
            r = self.client.get(URL + 'speed?since=' + foreign['cursor']).json
            self.assertTrue(r['reset'])
            self.assertEqual([row[2:] for row in r['history']], [[None, None], [3, 0], [3, 0]])
            window = self.client.get(URL + 'speed?span=300&tid=two&port=21002').json
            self.assertEqual([row[2:] for row in window['history']], [[None, None], [3, 0], [3, 0]])
            self.update(api_port=10190)
            self.assertEqual(self.client.get(URL + 'speed').json['cursor'], r['cursor'])
            for at, edit in enumerate((dict(meter_epoch=1), dict(runtime_epoch=2)), 13):
                self.update(**edit)
                self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
                self.speed_round(at, {first: ('g1', at * 3, 0), second: ('g2', at * 1000, 0)})
                r = self.client.get(URL + 'speed?since=' + r['cursor']).json
                self.assertTrue(r['reset'])
                self.assertEqual([row[2:] for row in r['history']], [[None, None]])
            self.save(self.read()[1:])
            self.speed_round(15, {second: ('g2', 15000, 0)})
            self.assertEqual(set(monitor.streams), {'two'})
            self.assertEqual(self.client.get(URL + 'speed').status_code, 403)

    def test_speed_loop_retries_at_cache_poll_interval(self):
        clock = self.panel['time'] = Mock()
        clock.sleep.side_effect = [None, StopIteration]
        poll = self.panel['_speed_once'] = Mock(side_effect=[OSError(), None])
        with self.assertLogs(self.panel['app'].logger, 'WARNING'), self.assertRaises(StopIteration):
            self.panel['_speed_collector']()
        self.assertEqual([call.args for call in poll.call_args_list], [(), ()])
        self.assertEqual([call.args for call in clock.sleep.call_args_list], [(.25,), (.25,)])

    def test_speed_denied_or_paused_even_with_shared_samples(self):
        live = self.panel['live_speed']
        with self.speed_frames() as reader:
            self.speed_round(10, {})
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            self.add('vless')
            for url, headers in [(URL, {'Sec-Fetch-Site': 'cross-site'}), (URL, {'Origin': 'https://other.example'}),
                                 (URL + 'manage/', {}), ('https://panel.example:41002/other/', {})]:
                self.assertEqual(self.client.get(url + 'speed', headers=headers).status_code, 403)
            owner = self.speed_owners(self.read()[0])['vless', '21001']
            self.speed_round(11, {owner: ('g1', 11, 22)})
            self.speed_round(12, {owner: ('g1', 12, 24)})
            self.assertEqual(self.client.get(URL + 'speed').json['up'], 1)
            self.update(enabled=False)
            self.speed_round(13, {owner: ('g1', 13, 26)})
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            self.update(enabled=True, expires_at=1)
            self.speed_round(14, {owner: ('g1', 14, 28)})
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            self.update(expires_at=0)
            (Path(self.panel['BASE']) / '.paused').touch()
            self.speed_round(15, {owner: ('g1', 15, 30)})
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            (Path(self.panel['BASE']) / '.paused').unlink()
            self.update(vless=[dict(port=21001, enabled=False)])
            self.speed_round(16, {owner: ('g1', 16, 32)})
            reader.reset_mock()
            self.assertEqual(self.client.get(URL + 'speed').json, live.empty())
            self.client.get(URL + 'logout')
            self.assertEqual(self.client.get(URL + 'speed').status_code, 403)
            reader.assert_not_called()

    def test_speed_discards_response_after_concurrent_change(self):
        self.add('vless')
        def change(*_):
            self.update(runtime_epoch=self.read()[0].get('runtime_epoch', 0) + 1)
            return {'up': 123, 'down': 456, 'history': [[1, 'time', 123, 456]]}
        with patch.object(self.panel['_speed_monitor'], 'snapshot', side_effect=change):
            self.assertEqual(self.client.get(URL + 'speed').json, self.panel['live_speed'].empty())
        with patch.object(self.panel['_speed_monitor'], 'window', side_effect=change):
            self.assertEqual(self.client.get(URL + 'speed?span=300').json, self.panel['live_speed'].empty())

    def test_quota_uses_tenant_totals_not_current_nodes(self):
        for kind in PORTS:
            self.add(kind)
        t = self.read()[0]
        for kind in PORTS:
            t[kind][0].update(used_up=2, used_down=7)
        self.update(**{kind: t[kind] for kind in PORTS}, used_up=10, used_down=20)
        html = self.page()
        self.assertIn('已用流量<strong id="q-used">30.0B', html)
        self.assertIn('剩余流量<strong id="q-left">994.0B', html)
        self.assertIn('id="q-up"></strong>', html)
        self.assertIn('id="q-down"></strong>', html)
        self.assertEqual(html.count('class="traffic-used">9.0B'), len(PORTS))
        for label in ('合计', '剩余配额', '上传 + 下载'):
            self.assertNotIn(label, html)
        self.update(used_down=25)
        data = self.client.get(URL + 'traffic').json
        self.assertEqual((data['used_h'], data['remaining_h']), ('35.0B', '989.0B'))
        self.assertFalse({'up_h', 'down_h'} & data.keys())
        for kind in PORTS:
            self.assertEqual(list(data['rows'][kind].values()), ['9.0B'])
        self.panel['billing'].save(5, show_tenant_totals=True)
        self.update(quota_bytes=0)
        data = self.client.get(URL + 'traffic').json
        self.assertEqual((data['remaining_h'], data['up_h'], data['down_h']), ('不限', '10.0B', '25.0B'))
        for kind in PORTS:
            self.assertEqual(list(data['rows'][kind].values()), ['9.0B'])

    def test_revalidate_after_lock_and_keep_collector_updates(self):
        # Inject a completed admin/collector transaction between _need and the real lock.
        lock = self.panel['_lock']

        @contextlib.contextmanager
        def changed():
            with lock():
                self.update(**change)
                yield

        self.panel['_lock'] = changed
        for kind in PORTS:
            for change in (dict(allowed_protocols=[]), dict(enabled=False), dict(exhausted=True)):
                self.update(allowed_protocols=[kind], enabled=True, exhausted=False)
                self.assertEqual(self.add(kind).status_code, 403)
        self.apply.assert_not_called()
        self.xray.assert_not_called()
        self.update(allowed_protocols=['vless'], enabled=True, exhausted=False)
        change = dict(used_up=100, vless=[dict(port=21001, uuid='other')])
        self.assertIn('已被占用', self.add('vless').get_data(as_text=True))
        self.apply.assert_not_called()
        change = dict(used_up=200)
        self.add('vless', port=21002)
        tenant = self.read()[0]
        self.assertEqual(tenant['used_up'], 200)
        self.assertEqual(len(tenant['vless']), 2)

    def test_exhausted_stats_ports_do_not_install_or_save(self):
        # The requested UDP listener is free but every possible stats listener is busy.
        self.panel['_port_free'].side_effect = lambda port, *a, **kw: port == PORTS['hy2']
        self.assertIn('没有可用的 Hysteria2 统计端口', self.add('hy2').get_data(as_text=True))
        self.panel['_port_free'].side_effect = lambda port, *a, **kw: port == PORTS['vless']
        self.assertIn('没有可用的统计端口', self.add('vless').get_data(as_text=True))
        self.apply.assert_not_called()
        tenant = self.read()[0]
        self.assertNotIn('api_port', tenant)
        self.assertFalse(tenant['hy2'] or tenant['vless'])

    def test_key_generation_fails_closed_and_handles_xray_labels(self):
        for rc, out in ((1, 'PrivateKey: confidential\nPassword: key'), (0, 'PrivateKey: confidential'),
                        (0, 'PrivateKey: \nPublicKey: pub')):
            self.xray.return_value = Mock(returncode=rc, stdout=out, stderr='')
            html = self.add('vless').get_data(as_text=True)
            self.assertIn('生成 REALITY 密钥失败', html)
            self.assertNotIn('confidential', html)
            self.assertEqual(self.read()[0]['vless'], [])
        self.apply.assert_not_called()
        for out in ('Private key: priv\nPublic key: pub', 'PrivateKey: priv\nPassword: pub'):
            self.xray.return_value = Mock(returncode=0, stdout=out, stderr='')
            self.assertEqual(self.panel['gen_reality_keys'](), ('priv', 'pub'))

    def test_check_listener_ranges(self):
        html = self.page()
        for kind, low, high in (('vless', 21000, 21999), ('hy2', 30000, 30999)):
            self.assertIn('min="21000" max="30999" data-lo="%d" data-hi="%d"' % (low, high), html)
            for port in (20999, 22000, 29999, 31000):
                self.assertIn('端口必须在', self.add(kind, port=port).get_data(as_text=True))
        self.assertIn('有效的 SNI', self.add('hy2', sni='invalid\ndomain').get_data(as_text=True))
        self.apply.assert_not_called()

    def test_both_pools_allow_same_number_for_different_transports(self):
        for port in (21001, 30001):
            for kind in PORTS:
                self.add(kind, port=port)
        tenant = self.read()[0]
        for kind in PORTS:
            self.assertEqual([n['port'] for n in tenant[kind]], [21001, 30001])
        self.assertEqual([h['listen'] for h in tenant['hy2']], ['127.0.0.1:31001','127.0.0.1:31002'])
        self.assertEqual(self.apply.call_count, 4)

    def test_default_slots_are_per_protocol_and_cannot_be_overridden_by_tenant(self):
        for kind, port in PORTS.items():
            self.add(kind)
            html = self.add(kind, port=port + 1).get_data(as_text=True)
            self.assertIn('>2 / 2</span>', html)
            self.assertIn('已达上限', html)
            self.assertEqual(html.count('>复制订阅</button>'), len(PORTS))
            self.assertNotIn(MODALS[kind], html)
            denied = self.add(kind, port=port + 2, node_limits='1000', limit_vless=1000, limit_hy2=1000)
            self.assertEqual(denied.status_code, 403)
            self.assertIn('已达上限', denied.json['msg'])
            self.assertEqual(len(self.read()[0][kind]), 2)
        self.assertEqual(self.apply.call_count, 4)

    def test_configured_limits_preserve_existing_nodes_pause_holds_slot_delete_releases(self):
        self.update(node_limits={'vless': 1, 'hy2': 3})
        self.add('vless')
        paused = self.client.post(URL + 'toggle/vless/21001', data={'enabled': '0', 'request_id': '1' * 32})
        self.assertFalse(paused.json['enabled'])
        self.assertEqual(self.add('vless', port=21002).status_code, 403)
        self.client.post(URL + 'del/vless/21001')
        self.assertIn('>1 / 1</span>', self.add('vless', port=21002).get_data(as_text=True))
        for port in (30001, 30002, 30003):
            self.add('hy2', port=port)
        self.update(node_limits={'vless': 0, 'hy2': 1})
        html = self.page()
        self.assertIn('>3 / 1</span>', html)
        self.assertIn('已超上限', html)
        self.assertNotIn('/tenant/add/', html)
        self.assertEqual(self.add('hy2', port=30004).status_code, 403)
        self.assertEqual([n['port'] for n in self.read()[0]['hy2']], [30001, 30002, 30003])

    def test_node_limit_bounds_missing_keys_and_malformed_records(self):
        self.update(node_limits={'hy2': 1000})
        html = self.page()
        self.assertIn('>0 / 2</span>', html)
        self.assertIn('>0 / 1000</span>', html)
        for limits in (None, [], {'hy2': 0}, {'hy2': True}, {'hy2': -1}, {'hy2': 1001}, {'hy2': '3'}):
            with self.subTest(limits=limits):
                self.update(node_limits=limits)
                self.assertNotIn(MODALS['hy2'], self.page())
                self.assertEqual(self.add('hy2').status_code, 403)
        self.apply.assert_not_called()
        self.panel['_port_free'].assert_not_called()

    def test_last_slot_and_cross_tenant_port_are_rechecked_after_lock(self):
        lock = self.panel['_lock']

        @contextlib.contextmanager
        def changed():
            with lock():
                tenants = self.read()
                tenants[target].update(fields)
                self.save(tenants)
                yield

        self.panel['_lock'] = changed
        for kind, port in PORTS.items():
            target = 0
            fields = {'node_limits': {kind: 1}, kind: [dict(id='new', port=port+1)]}
            self.assertEqual(self.add(kind).status_code, 403)
            self.update(node_limits={}, **{kind: []})
            target = 1
            fields = {kind: [dict(id='other', port=port)]}
            html = self.add(kind).get_data(as_text=True)
            self.assertIn('已被占用', html)
            self.assertFalse(self.read()[0][kind])
        self.apply.assert_not_called()
        self.panel['_port_free'].assert_not_called()

    def test_other_tenant_reserves_only_same_transport_until_deleted(self):
        check = self.panel['check_port']
        for kind, port in PORTS.items():
            tenants = self.read()
            other = tenants[1]
            other[kind] = [dict(id='other', port=port)]
            for state in ('paused', 'expired', 'exhausted'):
                other[kind][0]['enabled'] = state != 'paused'
                other.update(expired=state == 'expired', exhausted=state == 'exhausted')
                self.save(tenants)
                self.assertIn('已被占用', self.add(kind).get_data(as_text=True))
                # Check the opposite transport independently of the fixed UI ranges.
                self.assertEqual(check(tenants, port, tcp=kind == 'hy2', udp=kind == 'vless'), port)
            other[kind].clear()
            self.save(tenants)
            self.add(kind)
            self.assertEqual(self.read()[0][kind][0]['port'], port)
        self.assertEqual(self.apply.call_count, len(PORTS))


if __name__ == '__main__':
    unittest.main()
