"""Flask integration with temporary panel data and mocked system commands."""
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, mock_open, patch

import speed_history


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://panel.example:15432'
HEADERS = {'X-HuiLang-Admin': '1', 'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin'}
RULES = '''Status: active
     To                         Action      From
     --                         ------      ----
[ 1] 15432/tcp                  ALLOW IN    Anywhere  # Panel
[ 2] Anywhere                   DENY IN     192.0.2.9
[ 3] 22/tcp                     LIMIT IN    Anywhere
[ 4] 15432/tcp (v6)             ALLOW IN    Anywhere (v6)
[ 5] Anywhere (v6)              REJECT IN   2001:db8::5
[ 6] 443/tcp                    ALLOW OUT   Anywhere
'''


class AdminAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.main_dir = root / 'main'
        cls.main_dir.mkdir()
        cls.main = dict(__name__='test_main', __file__=str(ROOT / 'app.py'))
        code = (ROOT / 'app.py').read_text().replace('/opt/huilang/', str(root) + '/')
        with patch.object(threading.Thread, 'start'), patch.object(sys, 'path', list(sys.path)):
            exec(compile(code, 'app.py', 'exec'), cls.main)
        cls.main['app'].testing = True
        cls.main['_auth'] = lambda: ('admin', 'hash', '')
        cls.main['_def_panel_port']['v'] = 15432

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.client = self.main['app'].test_client()
        self.tasks = self.main['panel_tasks']
        self.guard = self.main['fail2ban_admin']
        self.policy = self.main['limit_firewall']
        switch = patch.dict(self.main, LIMIT_SWITCH_LOCK=str(Path(tmp.name) / 'switch.lock'))
        switch.start()
        self.addCleanup(switch.stop)
        lock_path = patch.object(self.main['node_firewall'], '_LOCK', str(Path(tmp.name) / 'ufw.lock'))
        lock_path.start()
        self.addCleanup(lock_path.stop)
        self.info = dict(base=59310, enabled=False, active=False, source='', warning='')
        status = patch.object(self.policy, 'status', side_effect=lambda: self.info.copy())
        status.start()
        self.addCleanup(status.stop)
        db = patch.object(self.tasks, 'DB_PATH', Path(tmp.name) / 'tasks.sqlite3')
        db.start()
        self.addCleanup(db.stop)
        command = patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, RULES, ''))
        self.run = command.start()
        self.addCleanup(command.stop)

    def login(self):
        with self.client.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time(), auth_tag=self.main['_auth_tag'](*self.main['_auth']()))

    def post(self, endpoint, headers=HEADERS, **params):
        return self.client.post(self.main['PANEL_PREFIX'] + '/' + endpoint, base_url=ORIGIN,
                                headers=headers, environ_base={'REMOTE_ADDR': '198.51.100.1'}, **params)

    def test_dashboard_service_status_is_cached_and_read_only(self):
        units = ('huilang-hysteria@demo.service loaded active running Demo\n'
                 'huilang-hysteria@other.service loaded failed failed Other\n'
                 'fail2ban.service loaded active running Fail2ban\n')
        self.run.side_effect = [subprocess.CompletedProcess([], 0, units, ''),
                                subprocess.CompletedProcess([], 0, RULES, '')]
        with patch.dict(self.main['_service_cache'], until=0):
            for _ in range(2):
                self.assertEqual(self.main['_service_states'](),
                                 dict(hy2='failed', fail2ban='active', ufw='active'))
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args_list[0].args[0][:2], ['systemctl', 'list-units'])
        self.assertEqual(self.run.call_args_list[1].args[0], ['ufw', 'status'])

    def test_dashboard_unknown_state_does_not_imply_service_stopped(self):
        self.run.side_effect = [subprocess.TimeoutExpired('systemctl', 2), FileNotFoundError(), OSError()]
        with patch.dict(self.main['_service_cache'], until=0), patch.dict(self.main['_xray_run_cache'], t=0):
            self.assertEqual(self.main['_service_states'](),
                             dict(hy2='unknown', fail2ban='unknown', ufw='missing'))
            self.assertIsNone(self.main['_xray_running']())

    def test_dashboard_speed_is_lightweight_and_uses_elapsed_time(self):
        self.login()
        counters = Mock(side_effect=[{'eth0': (100, 200), 'eth1': (20, 10)},
                                     {'eth0': (300, 250), 'eth1': (70, 35)},
                                     {'eth0': (300, 250), 'eth1': (70, 35)}])
        with patch.dict(self.main, _speed_cache={'t': None}, _speed_history=speed_history.History(), _nic_bytes=counters,
                        gather_status=Mock(side_effect=AssertionError('heavy probe'))), \
                patch.object(time, 'monotonic', return_value=100) as now:
            previous = self.main['_prev_status'].copy()
            self.assertEqual(self.post('status/speed').json['history'], [])
            counters.assert_not_called()
            self.main['_speed_sample']()
            first = self.post('status/speed')
            self.assertTrue(first.cache_control.no_store)
            self.assertEqual(first.json['netIO'], dict(up=None, down=None))
            self.assertEqual(first.json['history'][0][2:], [None, None])
            now.return_value += 1.25
            self.main['_speed_sample']()
            now.return_value += .25
            result = self.post('status/speed', query_string={'since': first.json['cursor']}).json
            self.assertEqual((result['sample_ms'], result['age_ms']), (101250, 250))
            self.assertEqual(result['netIO'], dict(up=60, down=200))
            self.assertFalse(result['reset'])
            self.assertEqual(len(result['history']), 1)
            self.assertEqual(result['history'][0][2:], [60, 200])
            self.assertEqual(self.main['_network_snapshot']()['netTraffic'], dict(sent=285, recv=370))
            now.return_value += .75
            self.main['_speed_sample']()
            self.assertEqual(self.post('status/speed').json['netIO'], dict(up=0, down=0))
            now.return_value += 4
            stale = self.post('status/speed').json
            self.assertEqual(stale['netIO'], dict(up=None, down=None))
            self.assertEqual(len(stale['history']), 3)
            self.assertEqual(counters.call_count, 3)
            self.assertEqual(previous, self.main['_prev_status'])
            self.run.assert_not_called()

    def test_dashboard_speed_counters_reset_and_gaps_require_new_baseline(self):
        series = [
            (20, {'a': (10, 20), 'b': (20, 40)}, None),
            (21, {'a': (5, 20), 'b': (60, 80)}, None),  # reset masked by other NIC
            (22, {'a': (6, 21), 'b': (61, 82)}, (3, 2)),
            (23, {'a': (7, 22)}, None),
            (24, {}, None),  # failed read
            (25, {'a': (50000, 70000)}, None),
            (26, {'a': (50005, 70006)}, (6, 5)),
            (90, {'a': (90000, 80000)}, None),  # collector paused
            (1, {'a': (90001, 80001)}, None),  # clock reset
            (2, {'a': (90003, 80004)}, (3, 2)),
        ]
        with patch.dict(self.main, _speed_cache={'t': None}, _speed_history=speed_history.History(), _nic_bytes=Mock()), \
                patch.object(time, 'monotonic') as now:
            for t, snapshot, expected in series:
                now.return_value = t
                self.main['_nic_bytes'].return_value = snapshot
                up, down = expected or (None, None)
                self.main['_speed_sample']()
                self.assertEqual(self.main['_network_snapshot']()['netIO'], dict(up=up, down=down), t)

    def test_dashboard_speed_simultaneous_tabs_share_one_sample(self):
        barrier = threading.Barrier(6, timeout=5)
        counters = Mock(return_value={'eth0': (50, 80)})

        def sample(_):
            barrier.wait()
            return self.main['_network_snapshot'](include_history=True)

        with patch.dict(self.main, _speed_cache={'t': 10, 'nic': {'eth0': (30, 50)}},
                        _speed_history=speed_history.History(), _nic_bytes=counters), \
                patch.object(time, 'monotonic', return_value=11), \
                ThreadPoolExecutor(max_workers=6) as pool:
            self.main['_speed_sample']()
            results = list(pool.map(sample, range(6)))
            counters.assert_called_once_with()
            self.assertEqual(results, [results[0]] * 6)
            self.assertEqual(results[0]['netIO'], dict(up=30, down=20))
            self.assertEqual(results[0]['history'][0][2:], [30, 20])

    def test_dashboard_history_after_six_minutes_without_clients(self):
        self.login()
        ticks = iter(range(1, 362))
        def advance(delay):
            self.assertEqual(delay, 1)
            now.return_value = next(ticks)

        with patch.dict(self.main, _speed_cache={'t': None}, _speed_history=speed_history.History(),
                        _nic_bytes=lambda: {'eth0': (now.return_value * 50, now.return_value * 5)}), \
                patch.object(time, 'monotonic', return_value=0) as now, patch.object(time, 'sleep', advance):
            with self.assertRaises(StopIteration):
                self.main['_speed_loop']()
            points = self.post('status/speed').json['history']
            self.assertEqual([p[0] for p in points], list(range(61000, 361001, 1000)))
            self.assertTrue(all(p[2:] == [5, 50] for p in points))

    def test_dashboard_skips_loopback_and_rejects_incomplete_nic_snapshot(self):
        sample = ('header\nheader\n  lo: 999 0 0 0 0 0 0 0 999\n'
                  '  eth0: 12 0 0 0 0 0 0 0 45\n')
        for suffix, expected in [('', {'eth0': (12, 45)}), ('eth1: error\n', {})]:
            with patch('builtins.open', mock_open(read_data=sample + suffix)) as read:
                self.assertEqual(self.main['_nic_bytes'](), expected)
                read.assert_called_once_with('/proc/net/dev')

    def test_speed_history_always_runs_and_http_does_not_touch_billing(self):
        self.login()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = speed_history.Archive(root / 'main.sqlite3', root / 'speed-settings.json')
            history = archive.history('nic')
            counters = Mock(side_effect=lambda: {'eth0': (now.return_value * 50, now.return_value * 5)})
            with patch.dict(self.main, _speed_archive=archive, _speed_history=history, _nic_bytes=counters,
                            LIMIT_DATA_DIR=str(root), _speed_cache={'t': None}), \
                    patch.object(self.main['billing'], 'save', side_effect=AssertionError('billing write')), \
                    patch.object(time, 'monotonic', return_value=100) as now:
                get = self.post('speed/settings', json={'action': 'get'})
                self.assertTrue(get.cache_control.no_store)
                self.assertEqual((get.json['retention'], get.json['bytes']), (86400, 0))
                self.assertNotIn('background', get.json)
                for data in [dict(action='clear', stream='other'), dict(action='save', retention=30, background=True),
                             dict(action='save', retention=300, background=0), dict(action='save', retention='300', background=False)]:
                    self.assertEqual(self.post('speed/settings', json=data).status_code, 400)
                self.assertFalse(archive.config.exists())
                result = self.post('speed/settings', json=dict(action='save', retention=1800))
                self.assertEqual(result.json['retention'], 1800)
                for query in [dict(span=9), dict(span=605000), dict(span='10', points=1001), dict(span=300, end='nan')]:
                    self.assertEqual(self.post('status/speed', query_string=query).status_code, 400)
                self.assertEqual(self.post('status/speed?span=86400').json['retention'], 1800)
                self.assertEqual(self.post('status/speed').json['sample_interval'], 1)
                ticks = iter(range(101, 108))
                with patch.object(time, 'sleep', side_effect=lambda delay: setattr(now, 'return_value', next(ticks))):
                    with self.assertRaises(StopIteration):
                        self.main['_speed_loop']()
                self.assertEqual(counters.call_count, 8)
                self.assertEqual(self.main['_speed_cache']['t'], 107)
                archive.flush()
                self.assertGreater(self.post('speed/settings', json={'action':'get'}).json['bytes'], 0)
                before = self.post('status/speed?span=300').json
                self.assertEqual([row[2:] for row in before['history']], [[None, None]] + [[5, 50]] * 7)
                self.assertTrue(self.post('speed/settings', json={'action':'clear'}).json['ok'])
                after = self.post('status/speed?span=300').json
                self.assertNotEqual(before['generation'], after['generation'])
                self.assertFalse(after['history'])
                self.assertEqual(counters.call_count, 8)
        self.run.assert_not_called()

    def test_nic_period_uses_sampler_without_touching_speed_history_or_billing(self):
        self.login()
        nic = Mock(return_value={'eth0': (100, 200)})
        archive = speed_history.History()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(self.main, _nic_meter=self.main['nic_traffic'].Meter(Path(tmp) / 'nic.json'),
                           _speed_cache={'t': None}, _speed_history=archive, _nic_bytes=nic), \
                patch.object(self.main['billing'], 'save', side_effect=AssertionError('billing write')), \
                patch.object(time, 'monotonic', return_value=100) as mono, \
                patch.object(time, 'time', return_value=int(time.time()) // 60 * 60 + 59) as wall:
            response = self.post('nic/settings', json={'action': 'get'})
            self.assertTrue(response.cache_control.no_store)
            status = response.json['nicPeriod']
            self.assertEqual(status['mode'], 'boot')
            at = self.main['clock'].stamp(wall.return_value + 1)[11:16]
            payload = dict(action='save', mode='daily', at=at, revision=status['revision'])
            self.assertEqual(self.post('nic/settings', json=payload).status_code, 400)  # no sample yet
            self.main['_speed_sample']()
            for extra in [{'day': 1}, {'at': '24:00'}, {'revision': 'stale'}, {'mode': 'weekly', 'day': True}]:
                self.assertEqual(self.post('nic/settings', json={**payload, **extra}).status_code, 400)
            saved = self.post('nic/settings', json=payload).json
            self.assertEqual(saved['netTraffic'], dict(sent=200, recv=100))
            self.assertEqual(saved['nicPeriod']['next'], self.main['clock'].stamp(wall.return_value + 1))
            self.assertEqual(nic.call_count, 1)
            for i in (1, 2):
                mono.return_value += 1
                wall.return_value += 1
                nic.return_value = {'eth0': (100 + 15 * i, 200 + 20 * i)}
                self.main['_speed_sample']()
                data = self.main['_network_snapshot']()
                self.assertEqual(data['netTraffic'], dict(sent=20 * (i - 1), recv=15 * (i - 1)))
                self.assertEqual(data['netIO'], dict(up=20, down=15))
            speed = self.post('status/speed').json
            self.assertNotIn('nicPeriod', speed)
            self.assertEqual(len(speed['history']), 3)
            self.assertEqual(self.post('nic/settings', json=payload).status_code, 400)
            reset = dict(action='save', mode='boot', revision=data['nicPeriod']['revision'])
            self.assertEqual(self.post('nic/settings', json=reset).json['netTraffic'], dict(sent=240, recv=130))
            self.assertEqual(nic.call_count, 3)
        self.run.assert_not_called()

    def test_requires_admin_and_same_origin(self):
        paths = ['status/speed','speed/settings','nic/settings','tasks/list','tasks/change','fail2ban/status','fail2ban/manage','firewall/list',
                 'timezone/options','timezone/preview','timezone/change',
                 'firewall/enable/preview','firewall/enable','firewall/reconcile',
                 'update/check','update/seen','update/start','update/status',
                 'firewall/limit','firewall/limit/change','admin/limit_toggle','logs/access',
                 'admin/add','admin/protocols/demo','admin/node_stats/demo','inbound/add','hy2node/add',
                 'admin/billing','admin/usage','admin/setquota/demo','admin/reset/demo','admin/delete/demo','user/reset_traffic/demo',
                  'fail2ban/config','fail2ban/config/save','user/subscription','disk/scan','disk/policy','disk/clean',
                 'firewall/listeners','firewall/block','firewall/allow','firewall/comment','firewall/delete',
                 'admin/performance','vps/history','vps/clear','vps/line','vps/speed','vps/unlock']
        for path in paths:
            self.assertEqual(self.post(path).status_code, 302)
        self.login()
        for path in paths:
            for headers in ({}, dict(HEADERS, Origin='https://other.example:15432'),
                            {**HEADERS, 'Sec-Fetch-Site': 'cross-site'}):
                self.assertEqual(self.post(path, headers).status_code, 403)
        self.run.assert_not_called()

    def test_performance_switches_validate_save_and_rollback(self):
        self.login()
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / 'performance.json'
            perf = self.main['performance']
            render = lambda flash_msg, flash_type, patch_name=None: (
                '<div class="wrap"></div>', {'nodes': [], 'hy2': []})
            sniff = Mock(return_value=True)
            marker = Mock()
            with patch.dict(self.main, _render_panel=render,
                            _main_config_set_sniffing=sniff,
                            _touch_limit_sync_marker=marker), \
                    patch.object(perf, 'CONFIG', cfg), \
                    patch.object(perf, 'apply_bbr') as bbr, \
                    patch.object(perf, 'apply_gogc') as gogc:
                self.assertEqual(self.post('admin/performance', data={'bbr': ['1', '1']}).status_code, 400)
                bbr.assert_not_called()
                response = self.post('admin/performance', data={})
                self.assertEqual(response.status_code, 200)
                self.assertIn('未变化', response.json['msg'])
                bbr.assert_not_called()

                response = self.post('admin/performance', data={'bbr': '1'})
                self.assertTrue(response.json['ok'])
                bbr.assert_called_once_with(True)
                self.assertTrue(perf.settings()['bbr'])
                self.assertIn('BBR 已开启', response.json['msg'])

                bbr.reset_mock()
                response = self.post('admin/performance')
                bbr.assert_called_once_with(False)
                self.assertFalse(perf.settings()['bbr'])
                self.assertIn('BBR 已关闭', response.json['msg'])

                gogc.reset_mock()
                response = self.post('admin/performance', data={'gogc': '100'})
                gogc.assert_called_once_with(100)
                self.assertEqual(perf.settings()['gogc'], 100)
                self.assertIn('GOGC 已设为 100', response.json['msg'])

                response = self.post('admin/performance', data={'gogc': '999'})
                self.assertEqual(response.status_code, 400)

                sniff.reset_mock()
                marker.reset_mock()
                response = self.post('admin/performance', data={'sniffing_off': '1'})
                sniff.assert_called_once_with(False)
                marker.assert_called_once_with()
                self.assertTrue(perf.settings()['sniffing_off'])
                self.assertIn('嗅探 已关闭', response.json['msg'])
                sniff.reset_mock()
                response = self.post('admin/performance')
                sniff.assert_called_once_with(True)
                self.assertFalse(perf.settings()['sniffing_off'])

                calls = []
                def flaky(enabled):
                    calls.append(enabled)
                    if enabled:
                        raise RuntimeError('boom')
                bbr.reset_mock()
                bbr.side_effect = flaky
                response = self.post('admin/performance', data={'bbr': '1'})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(calls, [True, False])
                self.assertFalse(perf.settings()['bbr'])
                self.assertIn('boom', response.json['msg'])

    def test_performance_ipv6_switch_validates_and_rolls_back(self):
        self.login()
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / 'performance.json'
            perf = self.main['performance']
            render = lambda flash_msg, flash_type, patch_name=None: (
                '<div class="wrap"></div>', {'nodes': [], 'hy2': []})
            payload = {'bbr': '0', 'gogc': '50', 'sniffing_off': '0', 'ipv6': '1'}
            with patch.dict(self.main, _render_panel=render,
                            _main_config_set_sniffing=Mock(return_value=True),
                            _touch_limit_sync_marker=Mock()), \
                    patch.object(perf, 'CONFIG', cfg), \
                    patch.object(perf, 'apply_bbr') as bbr, \
                    patch.object(perf, 'apply_gogc') as gogc, \
                    patch.object(perf, 'apply_ipv6') as ipv6:
                response = self.post('admin/performance', data={**payload, 'ipv6': '0'})
                self.assertEqual(response.status_code, 200)
                ipv6.assert_called_once_with(False)
                self.assertFalse(perf.settings()['ipv6'])
                self.assertIn('IPv6 已禁用', response.json['msg'])
                bbr.assert_not_called()
                gogc.assert_not_called()

                ipv6.reset_mock()
                response = self.post('admin/performance', data=payload)
                ipv6.assert_called_once_with(True)
                self.assertTrue(perf.settings()['ipv6'])
                self.assertIn('IPv6 已启用', response.json['msg'])

                self.assertEqual(
                    self.post('admin/performance', data={**payload, 'ipv6': 'maybe'}).status_code, 400)

                response = self.post('admin/performance', data={**payload, 'ipv6': '0'})
                self.assertTrue(response.json['ok'])
                ipv6.reset_mock()
                response = self.post('admin/performance',
                                     data={k: v for k, v in payload.items() if k != 'ipv6'})
                self.assertEqual(response.status_code, 200)
                self.assertIn('未变化', response.json['msg'])
                ipv6.assert_not_called()
                self.assertFalse(perf.settings()['ipv6'])

                calls = []
                def flaky(enabled):
                    calls.append(enabled)
                    if enabled:
                        raise RuntimeError('boom')
                ipv6.reset_mock()
                ipv6.side_effect = flaky
                response = self.post('admin/performance', data=payload)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(calls, [True, False])
                self.assertFalse(perf.settings()['ipv6'])
                self.assertIn('boom', response.json['msg'])

    def test_main_config_sniffing_updates_only_vless_inbounds(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'config.json'
            path.write_text(json.dumps({'inbounds': [
                {'protocol': 'vless', 'port': 443, 'settings': {},
                 'sniffing': {'enabled': True, 'destOverride': ['http', 'tls']}},
                {'protocol': 'dokodemo-door', 'port': 10185,
                 'sniffing': {'enabled': False}},
            ]}))
            def write_restart(cfg):
                path.write_text(json.dumps(cfg))
                return True, None
            restart = Mock(side_effect=write_restart)
            with patch.dict(self.main, CONFIG_PATH=str(path), write_config_and_restart=restart):
                self.assertTrue(self.main['_main_config_set_sniffing'](False))
                updated = json.loads(path.read_text())
                self.assertNotIn('sniffing', updated['inbounds'][0])
                self.assertEqual(updated['inbounds'][1]['sniffing'], {'enabled': False})
                self.assertTrue(self.main['_main_config_set_sniffing'](True))
                updated = json.loads(path.read_text())
                self.assertEqual(updated['inbounds'][0]['sniffing'],
                                 {'enabled': True, 'destOverride': ['http', 'tls']})
                self.assertFalse(self.main['_main_config_set_sniffing'](True))
                self.assertEqual(restart.call_count, 2)

    def test_performance_form_state_reads_current_sniffing_counts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            limit = root / 'limit'
            (limit / 'xray').mkdir(parents=True)
            main_config = root / 'config.json'
            main_config.write_text(json.dumps({'inbounds': [
                {'protocol': 'vless', 'port': 443, 'sniffing': {'enabled': True}},
                {'protocol': 'vless', 'port': 444},
                {'protocol': 'dokodemo-door', 'port': 10185, 'sniffing': {'enabled': True}},
            ]}))
            (limit / 'xray' / 'ten.json').write_text(json.dumps({'inbounds': [
                {'protocol': 'vless', 'port': 21001, 'sniffing': {'enabled': False}},
                {'protocol': 'vless', 'port': 21002, 'sniffing': {'enabled': True}},
            ]}))
            sniffing = {
                'main_total': 2, 'main_enabled': 1,
                'tenant_total': 2, 'tenant_enabled': 1, 'errors': []}
            expected = {'bbr': True, 'gogc': 100, 'sniffing_off': False, 'ipv6': True}
            with patch.dict(self.main, CONFIG_PATH=str(main_config), LIMIT_DATA_DIR=str(limit / 'data')), \
                    patch.object(self.main['performance'], 'form_state', return_value=expected) as form_state:
                data = self.main['_performance_form_state']()
            self.assertEqual(data, expected)
            form_state.assert_called_once_with(sniffing)

    def test_vps_diagnostics_endpoints_use_module_results_and_history(self):
        self.login()
        vps = self.main['vps_test']
        history = {'line': [{'kind': 'line', 'at': 1}], 'speed': [], 'unlock': []}
        def lookup(kind=None):
            return history if kind is None else history.get(kind, [])
        with patch.dict(self.main, _vps_ipv6_allowed=lambda: True), \
                patch.object(vps, 'history', side_effect=lookup), \
                patch.object(vps, 'run_line', return_value={'kind': 'line', 'at': 2}) as line, \
                patch.object(vps, 'run_speed', return_value={'kind': 'speed', 'at': 3}) as speed, \
                patch.object(vps, 'run_unlock', return_value={'kind': 'unlock', 'at': 4}) as unlock, \
                patch.object(vps, 'clear_history') as clear:
            response = self.post('vps/history', data='{}', content_type='application/json')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json['ipv6'], True)
            self.assertEqual(response.json['line'], history['line'])
            response = self.post('vps/line', data=json.dumps({'action': 'run', 'families': '4,6'}),
                                 content_type='application/json')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json['result']['at'], 2)
            line.assert_called_once_with('4,6', True)
            response = self.post('vps/speed', data=json.dumps({'action': 'run', 'family': '4'}),
                                 content_type='application/json')
            self.assertEqual(response.status_code, 200)
            speed.assert_called_once_with('4', True)
            response = self.post('vps/unlock', data=json.dumps({'action': 'run', 'family': '4'}),
                                 content_type='application/json')
            self.assertEqual(response.status_code, 200)
            unlock.assert_called_once_with('4', True)
            response = self.post('vps/clear', data=json.dumps({'kind': 'line'}),
                                 content_type='application/json')
            self.assertEqual(response.status_code, 200)
            clear.assert_called_once_with('line')

    def test_home_ip_info_uses_configured_v4_and_hides_disabled_v6(self):
        perf = self.main['performance']
        with patch.dict(self.main, _server_addr=lambda: '203.0.113.8'), \
                patch.object(perf, 'settings', return_value={'ipv6': True}), \
                patch.object(perf, 'ipv6_status',
                             return_value={'addresses': ['240e::1'], 'kernel_enabled': True}):
            info = self.main['_home_ip_info']()
        self.assertEqual(info, {'v4': '203.0.113.8', 'v6': ['240e::1'], 'show_v6': True})
        with patch.dict(self.main, _server_addr=lambda: '203.0.113.8'), \
                patch.object(perf, 'settings', return_value={'ipv6': False}), \
                patch.object(perf, 'ipv6_status',
                             return_value={'addresses': ['240e::1'], 'kernel_enabled': True}):
            info = self.main['_home_ip_info']()
        self.assertFalse(info['show_v6'])
        self.assertEqual(info['v6'], [])

    def test_timezone_preview_confirmation_and_stale_forms(self):
        self.login()
        host = self.main['timezone_admin']
        zone = ['UTC']
        writes = []

        def timedate(*args):
            if args == ('list-timezones',):
                return 'Asia/Shanghai\nAsia/Tokyo\n../path\n--help'
            if args == ('show', '--property=NTPSynchronized', '--value'):
                return 'yes'
            if args == ('show', '--property=Timezone', '--value'):
                return zone[0]
            self.assertEqual(args, ('set-timezone', 'Asia/Shanghai'))
            writes.append(args)
            zone[0] = args[1]

        with patch.object(host, '_timedate', side_effect=timedate), patch.object(host, '_sync_cache', (0, None)), \
                patch.object(host.clock, 'zone', side_effect=lambda: host.clock.ZoneInfo(zone[0])), \
                patch.object(self.main['disk_admin'], 'MAIN', self.main_dir), \
                patch.object(self.tasks, 'refresh_timezone', wraps=self.tasks.refresh_timezone) as sync:
            options = self.post('timezone/options').json
            self.assertEqual(options['zones'], ['Asia/Shanghai', 'Asia/Tokyo', 'UTC'])
            self.assertTrue(options['current']['synced'])
            data = self.post('timezone/preview', json={'zone':'Asia/Shanghai'}).json
            self.assertEqual(data['current']['zone'], 'UTC')
            self.assertEqual(data['target']['label'], 'Asia/Shanghai（UTC+08:00）')
            params = dict(zone='Asia/Shanghai', previous='UTC', confirm=True)
            for bad in ({'zone':'../path'}, {'zone':'America/Chicago'}, {'zone':'--help'}, {'zone':1},
                        {'previous':'Asia/Tokyo'}, {'confirm':False}, {'confirm':1}, {'command':'test'}):
                self.assertEqual(self.post('timezone/change', json=dict(params, **bad)).status_code, 400)
            self.assertEqual(writes, [])
            sync.assert_not_called()
            result = self.post('timezone/change', json=params).json
            self.assertTrue(result['ok'], result)
            self.assertEqual(result['current']['zone'], zone[0])
            self.assertEqual(sync.call_count, 2)
            self.assertEqual(self.post('timezone/change', json=params).status_code, 400)
            self.assertEqual(len(writes), 1)
            stale = dict(action='add', kind='firewall_save', schedule='daily', at='08:00', expected_zone='UTC')
            self.assertIn('时区已变化', self.post('tasks/change', json=stale).json['msg'])
            self.assertEqual(self.tasks.snapshot()['tasks'], [])
        self.run.assert_not_called()

    def test_online_update_requires_review_and_explicit_confirmation(self):
        self.login()
        updates = self.main['panel_update']
        target = 'v2.0.0'
        release = dict(latest=target, digest='a'*64, revision='b'*64, notes='升级说明')
        params = dict(version=target, revision=release['revision'], confirm=True)
        with tempfile.TemporaryDirectory() as d, patch.object(updates, 'MAIN', Path(d)), \
                patch.object(updates, 'CURRENT', 'v1.9.1'), patch.object(updates, '_latest', return_value=release):
            (Path(d) / 'VERSION').write_text('v1.9.1')
            self.assertTrue(self.post('update/check', json={}).json['unread'])
            self.assertEqual(self.post('update/start', json=params).status_code, 400)
            self.assertEqual(self.post('update/seen', json={'version': target}).status_code, 200)
            data = self.post('update/check', json={'refresh': True}).json
            self.assertFalse(data['unread'])
            self.assertEqual(data['notes'], '升级说明')
            for change in ({'confirm': 1}, {'confirm': False}, {'version': 'main'}, {'revision': 'stale'},
                           {'url': 'https://example.org'}, {'command': 'test'}):
                self.assertEqual(self.post('update/start', json=dict(params, **change)).status_code, 400)
            self.run.assert_not_called()
            self.assertEqual(self.post('update/start', json=params).json['job']['status'], 'queued')
            self.assertEqual(self.post('update/start', json=params).status_code, 400)
            self.assertEqual(self.post('update/status').json['job']['target'], target)
            self.run.assert_called_once()
            self.assertEqual(self.run.call_args.args[0], ['systemctl','start','--no-block','huilang-update.service'])

    def test_retired_routes_and_filters_are_not_accepted(self):
        self.login()
        for path in ('fwd/add', 'fwd/toggle/demo', 'fwd/delete/demo'):
            self.assertEqual(self.post(path).status_code, 404)
        self.assertEqual(self.post('admin/usage', json={'scope':'fwd'}).status_code, 400)
        for data in ({'group':'other'}, {'source':'firewall'}):
            self.assertEqual(self.post('logs/access', json=data).status_code, 400)
        self.run.assert_not_called()

    def test_disk_management_and_scheduled_scope(self):
        self.login()
        disk = self.main['disk_admin']
        with tempfile.TemporaryDirectory() as d, patch.object(disk, 'MAIN', Path(d)), \
                patch.object(disk, 'scan', return_value={'items':[]}), \
                patch.dict(disk.HANDLERS, temp=lambda cfg, clean:dict(count=2, bytes=40)), \
                patch.object(disk, 'volumes', return_value=[]):
            self.assertEqual(self.post('disk/scan').json['items'], [])
            cfg = dict(disk.DEFAULTS, temp_hours=48)
            self.assertTrue(self.post('disk/policy',json=cfg).json['ok'])
            payload = dict(items=['temp'],policy=cfg)
            self.assertEqual(self.post('disk/clean',json=payload).status_code,400)
            self.assertFalse(self.post('disk/clean',json=dict(payload, confirm=True)).json['result']['failed'])
            task = dict(action='add',kind='disk_cleanup',schedule='now',items=['temp'])
            for bad in (dict(task,items=['system']),dict(task,kind='cert_renew'),dict(task,items=None)):
                self.assertEqual(self.post('tasks/change',json=bad).status_code,400)
            self.assertTrue(self.post('tasks/change',json=task).json['ok'])
            self.assertEqual(self.tasks.snapshot()['tasks'][0]['items'],['temp'])
            self.tasks.run_due()
            self.assertEqual([e['source'] for e in disk._history()],['计划任务','手动清理'])

    def test_log_policy_endpoint(self):
        self.login()
        disk = self.main['disk_admin']
        with patch.object(disk, 'save_log_policy') as save, \
                patch.object(disk, 'log_policy', return_value={'retention_days': 14}):
            result = self.post('logs/policy', json={'retention_days': 14})
            self.assertTrue(result.json['ok'])
            self.assertEqual(result.json['retention_days'], 14)
            save.assert_called_once_with({'retention_days': 14})
            self.assertEqual(self.post('logs/policy', json={'retention_days': '14'}).status_code, 400)

    def test_install_is_queued_and_log_persisted(self):
        self.login()
        payload = dict(action='add', kind='install_fail2ban', schedule='now')
        with patch.object(self.guard, 'install', return_value='installed') as install:
            self.assertTrue(self.post('tasks/change', json=payload).json['ok'])
            self.assertEqual(self.run.call_args.args[0], ['systemctl','start','--no-block','huilang-tasks.service'])
            self.assertFalse(self.post('tasks/change', json=payload).json['ok'])
            install.assert_not_called()
            self.tasks.run_due()
            self.tasks.run_due()
            install.assert_called_once()
            info = self.post('tasks/list').json
            self.assertEqual(info['tasks'][0]['status'], 'success')
            self.assertEqual(info['logs'][0]['message'], 'installed')

    def test_guard_receives_connected_address_and_jail(self):
        self.login()
        with patch.object(self.guard,'manage',return_value='OK') as manage:
            data = dict(action='ban', jail='sshd', ip='192.0.2.7', current_ip='192.0.2.1')
            self.assertTrue(self.post('fail2ban/manage', json=data).json['ok'])
            manage.assert_called_once_with('ban', 'sshd', '192.0.2.7', '198.51.100.1')
        self.assertEqual(self.post('fail2ban/manage', json={'ip':[]}).status_code,400)

    def test_confirmed_uninstall_is_queued_not_executed_by_flask(self):
        self.login()
        task = dict(action='add', kind='uninstall_fail2ban', schedule='now')
        with patch.object(self.guard, 'uninstall', return_value='removed') as remove:
            for confirm in [1, 'true', False, None]:
                self.assertEqual(self.post('tasks/change',json=dict(task,confirm_uninstall=confirm)).status_code,400)
            self.run.assert_not_called()
            self.assertTrue(self.post('tasks/change',json=dict(task,confirm_uninstall=True)).json['ok'])
            remove.assert_not_called()
            self.tasks.run_due()
            remove.assert_called_once_with()
            self.assertEqual(self.tasks.snapshot()['logs'][0]['message'], 'removed')

    def test_config_is_structured_and_logs_are_not_cached(self):
        self.login()
        data = dict(defaults=dict(maxretry=5,findtime=300,bantime=-1), revision='test',
                    sshd=dict(port='22',enabled=True,ignoreip='127.0.0.1/8',maxretry=2,findtime=300,bantime=600))
        with patch.object(self.guard,'read_config',return_value=data), patch.object(self.guard,'save_config',return_value='OK') as save:
            self.assertEqual(self.post('fail2ban/config').json,dict(ok=True, **data))
            self.assertEqual(self.post('fail2ban/config/save',json=dict(data,action='other')).status_code,400)
            save.assert_not_called()
            self.assertEqual(self.post('fail2ban/config/save',json=data).json,{'ok':True,'msg':'OK'})
            save.assert_called_once_with(data)
        self.assertEqual(self.post('logs/access',json={'source':'untrusted'}).status_code,400)
        self.run.assert_not_called()
        with patch.object(self.main['access_log'],'query',return_value=dict(rows=[],warnings=[],geo='local')) as query:
            result = self.post('logs/access',json={'group':'login','source':'tenant','limit':50})
            self.assertEqual(result.headers['Cache-Control'],'no-store')
            query.assert_called_once_with({'group':'login','source':'tenant','limit':50})

    @patch('shutil.which',return_value='/usr/sbin/ufw')
    def test_post_nat_port_check_delete_and_nat_mapping(self, which):
        self.login()
        self.run.return_value.stdout = RULES + '[ 7] 44768/tcp  ALLOW IN    Anywhere\n'
        data = self.post('firewall/list').json
        self.assertEqual(data['limit']['allowed'], [])
        self.assertNotIn('limit_shared', data['rules'][-1])
        self.run.return_value.stdout += '[ 8] 59310/tcp  ALLOW IN    198.51.100.1\n[ 9] 59310/udp  ALLOW IN    Anywhere\n'
        data = self.post('firewall/list').json
        self.assertEqual(data['limit']['allowed'], ['198.51.100.1'])
        rule = data['rules'][-2]
        self.assertEqual(rule['limit_shared'],59310)
        self.assertNotIn('limit_shared',data['rules'][-1])
        with patch.dict(self.main, _ufw_run=lambda args:self.assertEqual(args,['--force','delete','8'])):
            payload = dict(num=8,identity=rule['identity'])
            self.assertFalse(self.post('firewall/delete',data=payload).json['ok'])
            self.assertFalse(self.post('firewall/delete',data=dict(payload,confirm_limit='44768')).json['ok'])
            self.assertTrue(self.post('firewall/delete',data=dict(payload,confirm_limit='59310')).json['ok'])
        self.run.return_value.stdout = ('-A PREROUTING -j HUILANGREDIR\n'
            '-A HUILANGREDIR -p tcp -m tcp --dport 44768 -j REDIRECT --to-ports 59310\n'
            '-A HUILANGREDIR -p tcp -m tcp --dport 40004 -j REDIRECT --to-ports 55555\n')
        with patch.dict(self.main, _ufw_state=lambda: ('active',[])):
            self.assertEqual(self.post('firewall/limit').json['limit']['entries'], [44768])
            self.run.return_value.stdout = self.run.return_value.stdout.split('\n',1)[1]
            self.assertEqual(self.post('firewall/limit').json['limit']['entries'], [])

    @patch('shutil.which', return_value='/usr/sbin/ufw')
    def test_plain_tenant_status_checks_live_unrestricted_ipv4_tcp_only(self, which):
        self.login()
        self.info['public'] = True
        for target, action, source, allowed in [
            ('59310/tcp (v6)', 'ALLOW', 'Anywhere (v6)', False),
            ('59310/tcp', 'ALLOW', '192.0.2.1', False),
            ('59310/tcp', 'LIMIT', 'Anywhere', False),
            ('59310/udp', 'ALLOW', 'Anywhere', False),
            ('59310/tcp on eth0', 'ALLOW', 'Anywhere', False),
            ('59310/tcp', 'ALLOW', 'Anywhere', True)]:
            self.run.return_value.stdout = RULES + f'[ 7] {target}  {action} IN    {source}  # HuiLang Limit TCP\n'
            data = self.post('firewall/list').json['limit']
            self.assertTrue(data['public'])
            self.assertEqual(data['allow_all'], allowed)

    def test_switch_verifies_policy_and_explicit_edit_saves_snapshot(self):
        self.login()
        starts = []
        with patch.dict(self.main, _ufw_state=lambda: ('active', []), _limit_ctl=lambda *a: 'active',
                        _start_limit=lambda: starts.append(True), _limit_on=lambda: False), \
                patch.object(self.policy,'change',return_value='done') as change:
            self.assertEqual(self.post('admin/limit_toggle',data={'on':'1'}).json['limit']['allowed'], [])
            change.assert_called_once_with('sync', running=True, ufw_active=True, require_grant=True)
            change.reset_mock()
            request = dict(action='enable',base=59310,source='198.51.100.1',previous='',confirm=True)
            for update in [dict(base=55000),dict(previous='any'),dict(confirm=False),dict(source=[]),dict(confirm='true'),
                           dict(ufw='inactive'),dict(start='true'),dict(action='disable',start=True)]:
                self.assertEqual(self.post('firewall/limit/change',json={**request,**update}).status_code,400)
            change.assert_not_called()
            self.assertTrue(self.post('firewall/limit/change',json=request).json['ok'])
            change.assert_called_once_with('enable', source='198.51.100.1', confirm_all=False,
                                           expected_base=59310, running=True, ufw_active=True)
            self.assertEqual(starts, [True])
            self.assertIn('huilang-firewall-save.service',self.run.call_args.args[0])

    def test_start_authorization_precedes_service_and_failure_withdraws_only_after_stop(self):
        self.login()
        events = []
        request = dict(action='enable', base=59310, source='any', previous='', confirm=True,
                       confirm_all=True, start=True, ufw='inactive')

        def change(action, **kwargs):
            events.append((action, kwargs['running'], kwargs['ufw_active']))
            if kwargs.get('require_grant'):
                raise ValueError('未授权')
            if action == 'enable' and not kwargs['confirm_all']:
                raise ValueError('未确认全部来源')
            return 'done'

        def start():
            events.append('start')
            raise RuntimeError('injected start failure')

        with patch.dict(self.main, _ufw_state=lambda: ('inactive', []), _limit_on=lambda: False,
                        _start_limit=start, _pause_limit=lambda: events.append('stop'),
                        _limit_ctl=lambda *a: 'inactive'), patch.object(self.policy, 'change', side_effect=change):
            for params in ({}, {'on':'yes'}, {'on':['1','0']}, {'on':'1', 'ufw':'missing'},
                           {'on':'1', 'ufw':['inactive','active']}, {'on':'1', 'ufw':'active'}):
                self.assertEqual(self.post('admin/limit_toggle',data=params).status_code, 400)
            self.assertFalse(events)
            self.assertEqual(self.post('admin/limit_toggle', data={'on':'1','ufw':'inactive'}).status_code, 400)
            self.assertEqual(events, [('sync', True, False)])
            events.clear()
            for key in ('confirm', 'confirm_all'):
                self.assertEqual(self.post('firewall/limit/change',json={**request,key:False}).status_code, 400)
            self.assertNotIn('start', events)
            events.clear()
            self.assertTrue(self.post('firewall/limit/change', json=dict(request, start=False)).json['ok'])
            self.assertEqual(events, [('enable', False, False)])
            events.clear()
            response = self.post('firewall/limit/change', json=request)
            self.assertIn('injected', response.json['msg'])
            self.assertEqual(events, [('enable', True, False), 'start', 'stop', ('sync', False, False)])

    @patch('shutil.which',return_value='/usr/sbin/ufw')
    def test_firewall_shows_skipped_install_reason(self, which):
        self.login()
        self.run.return_value.stdout = 'Status: inactive\n'
        notice = self.main_dir / 'ufw-setup-warning'
        self.addCleanup(notice.unlink, missing_ok=True)
        self.assertEqual(self.post('firewall/list').json['setup_warning'], '')
        notice.write_text('未能确认 SSH 端口')
        self.assertEqual(self.post('firewall/list').json['setup_warning'], '未能确认 SSH 端口')
        self.run.return_value.stdout = RULES
        self.assertEqual(self.post('firewall/list').json['setup_warning'], '')

    def test_ufw_enable_rejects_custom_port_reset_and_implicit_confirmation(self):
        self.login()
        self.assertEqual(self.post('firewall/enable/preview', json={'port': 12345}).status_code, 400)
        invalid = [{}, {'plan': 'text'}, {'confirm': True}]
        for bad in ({'port': 12345}, {'reset': 1}, {'confirm': False}, {'confirm': 1}, {'plan': ''}, {'plan': 22}):
            invalid.append({'plan': 'text', 'confirm': True, **bad})
        for data in invalid:
            self.assertEqual(self.post('firewall/enable', json=data).status_code, 400)
        self.run.assert_not_called()

    def test_ufw_preview_accepts_stock_logging_but_reports_custom_line_without_content(self):
        self.login()
        setup = self.main['ufw_setup']
        text = ('*filter\n:ufw-user-input - [0:0]\n### RULES ###\n### END RULES ###\n\n### LOGGING ###\n'
                '-I ufw-logging-deny -m conntrack --ctstate INVALID -j RETURN -m limit --limit 3/min --limit-burst 10\n'
                '### END LOGGING ###\nCOMMIT\n')
        with tempfile.TemporaryDirectory() as root, patch.object(setup, 'UFW', Path(root)), \
                patch.object(setup, 'live_panel_port', return_value=15432), \
                patch.object(setup.fw, 'state', return_value=('inactive', [])), \
                patch.object(setup, '_preflight', return_value=None), \
                patch.object(setup, '_ssh_listeners', return_value={(2222, 4)}), \
                patch.object(setup, '_renewal_port', return_value=False):
            path = Path(root) / 'user.rules'
            path.write_text(text)
            plan = self.post('firewall/enable/preview', json={}).json['plan']
            self.assertIn('2222/tcp', plan)
            path.write_text(text.replace('### END LOGGING ###', '-I ufw-user-input -s 192.0.2.51 -j DROP\n### END LOGGING ###'))
            for url, body in [('firewall/enable/preview', {}), ('firewall/enable', dict(confirm=True, plan=plan))]:
                error = self.post(url, json=body)
                self.assertEqual(error.status_code, 400)
                self.assertIn('user.rules 第 8 行', error.json['msg'])
                self.assertNotIn('192.0.2.51', error.json['msg'])
            self.run.assert_not_called()

    def test_ufw_enable_rechecks_live_panel_and_only_saves_after_success(self):
        self.login()
        setup = self.main['ufw_setup']
        notice = self.main['UFW_NOTICE']
        notice.write_text('原有提示')
        self.addCleanup(notice.unlink, missing_ok=True)
        plan = 'SSH：2222/tcp\n主面板：15432/tcp'
        with patch.object(setup, 'live_panel_port', return_value=15432) as live, \
                patch.object(setup, 'configure', side_effect=[plan, RuntimeError('SSH 已变化'), '已启用']) as configure:
            self.assertEqual(self.post('firewall/enable/preview', json={}).json, dict(ok=True, plan=plan))
            configure.assert_called_once_with(15432, fresh=False, preview=True, expected=None)
            live.assert_called_once_with('15432')
            data = dict(plan=plan, confirm=True)
            error = self.post('firewall/enable', json=data)
            self.assertEqual(error.status_code, 400)
            self.assertIn('SSH 已变化', error.json['msg'])
            self.assertTrue(notice.exists())
            self.run.assert_not_called()
            result = self.post('firewall/enable', json=data).json
            self.assertTrue(result['ok'])
            self.assertEqual(live.call_count, 3)
            configure.assert_called_with(15432, fresh=False, preview=False, expected=plan)
            self.assertFalse(notice.exists())
            self.assertIn('huilang-firewall-save.service', self.run.call_args.args[0])

    @patch('shutil.which',return_value='/usr/sbin/ufw')
    def test_ufw_rules_and_delete_guards(self, which):
        self.login()
        rules = self.post('firewall/list').json['rules']
        self.assertEqual(len(rules), 6)
        self.assertEqual(rules[0]['comment'], 'Panel')
        self.assertEqual(rules[4]['from'], '2001:db8::5')
        self.assertEqual(rules[5]['direction'], 'OUT')
        with patch.dict(self.main, _ufw_run=lambda argv: self.assertEqual(argv, ['--force','delete','2'])):
            for num, result in [(1,False),(2,True)]:
                data = dict(num=num,identity=rules[num-1]['identity'])
                self.assertEqual(self.post('firewall/delete',data=data).json['ok'], result)
            self.assertFalse(self.post('firewall/delete',data={'num':2,'identity':rules[0]['identity']}).json['ok'])
        self.assertFalse(self.main['_panel_access_after_delete']('2001:db8::9',15432,rules,4))
        self.run.return_value.stdout = 'Status: inactive\n'
        self.assertEqual(self.post('firewall/list').json['state'],'inactive')
        which.return_value = None
        self.assertEqual(self.post('firewall/list').json['state'],'missing')

    @patch('shutil.which', return_value='/usr/sbin/ufw')
    def test_firewall_and_fail2ban_include_locations(self, which):
        self.login()
        with patch.object(self.main['access_log'], 'locations',
                          side_effect=lambda values: {value: '测试归属地' for value in values}):
            data = self.post('firewall/list').json
            self.assertEqual(data['blocked_locations']['192.0.2.9'], '测试归属地')
            with patch.object(self.guard, 'status', return_value=dict(
                    installed=True, running=True, enabled=True, version='1.0',
                    jails=[dict(name='sshd', banned=['203.0.113.5'], failed=0, total_banned=1)],
                    warning='')):
                data = self.post('fail2ban/status').json
                self.assertEqual(data['locations']['203.0.113.5'], '测试归属地')

    def test_ufw_protects_connected_ip(self):
        self.login()
        response = self.post('firewall/block',data={'ip':'198.51.100.1'})
        self.assertEqual(response.status_code, 400)
        self.run.assert_not_called()

    def test_local_listeners(self):
        self.login()
        self.run.return_value.stdout = ('udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n'
                                        'tcp LISTEN 0 128 [::]:443 [::]:*\n')
        result = self.post('firewall/listeners').json
        self.assertEqual(result['listeners'], [dict(proto='udp',port=53,address='127.0.0.1'),
                                               dict(proto='tcp',port=443,address='[::]')])
        self.assertEqual(self.run.call_args.args[0], ['ss','-H','-lntu'])


if __name__ == '__main__':
    unittest.main()
