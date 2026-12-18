"""Main-panel metering: isolated JSON files and fake Xray / Hysteria APIs."""

import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


def usage(up, down):
    return {'up': up, 'down': down}


def stat(kind, name, up=None, down=None):
    return [{'name': f'{kind}>>>{name}>>>traffic>>>{direction}', 'value': str(value)}
            for direction, value in [('uplink', up), ('downlink', down)] if value is not None]


class MainBillingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # The tenant app also imports a module named traffic_store.
        spec = importlib.util.spec_from_file_location(
            'main_meter', Path(__file__).resolve().parents[1] / 'traffic_store.py')
        self.meter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.meter)
        for key in ('TRAFFIC_PATH', 'USERS_PATH', 'HY2_NODES_PATH', 'CONFIG_PATH', 'LOCK_PATH'):
            setattr(self.meter, key, str(Path(tmp.name) / key))
        self.history = Path(self.meter.TRAFFIC_PATH)
        self.stats = []
        self.hy = {}
        for fn, replacement in (('subprocess.run', self.xray), ('urllib.request.urlopen', self.urlopen)):
            mocked = patch(fn, side_effect=replacement)
            self.addCleanup(mocked.stop)
            mocked.start()

    def xray(self, cmd, **kwargs):
        self.assertEqual(cmd[:3], ['xray', 'api', 'statsquery'])
        if isinstance(self.stats, Exception):
            raise self.stats
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({'stat': self.stats}))

    def urlopen(self, req, timeout):
        self.assertEqual(req.get_header('Authorization'), 'fake')
        result = self.hy[req.host]
        if isinstance(result, Exception):
            raise result
        return io.BytesIO(json.dumps(result).encode())

    def set_hy2(self, name, **counters):
        self.hy = {host: {name: {'tx': tx, 'rx': rx}} for host, (tx, rx) in counters.items()}
        nodes = [{'id': host, 'stats': {'listen': host, 'secret': 'fake'},
                  'users': [{'name': name}]} for host in counters]
        Path(self.meter.HY2_NODES_PATH).write_text(json.dumps(nodes))

    def set_users(self, *users):
        Path(self.meter.USERS_PATH).write_text(json.dumps({'users': users}))

    def set_tags(self, *tags):
        inbounds = [{'protocol': 'vless', 'tag': tag} for tag in tags]
        Path(self.meter.CONFIG_PATH).write_text(json.dumps({'inbounds': inbounds}))

    def test_upgrade_does_not_recount_history_or_an_unobserved_direction(self):
        m = self.meter
        self.history.write_text(json.dumps({
            'alice': {'total_up': 300, 'total_down': 700, 'last_raw_up': 10, 'last_raw_down': 50},
            'fwd:fwd-7': {'total_up': 40, 'last_raw_up': 40},
        }))
        self.assertEqual(m.read_totals()['alice'], usage(300, 700))
        self.assertEqual(m.read_nodes(), {})
        self.stats = (stat('user', 'alice', 15) + stat('inbound', 'fwd-fwd-7-tcp', 22)
                      + stat('inbound', 'fwd-fwd-7-udp', 25))
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {'alice': usage(305, 700)})
        self.stats = stat('user', 'alice', 15, 60) + stat('inbound', 'fwd-fwd-7-tcp', 23)
        m.accumulate_once()
        self.stats += stat('inbound', 'fwd-fwd-7-udp', 26)
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {'alice': usage(305, 710)})
        self.assertEqual(json.loads(self.history.read_text())['accounts']['fwd:fwd-7']['total_up'], 40)
        self.assertEqual(m.read_nodes(), {})

    def test_independent_node_views_do_not_inflate_account_totals(self):
        m = self.meter
        self.set_tags('custom', 'inbound-443')
        self.set_users({'name': 'alice', 'hy2_name': 'alias'}, {'name': 'bob'})
        self.set_hy2('alias', one=(3, 7))
        self.hy['one']['bob'] = {'tx': 2, 'rx': 5}
        self.stats = (stat('inbound', 'custom', 1, 6) + stat('inbound', 'inbound-443', 3, 2)
                      + stat('inbound', 'api', 100, 100) + stat('outbound', 'custom', 7, 5)
                      + stat('user', 'alice', 4, 8))
        raw = m.accumulate_once()
        self.assertEqual(raw, {**m.get_traffic_map(), **m.get_hy2_traffic_map()})
        self.assertEqual(m.read_totals(), {'alice': usage(4, 8), 'alice_hy2': usage(3, 7),
                                           'bob_hy2': usage(2, 5)})
        self.assertEqual(m.read_nodes(), {'vless:custom': usage(1, 6),
                                          'vless:inbound-443': usage(3, 2),
                                          'hy2:one': usage(5, 12)})
        self.stats = stat('inbound', 'custom', 3, 7) + stat('user', 'alice', 6, 9)
        self.hy['one']['alias']['tx'] += 4
        m.accumulate_once()
        m.accumulate_once()
        self.assertEqual(m.read_nodes()['vless:custom'], usage(3, 7))
        self.assertEqual(m.read_nodes()['hy2:one'], usage(9, 12))
        self.assertEqual(sum(row['up'] + row['down'] for row in m.read_totals().values()), 36)

    def test_repeated_failure_and_explicit_zero_are_different(self):
        m = self.meter
        self.stats = stat('user', 'alice', 20, 5)
        m.accumulate_once()
        self.stats = subprocess.TimeoutExpired('mock', timeout=5)
        m.accumulate_once()
        self.stats = []
        m.accumulate_once()
        self.stats = stat('user', 'alice', 21, 6)
        m.accumulate_once()
        self.assertEqual(m.read_totals()['alice'], usage(21, 6))
        self.stats = [{'name': 'user>>>alice>>>traffic>>>uplink'}]
        m.accumulate_once()
        self.stats = stat('user', 'alice', 30, 1)
        m.accumulate_once()
        self.assertEqual(m.read_totals()['alice'], usage(51, 7))

    def test_hy2_partial_outage_then_independent_rollover(self):
        m = self.meter
        self.set_hy2('alice', a=(50, 5), b=(100, 7))
        m.accumulate_once()
        self.hy['a'] = TimeoutError()
        self.hy['b']['alice'] = {'tx': 180, 'rx': 1}
        m.accumulate_once()
        self.assertEqual(m.read_totals()['alice_hy2'], usage(230, 13))
        self.hy['a'] = {'alice': {'tx': 54, 'rx': 6}}
        self.hy['b']['alice'] = {'tx': 183, 'rx': 4}
        m.accumulate_once()
        self.hy['a']['alice'] = {'tx': 3, 'rx': 9}
        self.hy['b']['alice'] = {'tx': 300, 'rx': 9}
        m.accumulate_once()
        self.assertEqual(m.read_totals()['alice_hy2'], usage(357, 25))
        self.assertEqual(m.read_nodes()['hy2:a'], usage(57, 9))
        self.assertEqual(m.read_nodes()['hy2:b'], usage(300, 16))

    def test_legacy_alias_split_waits_for_complete_snapshot(self):
        m = self.meter
        self.set_users({'name': 'alice', 'hy2_name': 'alice-hy2'})
        self.set_hy2('alice-hy2', a=(55, 5), b=(45, 7))
        self.history.write_text(json.dumps({'alice-hy2_hy2': {
            'total_up': 200, 'total_down': 12, 'last_raw_up': 100, 'last_raw_down': 12}}))
        self.hy['b'] = OSError('offline')
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {'alice_hy2': usage(200, 12)})
        self.hy['b'] = {'alice-hy2': {'tx': 48, 'rx': 8}}
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {'alice_hy2': usage(203, 13)})
        self.assertEqual(sum(row['up'] + row['down'] for row in m.read_nodes().values()), 4)

    def test_legacy_alias_preserves_old_login_and_current_baseline(self):
        m = self.meter
        self.set_users({'name': 'alice', 'hy2_name': 'alias'}, {'name': 'admin_hy2'})
        self.set_hy2('alias', node=(11, 8))
        self.history.write_text(json.dumps({
            'alias_hy2': {'total_up': 30, 'last_raw_up': 10},
            'alice_hy2': {'total_up': 10, 'last_raw_up': 2},
            'admin_hy2': {'total_up': 9, 'last_raw_up': 9},
        }))
        self.stats = stat('user', 'admin_hy2', 11, 0)
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {'alice_hy2': usage(41, 8),
                                           m.user_key('admin_hy2'): usage(11, 0)})

    def test_invalid_history_is_not_overwritten(self):
        self.history.write_text('unreadable')
        self.stats = stat('user', 'alice', 10, 5)
        with self.assertRaises(ValueError):
            self.meter.accumulate_once()
        self.assertEqual(self.history.read_text(), 'unreadable')

    def test_reset_and_deletion_do_not_remove_unrelated_history(self):
        m = self.meter
        self.set_tags('main')
        self.set_users({'name': 'alice'})
        self.stats = stat('user', 'alice', 25, 4) + stat('inbound', 'main', 25, 4)
        self.set_hy2('alice', a=(12, 21))
        m.accumulate_once()
        m.reset_entry('alice')
        m.reset_entry('alice_hy2')
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {'alice': usage(0, 0), 'alice_hy2': usage(0, 0)})
        self.assertEqual(m.read_nodes()['hy2:a'], usage(12, 21))
        self.hy['a']['alice']['tx'] += 5
        m.accumulate_once()
        m.remove_node('hy2:a')
        self.assertEqual(m.read_totals()['alice_hy2'], usage(5, 0))
        self.assertEqual(m.read_nodes(), {'vless:main': usage(25, 4)})
        self.set_hy2('alice', a=(20, 0))
        m.accumulate_once()
        self.assertEqual(m.read_totals()['alice_hy2'], usage(25, 0))
        self.set_users()
        self.hy['a'] = {}
        m.remove_entry('alice')
        m.remove_entry('alice_hy2')
        m.accumulate_once()
        self.assertEqual(m.read_totals(), {})
        m.remove_node('vless:main')
        self.assertEqual(m.read_nodes(), {'hy2:a': usage(20, 0)})

    def test_account_names_cannot_replace_node_or_metadata(self):
        m = self.meter
        self.history.write_text(json.dumps({'version': {'total_up': 20}, 'nodes': {'total_up': 6}}))
        names = ['accounts', 'user:616c696365', 'alice', 'alice_hy2', 'fwd:fwd-1', 'hy2:a', 'a>>>b']
        self.set_users(*({'name': name} for name in names))
        self.set_hy2('alice', a=(4, 2))
        self.stats = stat('inbound', 'fwd-fwd-1-tcp', 30, 3)
        for name in names:
            self.stats += stat('user', name, 1, 2)
        m.accumulate_once()
        accounts = m.read_totals()
        for name in names:
            self.assertEqual(accounts[m.user_key(name)], usage(1, 2))
        self.assertEqual(accounts['version'], usage(20, 0))
        self.assertEqual(accounts['nodes'], usage(6, 0))
        self.assertEqual(accounts['alice_hy2'], usage(4, 2))
        self.assertNotIn('fwd:fwd-1', accounts)
        self.assertEqual(m.read_nodes(), {'hy2:a': usage(4, 2)})


if __name__ == '__main__':
    unittest.main()
