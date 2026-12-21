"""Main-panel port metering against isolated inventories and sample frames."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


TCP, UDP = ('tcp', 443), ('udp', 443)
GEN, NEW = 'a' * 32, 'b' * 32


def usage(up, down):
    return {'up': up, 'down': down}


def user(name='alice', alias='login', uid='uuid-a'):
    return {'name': name, 'uuid': uid, 'hy2_name': alias, 'disabled': False,
            'bindings': [{'proto': 'vless', 'node': '443'}, {'proto': 'hy2', 'node': 'one'}]}


def vless(name='alice', uid='uuid-a', tag='custom', port=443):
    return {'protocol': 'vless', 'tag': tag, 'port': port,
            'settings': {'clients': [{'email': name, 'id': uid}]}}


def hy2(login='login', node='one', port=443):
    return {'id': node, 'port': port, 'enabled': True, 'users': [{'name': login}]}


class MainBillingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # The tenant app also imports a module named traffic_store.
        spec = importlib.util.spec_from_file_location(
            'main_meter', Path(__file__).resolve().parents[1] / 'lib' / 'traffic_store.py')
        self.meter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.meter)
        for key in ('TRAFFIC_PATH', 'USERS_PATH', 'HY2_NODES_PATH', 'CONFIG_PATH', 'LOCK_PATH'):
            setattr(self.meter, key, str(Path(tmp.name) / key))
        self.history = Path(self.meter.TRAFFIC_PATH)
        self.inbounds = [vless(), {'tag': 'api', 'protocol': 'dokodemo-door', 'port': 10085}]
        self.nodes = [hy2()]
        self.users = [user()]
        self.ports = self.inventory()
        self.tcp, self.udp = self.ports[TCP][0], self.ports[UDP][0]
        for fn in ('subprocess.run', 'urllib.request.urlopen'):
            mock = patch(fn, side_effect=AssertionError('unexpected live probe'))
            self.addCleanup(mock.stop)
            mock.start()

    def inventory(self):
        Path(self.meter.CONFIG_PATH).write_text(json.dumps({'inbounds': self.inbounds}))
        Path(self.meter.HY2_NODES_PATH).write_text(json.dumps(self.nodes))
        Path(self.meter.USERS_PATH).write_text(json.dumps({'users': self.users}))
        return self.meter.main_ports()

    def settle(self, tcp=None, udp=None, gen=GEN):
        samples = {}
        if tcp is not None:
            samples[self.tcp] = (gen, *tcp)
        if udp is not None:
            samples[self.udp] = (gen, *udp)
        return self.meter.settle_ports(self.ports, samples)

    def test_unique_active_listeners_only_with_confirmed_bindings(self):
        self.assertEqual(self.ports, {TCP: (self.tcp, 'vless:custom', 'alice'),
                                      UDP: (self.udp, 'hy2:one', 'alice_hy2')})
        self.assertNotEqual(self.tcp, self.udp)
        for owner in (self.tcp, self.udp):
            self.assertRegex(owner, '^[a-f0-9]{32}$')
        self.inbounds.append(vless(tag='empty', port=8443))
        self.inbounds[-1]['settings']['clients'] = []
        self.nodes += [dict(hy2(node='two', port=444), users=[]), dict(hy2(port=445), enabled=False)]
        self.nodes[0]['name'] = 'new display name'
        self.users.append(dict(user('paused', 'oldlogin'), disabled=True))
        self.assertEqual(self.inventory(), self.ports)
        self.inbounds[0]['settings']['clients'] = []
        self.nodes[0]['enabled'] = False
        self.assertEqual(self.inventory(), {})

    def test_legacy_alias_migration_and_first_port_baseline(self):
        self.history.write_text(json.dumps({
            'alice': {'total_up': 300, 'total_down': 700, 'last_raw_up': 9},
            'login_hy2': {'total_up': 30, 'last_raw_up': 10},
            'alice_hy2': {'total_up': 10, 'last_raw_up': 2},
            'fwd:fwd-7': {'total_up': 40, 'last_raw_up': 40},
        }))
        self.assertEqual(self.meter.read_nodes(), {})
        self.assertTrue(self.settle((900, 1000), (110, 80)))
        self.assertEqual(self.meter.read_totals(), {'alice': usage(300, 700), 'alice_hy2': usage(40, 0)})
        self.assertEqual(self.meter.read_nodes(), {'vless:custom': usage(0, 0), 'hy2:one': usage(0, 0)})
        self.settle((905, 1020), (117, 81))
        self.assertEqual(self.meter.read_totals(), {'alice': usage(305, 720), 'alice_hy2': usage(47, 1)})
        entry = json.loads(self.history.read_text())
        self.assertEqual(entry['accounts']['fwd:fwd-7']['total_up'], 40)
        self.assertEqual(entry['nodes']['vless:custom']['port_meter'], [self.tcp, GEN, 905, 1020])
        self.assertNotIn('uuid-a', self.history.read_text())

    def test_existing_v2_ledger_is_extended_not_replaced(self):
        self.history.write_text(json.dumps({
            'version': 2,
            'accounts': {'alice': {'total_up': 8, 'last': {'xray': {'up': 2}}},
                         'alice_hy2': {'total_down': 4, 'last': {'hy2:one': {'down': 4}}}},
            'nodes': {'vless:custom': {'total_up': 12}, 'hy2:one': {'total_down': 8}}
        }))
        with patch.object(self.meter, '_save_store_nolock', wraps=self.meter._save_store_nolock) as save:
            self.settle((20, 30), (10, 10))
            self.settle((21, 32), (17, 11))
            self.assertFalse(self.settle((21, 32), (17, 11)))
            self.assertEqual(save.call_count, 2)
        self.assertEqual(self.meter.read_totals(), {'alice': usage(9, 2), 'alice_hy2': usage(7, 5)})
        self.assertEqual(self.meter.read_nodes(), {'vless:custom': usage(13, 2), 'hy2:one': usage(7, 9)})
        self.meter.remove_node('hy2:one')
        self.assertNotIn('hy2:one', self.history.read_text())
        self.assertEqual(self.meter.read_totals()['alice_hy2'], usage(7, 5))

    def test_unknown_duplicate_disabled_or_wrong_accounts_are_node_only(self):
        for users in ([], [dict(user(), bindings=[])], [dict(user(), disabled=True)],
                      [user('bob', 'other')], [user(), user('bob', 'other')], [user(), user()]):
            self.users = users
            ports = self.inventory()
            self.assertEqual([ports[TCP][2], ports[UDP][2]], [None, None])
        self.users = [user(), dict(user('bob'), bindings=[])]
        self.inbounds[0]['settings']['clients'][0]['id'] = 'stale-uuid'
        ports = self.inventory()
        self.assertIsNone(ports[TCP][2])
        self.assertIsNone(ports[UDP][2])  # ambiguous alias, regardless of binding count
        self.users = [user()]
        self.inbounds[0]['settings']['clients'] = [{'id': 'uuid-a'}]
        self.assertIsNone(self.inventory()[TCP][2])

    def test_shared_ports_count_only_nodes_no_splitting_or_retroactive_assignment(self):
        self.inbounds[0]['settings']['clients'].append({'email': 'unknown'})
        self.nodes[0]['users'].append({'name': 'extra'})
        shared = self.inventory()
        self.inbounds[0]['settings']['clients'].reverse()
        self.nodes[0]['users'].reverse()
        self.assertEqual(shared, self.inventory())
        for fields in shared.values():
            self.assertIsNone(fields[2])
        for amount in (100, 155):
            self.meter.settle_ports(shared, {owner: (GEN, amount, 0) for owner, _, _ in shared.values()})
        self.assertEqual(self.meter.read_totals(), {})
        self.assertEqual(self.meter.read_nodes(), {'vless:custom': usage(55, 0), 'hy2:one': usage(55, 0)})
        self.settle((200, 12), (220, 10))
        self.settle((203, 15), (240, 11))
        self.assertEqual(self.meter.read_totals(), {'alice': usage(3, 3), 'alice_hy2': usage(20, 1)})
        self.assertEqual(self.meter.read_nodes(), {'vless:custom': usage(58, 3), 'hy2:one': usage(75, 1)})

    def test_account_aggregates_several_independent_nodes(self):
        self.nodes.append(hy2(node='two', port=8888))
        self.users[0]['bindings'].append({'proto': 'hy2', 'node': 'two'})
        ports = self.inventory()
        other = ports['udp', 8888][0]
        self.meter.settle_ports(ports, {self.udp: (GEN, 0, 0), other: (GEN, 45, 4)})
        self.meter.settle_ports(ports, {self.udp: (GEN, 3, 2)})
        self.meter.settle_ports(ports, {self.udp: (GEN, 4, 4), other: (GEN, 46, 8)})
        self.assertEqual(self.meter.read_totals(), {'alice_hy2': usage(5, 8)})
        self.assertEqual(self.meter.read_nodes(), {'hy2:one': usage(4, 4), 'hy2:two': usage(1, 4)})

    def test_generation_change_counter_rollback_and_missing_samples(self):
        self.assertFalse(self.settle())
        self.assertFalse(self.history.exists())
        self.settle((5, 5))
        self.assertFalse(self.settle())
        self.assertFalse(self.settle((20, 20), gen='invalid'))
        self.settle((10, 12))
        self.settle((100, 100), gen=NEW)
        self.settle((0, 102), gen=NEW)
        self.settle((9, 103), gen=NEW)
        self.assertEqual(self.meter.read_totals(), {'alice': usage(14, 8)})
        self.assertEqual(self.meter.read_nodes(), {'vless:custom': usage(14, 8)})

    def test_reset_delete_and_reuse_do_not_charge_old_bytes(self):
        self.settle((0, 0), (0, 0))
        self.settle((25, 4), (12, 21))
        self.meter.reset_entry('alice')
        self.meter.reset_entry('alice_hy2')
        self.settle((25, 4), (15, 22))
        self.assertEqual(self.meter.read_totals(), {'alice': usage(0, 0), 'alice_hy2': usage(3, 1)})
        self.assertEqual(self.meter.read_nodes()['hy2:one'], usage(15, 22))
        self.meter.remove_node('hy2:one')
        self.settle(udp=(200, 300))
        self.assertEqual(self.meter.read_nodes()['hy2:one'], usage(0, 0))
        self.assertEqual(self.meter.read_totals()['alice_hy2'], usage(3, 1))
        self.meter.remove_entry('alice')
        self.meter.remove_entry('alice_hy2')
        self.users = [user(uid='replacement')]
        self.inbounds[0] = vless(uid='replacement')
        ports = self.inventory()
        for key, (owner, _, _) in ports.items():
            self.assertNotEqual(owner, self.ports[key][0])
        self.meter.settle_ports(ports, {owner: (GEN, 850, 310) for owner, _, _ in ports.values()})
        self.assertEqual(self.meter.read_totals(), {})
        self.meter.settle_ports(ports, {owner: (GEN, 851, 311) for owner, _, _ in ports.values()})
        self.assertEqual(self.meter.read_totals(), {'alice': usage(1, 1), 'alice_hy2': usage(1, 1)})

    def test_invalid_history_is_not_overwritten(self):
        for text in ('unreadable', '[]', '{"version":2,"nodes":{}}', '{"version": 3}'):
            self.history.write_text(text)
            with self.assertRaises(ValueError):
                self.settle((1, 1))
            self.assertEqual(self.history.read_text(), text)

    def test_invalid_inventory_cannot_be_mistaken_for_removed_ports(self):
        m = self.meter
        for path in (m.CONFIG_PATH, m.HY2_NODES_PATH, m.USERS_PATH):
            for broken in ('bad json', '{}', 'null', '[null]'):
                Path(path).write_text(broken)
                with self.assertRaises(RuntimeError):
                    m.main_ports()
            self.inventory()
        for obj in [vless(port=True), vless(port=65536), vless(tag=''), dict(vless(), settings={}),
                    dict(vless(), settings={'clients': [None]})]:
            self.inbounds = [obj]
            with self.assertRaises(RuntimeError):
                self.inventory()
        for second in (vless(tag='duplicate-port'), vless(port=8443)):
            self.inbounds = [vless(), second]
            with self.assertRaises(RuntimeError):
                self.inventory()

    def test_account_names_cannot_replace_node_or_metadata(self):
        m = self.meter
        self.history.write_text(json.dumps({'version': {'total_up': 20}, 'nodes': {'total_up': 6}}))
        names = ['accounts', 'user:616c696365', 'alice', 'alice_hy2', 'fwd:fwd-1', 'hy2:a', 'a>>>b']
        for name in names:
            self.users = [user(name)]
            self.inbounds = [vless(name)]
            ports = self.inventory()
            for raw in (0, 1):
                m.settle_ports(ports, {owner: (GEN, raw, raw * 2) for owner, _, _ in ports.values()})
        accounts = m.read_totals()
        for name in names:
            self.assertEqual(accounts[m.user_key(name)], usage(1, 2))
            self.assertEqual(accounts[m.user_key(name) + '_hy2'], usage(1, 2))
        self.assertEqual(accounts['version'], usage(20, 0))
        self.assertEqual(accounts['nodes'], usage(6, 0))
        self.assertNotIn('fwd:fwd-1', accounts)
        self.assertEqual(m.read_nodes(), {'hy2:one': usage(7, 14), 'vless:custom': usage(7, 14)})


if __name__ == '__main__':
    unittest.main()
