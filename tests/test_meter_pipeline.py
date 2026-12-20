"""Both Flask workers, real temporary ledgers, no kernel or service calls."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import port_usage

if __package__:
    from .test_main_billing import user, vless
    from .test_tenant_access import ROOT, load_panel
    from .test_tenant_billing import tenant, hy2, usage
else:
    from test_main_billing import user, vless
    from test_tenant_access import ROOT, load_panel
    from test_tenant_billing import tenant, hy2, usage


class PipelineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name in ('main', 'frames', 'limit/data'):
            (root / name).mkdir(parents=True)
        for fn in ('socket.socket', 'subprocess.run', 'urllib.request.urlopen'):
            guard = patch(fn, side_effect=AssertionError('Unexpected external call: ' + fn))
            guard.start()
            self.addCleanup(guard.stop)
        self.main = load_panel(ROOT / 'app.py', root)
        self.limit = load_panel(ROOT / 'limit/app.py', root)
        self.store = self.main['traffic_store']
        for k in ('LOCK_PATH', 'TRAFFIC_PATH', 'USERS_PATH', 'CONFIG_PATH', 'HY2_NODES_PATH'):
            setattr(self.store, k, str(root / k))
        Path(self.store.USERS_PATH).write_text(json.dumps({'users': [user()]}))
        Path(self.store.CONFIG_PATH).write_text(json.dumps({'inbounds': [vless()]}))
        Path(self.store.HY2_NODES_PATH).write_text('[]')
        self.main['USERS_PATH'] = self.store.USERS_PATH
        self.frame = Path(self.main['_METER_PATH'])
        self.assertEqual(str(self.frame), self.limit['PORT_FRAME'])
        self.limit['_recover_runtime'] = Mock()
        self.limit['_speed_monitor'] = self.limit['live_speed'].Monitor()
        self.limit['save_tenants']([tenant(hy2=[hy2()], quota_bytes=100000)])
        self.meter = port_usage.Cadence()
        self.clock = 100
        self.gen = 'a' * 32
        self.nft = Mock(snapshot=Mock(side_effect=self.snapshot))
        self.main['nft_meter'] = self.nft
        for guard in (patch('grp.getgrnam', return_value=Mock(gr_gid=os.getgid())),
                      patch('time.monotonic', side_effect=lambda: self.clock)):
            guard.start()
            self.addCleanup(guard.stop)

    def snapshot(self, owners):
        rows = {}
        for key, owner in owners.items():
            up = self.clock * {'tcp': 2, 'udp': 3}[key[0]]
            rows[key] = (owner, self.gen, up, up * 2)
        return rows

    def tick(self, second, restart=False):
        if restart:
            self.meter = port_usage.Cadence()
        self.clock = 100 + second
        self.main['_port_tick'](self.meter, self.main['billing'].settings())
        self.limit['_speed_once']()
        at, samples, warning = port_usage.read_settlement(self.frame, self.limit['billing'].interval())
        self.assertFalse(warning)
        self.limit['_collect_once'](samples, at=at)
        return self.limit['load_tenants']()[0]

    def test_one_read_per_tick_one_settlement_per_five_seconds(self):
        with patch.object(self.store, '_save_store_nolock', wraps=self.store._save_store_nolock) as write:
            for second in range(11):
                t = self.tick(second)
                count = second // 5
                self.assertEqual(usage(t), (25*count, 50*count, 75*count))
                self.assertEqual(self.store.read_totals().get('alice', {'up': 0, 'down': 0}),
                                 {'up': 10*count, 'down': 20*count})
                self.assertEqual(write.call_count, 1 + count)  # includes initial baseline
                view = self.limit['_speed_monitor'].snapshot('a', self.limit['_speed_spec'](t))
                self.assertEqual((view['up'], view['down']), (5, 10) if second else (None, None))
            self.assertEqual(self.nft.snapshot.call_count, 11)
        self.assertEqual(self.frame.stat().st_mode & 0o777, 0o640)
        data = json.loads(self.frame.read_text())
        for field in ('live', 'settled'):
            self.assertEqual(set(data[field][1]), set(self.main['_tenant_ports']().values()))
        self.assertNotIn('alice', self.frame.read_text())
        self.assertNotIn(self.store.main_ports()['tcp', 443][0], self.frame.read_text())

    def test_helper_final_read_only_returns_requested_tenant_owners(self):
        t = self.tick(0)
        active = self.main['_tenant_ports']()
        first = active['tcp', 21001]
        admin = self.store.main_ports()['tcp', 443][0]
        path = ROOT / 'limit/huilang-limit-helper.py'
        ns = {'__name__': 'test_helper', '__file__': str(path)}
        with patch.object(sys, 'path', list(sys.path)):
            exec(compile(path.read_text(), str(path), 'exec'), ns)
        ns['nft_meter'] = self.nft
        self.clock += 2
        self.nft.read_only.return_value = self.snapshot({**active, ('tcp', 443): admin})
        with patch.object(ns['os'].path, 'exists', return_value=False), patch.dict(ns, open=lambda _: self.frame.open()):
            handle = ns['handle']
            for invalid in [[], [first] * 129, ['not-an-owner'], [None], first]:
                with self.assertRaises(ValueError):
                    handle(dict(op='meter_read', owners=invalid))
            self.assertEqual(handle(dict(op='meter_read', owners=[admin])), (0, {}, ''))
            self.nft.read_only.assert_not_called()
            self.assertEqual(handle(dict(op='meter_read', owners=[admin, first])),
                             (0, {first: [self.gen, 204, 408]}, ''))
            self.limit['_priv_reply'] = lambda **kwargs: dict(ok=True, out=handle(kwargs)[1])
            self.assertTrue(self.limit['sample_tenant'](t))
        self.assertEqual(usage(t), (10, 20, 30))
        self.limit['save_tenants']([t])
        self.assertEqual(usage(self.tick(3)), (10, 20, 30))
        self.assertEqual(usage(self.tick(5)), (25, 50, 75))

    def test_rollback_between_bills_creates_fresh_baseline(self):
        self.tick(0)
        self.tick(1)
        self.nft.snapshot.side_effect = lambda owners: {k: (o, self.gen, 0, 0) for k, o in owners.items()}
        self.assertEqual(usage(self.tick(2)), (0, 0, 0))
        self.nft.snapshot.side_effect = self.snapshot
        self.assertEqual(usage(self.tick(5)), (0, 0, 0))
        self.assertEqual(usage(self.tick(7)), (535, 1070, 1605))
        self.assertEqual(self.store.read_totals()['alice'], {'up': 214, 'down': 428})

    def test_nonmultiple_restart_and_lost_publication_do_not_rebill(self):
        self.main['billing'].save(5, 2)
        for i in (0, 2, 4):
            self.assertEqual(usage(self.tick(i)), (0, 0, 0))
        with patch.object(port_usage, 'publish', side_effect=OSError('tmpfs unavailable')):
            with self.assertRaises(OSError):
                self.tick(6)
        self.assertEqual(self.store.read_totals()['alice'], {'up': 12, 'down': 24})
        self.assertEqual(usage(self.tick(8, restart=True)), (40, 80, 120))
        self.assertEqual(usage(self.tick(8, restart=True)), (40, 80, 120))
        self.assertEqual(self.store.read_totals()['alice'], {'up': 16, 'down': 32})

    def test_missing_ledger_wrong_owners_and_bad_frames_do_not_sync_or_bill(self):
        self.tick(0)
        before = self.frame.read_bytes()
        with patch.dict(self.main, LIMIT_TENANTS_PATH=str(self.frame.parent / 'missing')):
            with self.assertRaises(RuntimeError):
                self.tick(1)
        self.assertEqual(self.nft.snapshot.call_count, 1)
        def swap(owners):
            keys = list(owners)
            owners[keys[0]], owners[keys[1]] = owners[keys[1]], owners[keys[0]]
            return self.snapshot(owners)
        for bad in (lambda _: {}, lambda owners: swap(owners.copy()),
                    lambda owners: {k: (owner, self.gen, -1, 1) for k, owner in owners.items()}):
            self.nft.snapshot.side_effect = bad
            with self.assertRaises(ValueError):
                self.tick(5)
            self.assertEqual(self.frame.read_bytes(), before)
        self.assertEqual(self.store.read_totals(), {})
        self.assertTrue(port_usage.read_frame(self.frame, 1)[2])
        self.nft.snapshot.side_effect = self.snapshot
        self.assertEqual(usage(self.tick(6)), (30, 60, 90))

    def test_changed_port_and_generation_only_start_new_baselines(self):
        self.tick(0)
        t = self.tick(5)
        t['vless'][0]['port'] = 21002
        self.limit['save_tenants']([t])
        self.assertEqual(usage(self.tick(6)), (28, 56, 84))  # only the unchanged UDP port
        self.assertEqual(usage(self.tick(11)), (53, 106, 159))
        self.gen = 'b' * 32
        self.assertEqual(usage(self.tick(12)), (53, 106, 159))
        self.assertEqual(usage(self.tick(17)), (78, 156, 234))
        self.assertEqual(self.store.read_totals()['alice'], {'up': 32, 'down': 64})
