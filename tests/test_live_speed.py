"""Offline tests: never start services or use a host traffic counter."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from limit import live_speed as live
from limit import speed_sources as sources


V = ('vless', '21001')
H = ('hy2', 'node')
SPEC = ((0, 0), 10185, (('21001', 't1-v21001', 't1-vless-21001'),),
        (('node', '127.0.0.1:31001', 'mock'),))


class RatesTests(unittest.TestCase):
    def test_each_source_uses_its_own_time_and_sums_only_complete_sets(self):
        old = {V: (10, 100, 500), H: (10.25, 50, 60)}
        new = {V: (11.25, 125, 600), H: (11.25, 60, 70), ('vless', 'foreign'): (11, 999, 999)}
        r = live.rates([V, H], old, new, 11.3)
        self.assertEqual((r['up'], r['down']), (30, 90))
        self.assertEqual(r['rows'], {'vless': {'21001': dict(up=20, down=80)},
                                     'hy2': {'node': dict(up=10, down=10)}})
        for bad in [None, (11, 0, 70), (11, 100, 0), (16, 90, 90), (10.25, 100, 200)]:
            r = live.rates([V, H], old, {V: new[V], H: bad}, 11.3)
            self.assertIsNone(r['up'])
            self.assertIsNone(r['down'])
            self.assertEqual(r['rows']['hy2']['node'], dict(up=None, down=None))
            self.assertEqual(r['rows']['vless']['21001'], dict(up=20, down=80))

    def test_zero_requires_two_observations(self):
        baseline = {H: (2, 0, 4)}
        self.assertIsNone(live.rates([H], {}, baseline, 2)['down'])
        idle = live.rates([H], baseline, {H: (3, 0, 4)}, 3)
        self.assertEqual((idle['up'], idle['down']), (0, 0))


class TransportTests(unittest.TestCase):
    def test_xray_cli_is_read_only_and_matches_exact_user(self):
        entries = [{'name': 'user>>>t1-v21001>>>traffic>>>uplink', 'value': '12'},
                   {'name': 'user>>>t1-v21001>>>traffic>>>downlink'},
                   {'name': 'user>>>t2-v21001>>>traffic>>>downlink', 'value': 987654}]
        with patch.object(sources, 'grpc', None), patch.object(sources.subprocess, 'run') as cmd:
            cmd.return_value.stdout = json.dumps(dict(stat=entries))
            data = sources.collect(sources.Xray(10185), SPEC[2], ())
            self.assertEqual(data[V][1:], (12, 0))
            self.assertEqual(cmd.call_args.args[0], ['xray', 'api', 'statsquery', '--server=127.0.0.1:10185'])
            self.assertLess(cmd.call_args.kwargs['timeout'], 1)

    def test_no_user_counters_is_not_a_measurement_unless_inbound_is_confirmed_idle(self):
        _, email, tag = SPEC[2][0]
        inbound = {f'inbound>>>{tag}>>>traffic>>>{d}': 0 for d in ('uplink', 'downlink')}
        self.assertIsNone(sources._vless({}, email, tag))
        self.assertEqual(sources._vless(inbound, email, tag), (0, 0))
        inbound[f'inbound>>>{tag}>>>traffic>>>uplink'] = 9000
        self.assertIsNone(sources._vless(inbound, email, tag))
        self.assertIsNone(sources._vless({f'user>>>{email}>>>traffic>>>uplink': 12}, email, tag))

    def test_grpc_reuses_one_channel_and_never_sends_reset(self):
        fake = Mock()
        rpc = fake.insecure_channel.return_value.unary_unary.return_value
        wire = Mock()
        stat = Mock(value=12)
        stat.name = 'counter'
        rpc.return_value.stat = [stat]
        with patch.object(sources, 'grpc', fake), patch.object(sources, '_RESPONSE', wire, create=True):
            x = sources.Xray(10185)
            for _ in range(2):
                self.assertEqual(x.read(.3), {'counter': 12})
                rpc.assert_called_with(b'', timeout=.3)
            fake.insecure_channel.assert_called_once_with('127.0.0.1:10185', options=(('grpc.enable_http_proxy', 0),))
            self.assertEqual(x.channel.unary_unary.call_args.args[0], '/xray.app.stats.command.StatsService/QueryStats')
            x.close()
            fake.insecure_channel.return_value.close.assert_called_once_with()

    def test_hy2_auth_local_only_and_directions_match_billing(self):
        with patch.object(sources.http.client, 'HTTPConnection') as connect:
            for addr in ('10.0.0.1:31001', '127.0.0.1:80', 'localhost:31001'):
                self.assertIsNone(sources._hy2(addr, 'mock', .2))
            connect.assert_not_called()
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"a":{"tx":10,"rx":200},"b":{"tx":5,"rx":35}}'
            self.assertEqual(sources._hy2('127.0.0.1:31001', 'mock', .2), (15, 235))
            connect.assert_called_once_with('127.0.0.1', 31001, timeout=.2)
            connect.return_value.request.assert_called_once_with('GET', '/traffic', headers={'Authorization': 'mock'})
            connect.return_value.close.assert_called_once_with()
            response.read.return_value = b'{}'
            self.assertEqual(sources._hy2('127.0.0.1:31001', 'mock', .2), (0, 0))
            response.status = 302
            self.assertIsNone(sources._hy2('127.0.0.1:31001', 'mock', .2))

    def test_single_source_failure_does_not_hide_other_nodes(self):
        x = Mock()
        x.read.side_effect = OSError('offline')
        with patch.object(sources, '_hy2', side_effect=[TimeoutError(), (8, 9)]):
            result = sources.collect(x, SPEC[2], (('failed', '', ''), *SPEC[3]))
            self.assertEqual(list(result), [H])
            self.assertEqual(result[H][1:], (8, 9))


class SharingTests(unittest.TestCase):
    def setUp(self):
        clock = patch.object(live, 'time')
        self.clock = clock.start().monotonic
        self.clock.return_value = 10
        self.addCleanup(clock.stop)
        self.monitor = live.Monitor(workers=2)
        self.addCleanup(self.monitor.pool.shutdown)

    def poll(self, specs):
        self.monitor.poll(specs, self.clock() + 1)
        for future in self.monitor.running.values():
            future.result(timeout=5)

    def use_archive(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        archive = live.speed_history.Archive(base / 'history.db', base / 'policy.json')
        clock = patch.object(live.speed_history, 'time', monotonic=self.clock, time=self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.monitor.archive = archive
        return archive

    def test_lease_expiry_releases_probes_and_resume_preserves_only_matching_history(self):
        archive = self.use_archive()
        archive.change(dict(action='save', background=False, retention=86400))
        specs = {'a': SPEC, 'b': SPEC}
        with patch.object(sources, 'collect', return_value={}) as collect, \
                patch.object(sources.Xray, 'close') as close:
            self.poll(specs)
            self.monitor.snapshot('b', None)
            self.monitor.window('b', {'span': '300'})
            self.poll(specs)
            collect.assert_not_called()
            self.monitor.snapshot('a', SPEC)
            self.poll(specs)
            first = self.monitor.snapshot('a', SPEC)
            self.assertFalse(first['background'])
            self.clock.return_value = 13
            self.monitor.snapshot('a', SPEC)
            self.clock.return_value = 14
            self.poll(specs)  # Still leased since t=13; b never polled.
            self.assertEqual(collect.call_count, 2)
            self.assertEqual(set(self.monitor.streams), {'a'})
            self.clock.return_value = 17
            self.poll(None)  # All leases idle; no ledger snapshot needed.
            close.assert_called_once_with()
            self.assertFalse(self.monitor.streams)
            resumed = self.monitor.snapshot('a', SPEC, first['cursor'])
            self.assertFalse(resumed['reset'])
            self.assertEqual(len(resumed['history']), 1)
            self.assertIsNone(resumed['sample'])
            self.poll(specs)
            self.assertEqual(collect.call_count, 3)
            self.clock.return_value = 21
            self.poll(specs)
            changed = ((0, 1), *SPEC[1:])
            self.assertEqual(self.monitor.snapshot('a', changed), live.empty())
            self.poll({'a': changed, 'b': SPEC})
            fresh = self.monitor.snapshot('a', changed, first['cursor'])
            self.assertTrue(fresh['reset'])
            self.assertEqual([row[0] for row in fresh['history']], [21000])

    def test_history_query_does_not_block_polling_or_live_readers(self):
        archive = self.use_archive()
        entered, release = threading.Event(), threading.Event()

        def query(*_):
            entered.set()
            release.wait(5)
            return [], 1000

        with patch.object(sources, 'collect', return_value={}), \
                patch.object(archive.store, 'window', side_effect=query), ThreadPoolExecutor(2) as pool:
            self.poll({'a': SPEC})
            window = pool.submit(self.monitor.window, 'a', {'span': '300'})
            try:
                self.assertTrue(entered.wait(2))
                self.clock.return_value = 11
                pool.submit(self.poll, {'a': SPEC}).result(timeout=2)
                live_result = pool.submit(self.monitor.snapshot, 'a', SPEC).result(timeout=2)
                self.assertEqual(live_result['sample'], 11)
            finally:
                release.set()
            self.assertEqual(window.result(timeout=2)['history'], [])

    def test_without_viewers_then_multitab_reads_share_one_round_per_tenant(self):
        specs = {'a': SPEC, 'b': SPEC}
        barrier = threading.Barrier(16, timeout=5)

        def read(i):
            barrier.wait()
            return self.monitor.snapshot('ab'[i % 2], SPEC)

        with patch.object(sources, 'collect') as collect, ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(self.monitor.snapshot('a', SPEC), live.empty())
            collect.assert_not_called()
            for at in range(10, 20):
                self.clock.return_value = at
                collect.return_value = {V: (at, 10 * at, 10 * at), H: (at, 20 * at, 30 * at)}
                self.poll(specs)
            self.clock.return_value = 19.5
            results = list(pool.map(read, range(64)))
            self.assertEqual(collect.call_count, 20)
            self.assertEqual(len({call.args[0] for call in collect.call_args_list}), 2)
            self.assertTrue(all((r['up'], r['down']) == (30, 40) for r in results))
            self.assertTrue(all((r['sample'], r['age']) == (19, .5) for r in results))
            self.assertTrue(all(len(r['history']) == 10 for r in results))
            self.assertEqual(len({r['cursor'] for r in results}), 2)
            self.assertTrue(self.monitor.snapshot('b', SPEC, results[0]['cursor'])['reset'])

    def test_stale_and_failed_rounds_leave_history_and_break_continuity(self):
        sample = {V: (10, 30, 100), H: (10, 20, 10)}
        after = {V: (11, 31, 102), H: (11, 23, 14)}
        recovered = {V: (13, 31, 102), H: (13, 23, 14)}
        with patch.object(sources, 'collect', side_effect=[sample, after, OSError('offline'), recovered]):
            self.poll({'a': SPEC})
            self.clock.return_value = 11
            self.poll({'a': SPEC})
            self.clock.return_value = 12.6
            stale = self.monitor.snapshot('a', SPEC)
            self.assertIsNone(stale['sample'])
            self.assertIsNone(stale['up'])
            self.assertEqual(stale['history'][-1][2:], [4, 6])
            self.poll({'a': SPEC})
            failed = self.monitor.snapshot('a', SPEC, stale['cursor'])
            self.assertIsNone(failed['down'])
            self.assertEqual([row[2:] for row in failed['history']], [[None, None]])
            self.clock.return_value = 13
            self.poll({'a': SPEC})
            self.assertIsNone(self.monitor.snapshot('a', SPEC)['up'])

    def test_slow_tenant_does_not_gate_fast_tenants_or_http_readers(self):
        release = threading.Event()
        specs = {str(i): (SPEC[0], SPEC[1] + i, *SPEC[2:]) for i in range(12)}
        fast = threading.Event()
        seen = []

        def read(xray, *_):
            if xray.address.endswith(':10185'):
                release.wait(5)
            else:
                seen.append(xray.address)
                if len(seen) % 11 == 0:
                    fast.set()
            at = self.clock()
            return {V: (at, at, at), H: (at, 0, 0)}

        with patch.object(sources, 'collect', side_effect=read) as collect:
            try:
                for at in (10, 11):
                    self.clock.return_value = at
                    fast.clear()
                    self.monitor.poll(specs, at + 1)
                    self.assertTrue(fast.wait(2))
                    self.monitor.running['11'].result(timeout=2)
                self.assertEqual(collect.call_count, 23)
                self.assertEqual(self.monitor.snapshot('11', specs['11'])['up'], 1)
                self.assertIsNone(self.monitor.snapshot('0', SPEC)['up'])
                self.assertFalse(self.monitor.running['0'].done())
            finally:
                release.set()
                self.monitor.running['0'].result(timeout=5)

    def test_saturation_rotates_and_never_queues_across_rounds(self):
        release = threading.Event()
        specs = {str(i): SPEC for i in range(7)}
        # Simulate hitting the deadline while both slots are busy, without sleeping.
        with patch.object(sources, 'collect', side_effect=lambda *_: release.wait(5) and {}) as collect, \
                patch.object(live, 'wait', return_value=(set(), set())):
            for i in range(7):
                release.clear()
                self.clock.return_value = 10 + i
                try:
                    self.monitor.poll(specs, 11 + i)
                    self.assertEqual(set(self.monitor.running), {str(2 * i % 7), str((2 * i + 1) % 7)})
                finally:
                    release.set()
                for future in self.monitor.running.values():
                    future.result(timeout=5)
                self.assertEqual(collect.call_count, 2 * (i + 1))
            for tid in specs:
                self.assertEqual(len(self.monitor.snapshot(tid, SPEC)['history']), 2)

    def test_retired_stream_closes_only_after_late_rpc_and_cannot_reappear(self):
        self.use_archive()  # Late jobs must not append into a shared archive either.
        release, started, closed = threading.Event(), threading.Event(), threading.Event()

        def read(*_):
            started.set()
            release.wait(5)
            return {V: (10, 1, 2), H: (10, 1, 2)}

        changed = ((0, 1), *SPEC[1:])
        with patch.object(sources, 'collect', side_effect=read) as collect, \
                patch.object(sources.Xray, 'close', side_effect=closed.set) as close:
            self.monitor.poll({'a': SPEC}, 11)
            try:
                self.assertTrue(started.wait(2))
                self.monitor.poll({'a': changed}, 11)
                self.assertEqual(self.monitor.snapshot('a', SPEC), live.empty())
                self.assertEqual(self.monitor.snapshot('a', changed), live.empty())
                self.assertEqual(collect.call_count, 1)
                close.assert_not_called()
            finally:
                release.set()
            self.assertTrue(closed.wait(2))
            self.assertEqual(self.monitor.snapshot('a', SPEC), live.empty())
            self.clock.return_value = 11
            collect.side_effect = None
            collect.return_value = {V: (11, 20, 20), H: (11, 20, 20)}
            self.poll({'a': SPEC})
            self.assertEqual([row[2:] for row in self.monitor.snapshot('a', SPEC)['history']], [[None, None]])
            self.poll({})
            self.assertEqual(close.call_count, 2)
            self.assertFalse(self.monitor.streams)
