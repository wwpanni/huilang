"""Offline tests: never start services or use a host traffic counter."""
from concurrent.futures import ThreadPoolExecutor
import json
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
        self.monitor = live.Monitor(workers=2)
        self.addCleanup(self.monitor.pool.shutdown)

    def test_multitab_fanout_per_tenant_epoch_change_and_idle_cleanup(self):
        barrier = threading.Barrier(12, timeout=5)
        clock = Mock()
        clock.monotonic.return_value = 10

        def read(i):
            barrier.wait()
            return self.monitor.snapshot(str(i % 2), SPEC)

        with patch.object(live, 'time', clock), patch.object(sources, 'collect') as collect, \
                patch.object(sources.Xray, 'close') as close, ThreadPoolExecutor(max_workers=12) as pool:
            collect.return_value = {V: (10, 10, 20), H: (10, 20, 30)}
            results = list(pool.map(read, range(12)))
            self.assertEqual(collect.call_count, 2)
            self.assertTrue(all(r['up'] is None for r in results))
            clock.monotonic.return_value = 11
            collect.return_value = {V: (11, 20, 30), H: (11, 40, 60)}
            results = list(pool.map(read, range(12)))
            self.assertEqual(collect.call_count, 4)
            self.assertTrue(all((r['up'], r['down']) == (30, 40) for r in results))
            changed = ((1, 0), *SPEC[1:])
            self.assertIsNone(self.monitor.snapshot('1', changed)['up'])
            self.assertEqual(close.call_count, 1)
            self.assertEqual(self.monitor.snapshot('1', None), live.empty())
            clock.monotonic.return_value = 20
            self.monitor.prune()
            self.assertFalse(self.monitor.streams)
            self.assertEqual(close.call_count, 3)
            self.assertEqual(collect.call_count, 5)

    def test_saturated_pool_never_queues_or_crosses_streams(self):
        release = threading.Event()
        ready = threading.Barrier(3, timeout=5)

        def busy(*_):
            ready.wait()
            release.wait(5)
            return {}

        with patch.object(sources, 'collect', side_effect=busy) as collect, ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(self.monitor.snapshot, tid, SPEC) for tid in ('a', 'b')]
            try:
                ready.wait()
                self.assertEqual(self.monitor.snapshot('c', SPEC), live.empty())
                self.assertEqual(self.monitor.snapshot('a', None), live.empty())
                self.assertEqual(collect.call_count, 2)
                self.assertNotIn('c', self.monitor.streams)
            finally:
                release.set()
            for job in jobs:
                self.assertIsNone(job.result()['up'])
