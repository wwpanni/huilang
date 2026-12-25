"""Route/speed/unlock diagnostics with mocked network calls."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vps_test


class VpsDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        patch.object(vps_test, 'HISTORY_PATH', root / 'history.json').start()
        patch.object(vps_test, 'LOCK_PATH', root / '.lock').start()
        self.addCleanup(patch.stopall)

    @staticmethod
    def target_result(family, target, line='电信 CN2 GIA', level='top'):
        return {
            'key': target['key'], 'carrier': target['carrier'], 'city': target['city'],
            'target': target['host4'], 'ip': target['ip4'], 'status': 'ok',
            'line': line, 'level': level, 'level_label': vps_test._LEVEL_LABELS[level],
            'latency_ms': 32.5, 'loss_percent': 0.0,
            'key_hops': [{'ttl': 3, 'ip': '59.43.1.2', 'tag': 'CN2', 'asn': 4809, 'ms': 30.0}],
            'hops': [{'ttl': 3, 'ip': '59.43.1.2', 'asns': [4809], 'ms': 30.0}],
            'error': '',
        }

    def test_parse_trace_extracts_hops_asns_and_rtt_for_both_families(self):
        ipv4 = '''
traceroute to 101.94.166.1 (101.94.166.1), 18 hops max
 1  192.168.1.1  1.2 ms
 2  59.43.1.2 [AS4809]  30.1 ms
 3  202.97.1.2 [AS4134]  35.2 ms
 4 101.94.166.1  36.0 ms
'''
        hops = vps_test.parse_trace(ipv4, '4')
        self.assertEqual([hop['ttl'] for hop in hops], [1, 2, 3, 4])
        self.assertEqual(hops[1]['asns'], [4809])
        self.assertEqual(hops[2]['asns'], [4134])
        self.assertEqual(hops[3]['ip'], '101.94.166.1')
        ipv6 = '''
traceroute to 240e:96c:6000:2100::cf, 18 hops max
 1  2408:8000::1 [AS4837]  20.2 ms
 2  240e:96c:6000:2100::cf [AS4134]  30.3 ms
'''
        hops = vps_test.parse_trace(ipv6, '6')
        self.assertEqual(len(hops), 2)
        self.assertEqual(hops[0]['asns'], [4837])
        self.assertEqual(hops[1]['ip'], '240e:96c:6000:2100::cf')

    def test_classification_and_overall_verdict(self):
        self.assertEqual(vps_test._classify('telecom', {'CN2', '163'}),
                         ('电信 CN2 GT', 'good'))
        self.assertEqual(vps_test._classify('telecom', {'CN2'}), ('电信 CN2 GIA', 'top'))
        self.assertEqual(vps_test._classify('unicom', {'9929'}), ('联通 9929', 'top'))
        self.assertEqual(vps_test._classify('mobile', {'CMIN2'}), ('移动 CMIN2', 'top'))
        rows = [self.target_result('4', target) for target in vps_test.TARGETS]
        self.assertEqual(vps_test._verdict(rows)['label'], '三网优化')
        rows[2]['level'] = 'ordinary'
        rows[2]['line'] = '移动 CMNET'
        self.assertEqual(vps_test._verdict(rows)['label'], '部分优化')

    def test_run_line_reports_v6_disabled_and_keeps_compact_history(self):
        seen = []

        def fake(family, target):
            seen.append((family, target['key']))
            return self.target_result(family, target)

        with patch.object(vps_test, '_probe_target', side_effect=fake):
            result = vps_test.run_line('4,6', ipv6_allowed=False)
        self.assertEqual(seen, [('4', 'telecom'), ('4', 'unicom'), ('4', 'mobile')])
        self.assertEqual(result['families']['4']['verdict']['label'], '三网优化')
        self.assertFalse(result['families']['6']['available'])
        rows = vps_test.history('line')
        self.assertEqual(len(rows), 1)
        self.assertNotIn('hops', rows[0]['families']['4']['targets'][0])
        self.assertEqual(rows[0]['families']['4']['targets'][0]['line'], '电信 CN2 GIA')

    def test_history_keeps_latest_twenty_records(self):
        for index in range(25):
            vps_test._append_history('speed', {
                'kind': 'speed', 'at': index + 1, 'family': '4',
                'download': {'mbps': index}, 'upload': {'mbps': index},
            })
        rows = vps_test.history('speed')
        self.assertEqual(len(rows), 20)
        self.assertEqual(rows[0]['at'], 25)
        self.assertEqual(rows[-1]['at'], 6)

    def test_run_speed_and_unlock_record_results(self):
        with patch.object(vps_test, '_speed_part', side_effect=[
            {'mbps': 123.45, 'bytes': 1000, 'time_ms': 500, 'partial': False},
            {'mbps': 67.89, 'bytes': 2000, 'time_ms': 900, 'partial': True},
        ]):
            result = vps_test.run_speed('4')
        self.assertEqual(result['download']['mbps'], 123.45)
        self.assertEqual(result['upload']['mbps'], 67.89)
        self.assertTrue(result['upload']['partial'])
        self.assertEqual(len(vps_test.history('speed')), 1)

        def fake_service(_family):
            return vps_test._service('demo', 'Demo', 'yes', 'US')

        with patch.object(vps_test, 'UNLOCK_SERVICES', (('demo', 'Demo', fake_service),)):
            unlock = vps_test.run_unlock('4')
        self.assertEqual(unlock['services'][0]['label'], '解锁')
        self.assertEqual(vps_test.history('unlock')[0]['services'][0]['region'], 'US')

    def test_ipv6_requests_are_rejected_when_switch_is_off(self):
        with self.assertRaises(ValueError):
            vps_test.run_speed('6', ipv6_allowed=False)
        with self.assertRaises(ValueError):
            vps_test.run_unlock('6', ipv6_allowed=False)


if __name__ == '__main__':
    unittest.main()
