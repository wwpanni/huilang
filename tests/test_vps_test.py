"""Route/speed/unlock diagnostics with mocked network calls."""
import json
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
        self.assertEqual(vps_test._classify('telecom', {'CN2', '163'}, backbone_163=False),
                         ('电信 CN2 GIA', 'top'))
        self.assertEqual(vps_test._classify('telecom', {'CN2', '163'}, backbone_163=True),
                         ('电信 CN2 GT', 'good'))
        self.assertEqual(vps_test._classify('unicom', {'9929'}), ('联通 9929', 'top'))
        self.assertEqual(vps_test._classify('unicom', {'CN2', '4837'}),
                         ('CN2 转联通', 'good'))
        cn2_before_local = [
            {'ip': '59.43.1.1', 'asns': [4809]},
            {'ip': '59.43.2.2', 'asns': [4809]},
            {'ip': '219.158.1.1', 'asns': [4837]},
        ]
        self.assertEqual(
            vps_test._classify('unicom', {'CN2', '4837'}, hops=cn2_before_local),
            ('CN2 转联通', 'good'))
        local_before_cn2 = [
            {'ip': '219.158.1.1', 'asns': [4837]},
            {'ip': '59.43.1.1', 'asns': [4809]},
            {'ip': '59.43.2.2', 'asns': [4809]},
        ]
        self.assertEqual(
            vps_test._classify('unicom', {'CN2', '4837'}, hops=local_before_cn2),
            ('联通 4837', 'ordinary'))
        single_cn2 = [
            {'ip': '59.43.1.1', 'asns': [4809]},
            {'ip': '219.158.1.1', 'asns': [4837]},
        ]
        self.assertEqual(
            vps_test._classify('unicom', {'CN2', '4837'}, hops=single_cn2),
            ('联通 4837', 'ordinary'))
        self.assertEqual(vps_test._classify('mobile', {'CMIN2'}), ('移动 CMIN2', 'top'))
        self.assertEqual(vps_test._classify('mobile', {'CN2', 'CMNET'}),
                         ('CN2 转移动', 'good'))
        rows = [self.target_result('4', target) for target in vps_test.TARGETS]
        self.assertEqual(vps_test._verdict(rows)['label'], '三网优化')
        rows[2]['level'] = 'ordinary'
        rows[2]['line'] = '移动 CMNET'
        self.assertEqual(vps_test._verdict(rows)['label'], '部分优化')

    def test_probe_distinguishes_cn2_gia_from_gt_by_163_backbone(self):
        target = next(row for row in vps_test.TARGETS if row['key'] == 'telecom')

        def probe(trace):
            with patch.object(vps_test, '_candidate_ips', return_value=[target['ip4']]), \
                 patch.object(vps_test, '_run', side_effect=[
                     (0, trace, ''), (0, '', ''),
                 ]):
                return vps_test._probe_target('4', target)

        gia = probe(
            'traceroute to 101.94.166.1 (101.94.166.1), 18 hops max\n'
            ' 1  10.0.0.1  1.0 ms\n'
            ' 2  59.43.1.1 [AS4809]  20.0 ms\n'
            ' 3  59.43.2.2 [AS4809]  21.0 ms\n'
            ' 4  61.152.25.117 [AS4812]  30.0 ms\n'
            ' 5  101.94.166.1 [AS4812]  31.0 ms\n'
        )
        self.assertEqual(gia['line'], '电信 CN2 GIA')
        self.assertEqual(gia['level'], 'top')
        gt = probe(
            'traceroute to 101.94.166.1 (101.94.166.1), 18 hops max\n'
            ' 1  10.0.0.1  1.0 ms\n'
            ' 2  202.97.108.193 [AS4134]  15.0 ms\n'
            ' 3  59.43.1.1 [AS4809]  20.0 ms\n'
            ' 4  61.152.25.117 [AS4812]  30.0 ms\n'
            ' 5  101.94.166.1 [AS4812]  31.0 ms\n'
        )
        self.assertEqual(gt['line'], '电信 CN2 GT')
        self.assertEqual(gt['level'], 'good')

    def test_ipv6_probe_distinguishes_cn2_gia_from_gt(self):
        target = next(row for row in vps_test.TARGETS if row['key'] == 'telecom')

        def probe(trace):
            with patch.object(vps_test, '_candidate_ips', return_value=[target['ip6']]), \
                 patch.object(vps_test, '_run', side_effect=[
                     (0, trace, ''), (0, '', ''),
                 ]):
                return vps_test._probe_target('6', target)

        gia = probe(
            'traceroute to 240e:96c:6000:2100::cf (240e:96c:6000:2100::cf), 18 hops max\n'
            ' 1  2408:8000::1 [AS4809]  20.0 ms\n'
            ' 2  2408:8000::2 [AS4809]  21.0 ms\n'
            ' 3  240e:96c::1 [AS4812]  30.0 ms\n'
            ' 4  240e:96c:6000:2100::cf [AS4812]  31.0 ms\n'
        )
        self.assertEqual(gia['line'], '电信 CN2 GIA')
        self.assertEqual(gia['level'], 'top')
        gt = probe(
            'traceroute to 240e:96c:6000:2100::cf (240e:96c:6000:2100::cf), 18 hops max\n'
            ' 1  2408:8000::1 [AS4809]  20.0 ms\n'
            ' 2  2408:8000::2 [AS4809]  21.0 ms\n'
            ' 3  240e:8000::1 [AS4134]  25.0 ms\n'
            ' 4  240e:96c:6000:2100::cf [AS4812]  31.0 ms\n'
        )
        self.assertEqual(gt['line'], '电信 CN2 GT')
        self.assertEqual(gt['level'], 'good')
        single = probe(
            'traceroute to 240e:96c:6000:2100::cf (240e:96c:6000:2100::cf), 18 hops max\n'
            ' 1  2408:8000::1 [AS4809]  20.0 ms\n'
            ' 2  240e:96c::1 [AS4812]  30.0 ms\n'
            ' 3  240e:96c:6000:2100::cf [AS4812]  31.0 ms\n'
        )
        self.assertEqual(single['line'], '电信 163')
        self.assertEqual(single['level'], 'ordinary')

    def test_cug_to_9929_transition_matches_tcpquality(self):
        hops = [
            {'ip': '203.0.113.1', 'asns': [10099]},
            {'ip': '218.105.1.1', 'asns': [9929]},
            {'ip': '2408:8000::1', 'asns': [9929]},
        ]
        self.assertEqual(
            vps_test._classify('unicom', {'CUG', '9929'}, hops=hops, family='6'),
            ('联通 10099→9929', 'top'))
        self.assertEqual(
            vps_test._classify('mobile', {'CUG', '9929'}, hops=hops, family='6'),
            ('移动 10099→9929', 'top'))
        self.assertEqual(
            vps_test._classify('unicom', {'CUG', '9929'}, hops=hops, family='4'),
            ('联通 10099→9929', 'top'))
        self.assertEqual(
            vps_test._classify('telecom', {'163'}, hops=[
                {'ip': '202.97.1.1', 'asns': [4134]},
                {'ip': '240e:96c::1', 'asns': [4812]},
            ], family='6'),
            ('电信 163', 'ordinary'))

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

        with patch.object(vps_test, 'UNLOCK_SERVICES', (('demo', 'Demo', fake_service),)), \
             patch.object(vps_test, '_unlock_ip_identity', return_value={
                 'address': '203.0.113.10', 'country': 'US', 'countries': ['US'],
                 'verdict': {'code': 'native', 'label': '原生'},
                 'sources': [],
             }):
            unlock = vps_test.run_unlock('4')
        self.assertEqual(unlock['services'][0]['label'], '解锁')
        self.assertEqual(unlock['ip']['address'], '203.0.113.10')
        self.assertEqual(unlock['services'][0]['native_label'], '原生')
        self.assertEqual(vps_test.history('unlock')[0]['services'][0]['region'], 'US')
        self.assertEqual(vps_test.history('unlock')[0]['ip']['address'], '203.0.113.10')

    def test_unlock_native_labels_and_clear_history(self):
        self.assertEqual(vps_test._unlock_native_label('US', 'US'), (True, '原生'))
        self.assertEqual(vps_test._unlock_native_label('US', 'JP'), (False, '地区不一致'))
        self.assertEqual(vps_test._unlock_native_label('CN', 'US'), (False, '被识别为中国'))
        self.assertEqual(vps_test._unlock_native_label('US', 'CN'), (False, '本机被识别为中国'))
        self.assertEqual(vps_test._unlock_native_label('', 'US'), (None, ''))
        for kind in ('line', 'speed', 'unlock'):
            vps_test._append_history(kind, {'kind': kind, 'at': 100, 'family': '4'})
        vps_test.clear_history('line')
        self.assertEqual(vps_test.history('line'), [])
        self.assertEqual(len(vps_test.history('speed')), 1)
        vps_test.clear_history()
        self.assertEqual(vps_test.history('speed'), [])
        self.assertEqual(vps_test.history('unlock'), [])
        with self.assertRaises(ValueError):
            vps_test.clear_history('bad')

    def test_unlock_region_fallback_and_native_status(self):
        def check(key, status, region=''):
            return lambda _family: vps_test._service(key, key, status, region)

        services = (
            ('yes', 'Yes', check('yes', 'yes')),
            ('no', 'No', check('no', 'no')),
            ('cn', 'CN', check('cn', 'no', 'CN')),
            ('jp', 'JP', check('jp', 'yes', 'JP')),
        )
        with patch.object(vps_test, 'UNLOCK_SERVICES', services), \
             patch.object(vps_test, '_unlock_ip_identity', return_value={
                 'address': '203.0.113.10', 'country': 'US', 'countries': ['US'],
                 'verdict': {'code': 'native', 'label': '原生'}, 'sources': [],
             }):
            result = vps_test.run_unlock('4')
        by = {service['key']: service for service in result['services']}
        self.assertEqual(by['yes']['region'], 'US')
        self.assertEqual(by['yes']['region_source'], 'local')
        self.assertEqual(by['yes']['native_label'], '原生')
        self.assertEqual(by['no']['region'], 'US')
        self.assertEqual(by['no']['region_source'], 'local')
        self.assertEqual(by['no']['native_label'], '')
        self.assertEqual(by['cn']['native_label'], '被识别为中国')
        self.assertEqual(by['jp']['native_label'], '地区不一致')

    def test_ip_identity_classifies_native_china_and_broadcast(self):
        def source(key, country, ip='203.0.113.10'):
            return {'key': key, 'name': key, 'ip': ip, 'country': country,
                    'region': '', 'org': '', 'error': ''}

        native = vps_test._ip_identity_result([
            source('cloudflare', 'US'), source('ipinfo', 'US'), source('ip.sb', 'US'),
        ])
        self.assertEqual(native['verdict']['code'], 'native')
        self.assertTrue(native['native'])
        self.assertFalse(native['china'])
        china = vps_test._ip_identity_result([
            source('cloudflare', 'CN'), source('ipinfo', 'CN'), source('ip.sb', 'CN'),
        ])
        self.assertEqual(china['verdict']['code'], 'china')
        self.assertTrue(china['china'])
        self.assertFalse(china['native'])
        partial = vps_test._ip_identity_result([
            source('cloudflare', 'CN'), source('ipinfo', 'US'), source('ip.sb', 'US'),
        ])
        self.assertEqual(partial['verdict']['code'], 'partial-china')
        self.assertTrue(partial['china'])
        broadcast = vps_test._ip_identity_result([
            source('cloudflare', 'US'), source('ipinfo', 'JP'),
        ])
        self.assertEqual(broadcast['verdict']['code'], 'mixed')
        self.assertIn('归属不一致', broadcast['verdict']['label'])
        mismatch = vps_test._ip_identity_result([
            source('cloudflare', 'US', '203.0.113.10'),
            source('ipinfo', 'US', '203.0.113.11'),
        ])
        self.assertEqual(mismatch['verdict']['code'], 'mixed')
        self.assertIn('地址不一致', mismatch['verdict']['label'])
        single = vps_test._ip_identity_result([source('cloudflare', 'US')])
        self.assertEqual(single['verdict']['code'], 'single')
        self.assertIsNone(single['native'])
        failed = vps_test._ip_identity_result([
            {'key': 'cloudflare', 'error': 'boom'}, {'key': 'ipinfo', 'error': 'boom'},
        ])
        self.assertEqual(failed['verdict']['code'], 'error')

    def test_unlock_ip_identity_parses_sources(self):
        def fake_http(family, url, **kwargs):
            if 'cloudflare' in url:
                body = 'ip=203.0.113.10\nloc=CN\n'
            elif 'ipinfo' in url:
                body = json.dumps({'data': {
                    'ip': '203.0.113.10', 'country': 'US',
                    'city': 'Los Angeles', 'region': 'California',
                    'org': 'AS64500 Example',
                    'asn': {'asn': 'AS64500', 'name': 'Example', 'type': 'hosting'},
                    'privacy': {'vpn': False, 'proxy': True, 'hosting': True},
                    'is_hosting': True, 'is_mobile': False,
                    'timezone': 'America/Los_Angeles',
                }})
            elif 'ip.sb' in url:
                body = json.dumps({'ip': '203.0.113.10', 'country_code': 'US',
                                   'isp': 'Example ISP'})
            elif 'ipwho' in url:
                body = json.dumps({'success': True, 'ip': '203.0.113.10',
                                   'country_code': 'US', 'city': 'Los Angeles',
                                   'connection': {'isp': 'Example ISP'}})
            elif 'scamalytics' in url:
                body = '<div>Fraud Score: 12</div>'
            else:
                raise AssertionError(url)
            return {'code': 200, 'url': url, 'body': body, 'error': ''}

        with patch.object(vps_test, '_http', side_effect=fake_http):
            identity = vps_test._unlock_ip_identity('4')
        self.assertEqual(identity['address'], '203.0.113.10')
        self.assertEqual(identity['countries'], ['CN', 'US'])
        self.assertEqual(identity['verdict']['code'], 'partial-china')
        self.assertTrue(identity['china'])
        self.assertEqual(identity['quality']['risk']['score'], 12)
        self.assertEqual(identity['quality']['network_type'], '机房/IDC')
        self.assertIn('代理', identity['quality']['privacy_flags'])
        self.assertEqual({source['key'] for source in identity['sources']},
                         {'cloudflare', 'ipinfo', 'ip.sb', 'ipwho'})

    def test_ipv6_requests_are_rejected_when_switch_is_off(self):
        with self.assertRaises(ValueError):
            vps_test.run_speed('6', ipv6_allowed=False)
        with self.assertRaises(ValueError):
            vps_test.run_unlock('6', ipv6_allowed=False)


if __name__ == '__main__':
    unittest.main()
