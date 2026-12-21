"""Offline fixtures only: never read system logs or query real IP services."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import access_log as log
import geo_world


def journal(message, second=0):
    return json.dumps(dict(MESSAGE=message, __REALTIME_TIMESTAMP=str((1700000000 + second) * 10**6)))


class AccessLogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.records = {}
        log._region_names.cache_clear()
        self.addCleanup(log._region_names.cache_clear)

        def journalctl(argv, **kwargs):
            self.assertEqual(argv[0], 'journalctl')
            self.assertNotIn('shell', kwargs)
            self.assertLessEqual(kwargs['timeout'], 2)
            self.assertIn('--lines=500', argv)
            self.assertIn('--output-fields=MESSAGE', argv)
            self.assertNotIn('--all', argv)
            self.assertNotIn('_TRANSPORT=kernel', argv)
            key = next(k for k, value in log._SOURCES.items() if value[1] in argv)
            output = self.records.get(key, [])
            if isinstance(output, Exception):
                raise output
            return subprocess.CompletedProcess(argv, 0, '\n'.join(output), '')

        for name, target in [('run', patch('subprocess.run', side_effect=journalctl)),
                             ('select', patch('select.select', return_value=([], [2], []))),
                             ('write', patch('os.write')), ('geo', patch.object(log, '_GEO_DIR', self.root)),
                             ('dbip', patch.object(log, '_DBIP_PATH', self.root / 'dbip-city-lite.mmdb')),
                             ('zone', patch.object(log.clock, 'zone', return_value=log.clock.ZoneInfo('Asia/Shanghai'))),
                             ('iso', patch.object(log, '_ISO_DIR', self.root))]:
            setattr(self, name, target.start())
            self.addCleanup(target.stop)

    def test_only_login_results_and_logout_are_recorded_on_both_panels(self):
        request = SimpleNamespace(remote_addr='::ffff:192.0.2.8',
                                  form={'password': 'never-log'}, path='/private-login',
                                  headers={'X-Forwarded-For': '10.1.1.1'})
        for source, prefix in [('panel', 'panel.'), ('tenant', '')]:
            for endpoint, method, status, event in [
                    ('login', 'POST', 302, 'login_ok'), ('login', 'POST', 200, 'login_fail'),
                    ('logout', 'GET', 302, 'logout'), ('traffic', 'GET', 200, None),
                    ('index', 'GET', 200, None), ('login', 'GET', 200, None),
                    ('login', 'POST', 404, None), (None, 'GET', 404, None)]:
                with self.subTest(source=source, endpoint=endpoint, method=method, status=status):
                    request.endpoint = prefix + endpoint if endpoint else None
                    request.method = method
                    self.write.reset_mock()
                    port = Mock(return_value='40789')
                    log.record_request(source, request, SimpleNamespace(status_code=status), port)
                    if event is None:
                        self.write.assert_not_called()
                        port.assert_not_called()
                    else:
                        port.assert_called_once_with()
                        expected = f'HUILANG-ACCESS {source} {event} 192.0.2.8 40789\n'.encode()
                        self.write.assert_called_once_with(2, expected)

    def test_record_drops_malformed_input_and_does_not_block_on_backpressure(self):
        log.record('tenant', '127.0.0.1\nforged', 'login_ok')
        log.record('tenant', '127.0.0.1', 'not_found')
        log.record('panel', '127.0.0.1', 'visit')
        log.record('panel', '127.0.0.1', 'evil')
        log.record('ssh', '127.0.0.1', 'login_ok')
        self.select.return_value = ([], [], [])
        log.record('panel', '127.0.0.1', 'login_fail')
        self.write.assert_not_called()
        self.select.return_value = ([], [2], [])
        self.write.side_effect = BrokenPipeError()
        log.record('tenant', '192.0.2.1', 'login_ok', '123\nspoof')
        self.write.assert_called_once_with(2, b'HUILANG-ACCESS tenant login_ok 192.0.2.1 -\n')

    def test_filter_and_merge_events_without_raw_messages(self):
        self.records = {
            'panel': [journal('HUILANG-ACCESS panel login_fail 127.0.0.1 15432', 3),
                      journal('HUILANG-ACCESS tenant login_fail 127.0.0.1 15432'),
                      journal('HUILANG-ACCESS panel login_ok malformed 15432'), journal(None), 'malformed JSON'],
            'tenant': [journal('HUILANG-ACCESS tenant logout 2001:db8::5 41001', 4)],
            'ssh': [journal('Failed password for invalid user secret from 192.0.2.3 port 12345 ssh2', 1),
                    journal('Accepted publickey for secret from 192.0.2.4 port 54321 ssh2: KEY fingerprint', 5),
                    journal('Invalid user secret from 192.0.2.1 port 2222')],
        }
        result = log.query({'source': 'all'})
        self.assertEqual(self.run.call_count, 3)
        rows = result['rows']
        self.assertEqual([r['event'] for r in rows], ['登录成功', '退出登录', '登录失败', '登录失败'])
        self.assertEqual(rows[0]['time'], '2023-11-15 06:13:25')
        self.assertIn('Asia/Shanghai（UTC+08:00）', result['window'])
        self.assertEqual([r['port'] for r in rows], ['', '41001', '15432', ''])
        self.assertEqual(rows[2]['location'], '本机')
        self.assertEqual(rows[3]['location'], '内网或保留地址')
        for field in ['secret', 'fingerprint', 'malformed']:
            self.assertNotIn(field, str(result))
        self.assertIn('无可用', result['geo'])
        self.zone.return_value = log.clock.ZoneInfo('UTC')
        result = log.query({'source': 'ssh', 'ip': '::ffff:192.0.2.3'})
        self.assertEqual(result['rows'][0]['time'], '2023-11-14 22:13:21')
        self.assertIn('UTC（UTC+00:00）', result['window'])
        self.assertEqual([r['ip'] for r in result['rows']], ['192.0.2.3'])
        self.assertIn('_UID=0', self.run.call_args[0][0])
        self.assertNotIn('::ffff:192.0.2.3', self.run.call_args[0][0])

    def test_repeated_hour_has_distinct_offsets_and_one_zone_for_all_sources(self):
        self.zone.side_effect = [log.clock.ZoneInfo('America/New_York')]
        self.records = {
            'panel': [journal('HUILANG-ACCESS panel login_ok 127.0.0.1 9999', 1699162200 - 1700000000)],
            'tenant': [journal('HUILANG-ACCESS tenant logout 127.0.0.1 41001', 1699165800 - 1700000000)],
        }
        result = log.query({})
        self.assertEqual([r['time'] for r in result['rows']], [
            '2023-11-05 01:30:00（UTC-05:00）', '2023-11-05 01:30:00（UTC-04:00）'])
        self.assertIn('America/New_York', result['window'])
        self.zone.assert_called_once_with()

    def test_restrict_filters_before_launching_any_command(self):
        for data in [None, {'group': 'panel'}, {'group': []}, {'source': '-u.other'}, {'source': []},
                     {'group': 'other'}, {'source': 'firewall'}, {'limit': -1}, {'ip': []},
                     {'ip': '192.0.2.1/24'}, {'ip': '2026-01-01'}, {'ip': 'fe80::1%eth0'}]:
            with self.assertRaises(ValueError):
                log.query(data)
        self.run.assert_not_called()

    def test_groups_intersect_sources_and_do_not_read_unrelated_journals(self):
        self.records = {
            'panel': [journal('HUILANG-ACCESS panel login_ok 192.0.2.1 1234', 7),
                      journal('HUILANG-ACCESS panel visit 192.0.2.2 1234', 6),
                      journal('HUILANG-ACCESS panel login_ok 192.0.2.1 1234 /sub/secret-key', 8)],
            'tenant': [journal('HUILANG-ACCESS tenant logout 192.0.2.3 4321', 5),
                       journal('HUILANG-ACCESS tenant not_found 192.0.2.4 -', 4),
                       journal('HUILANG-ACCESS tenant login_fail 192.0.2.5 4321', 3)],
            'ssh': [journal('Failed password for secret-name from 192.0.2.6 port 12345 ssh2', 2)],
            'firewall': [journal('[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.7 DPT=443', 1)],
        }
        for group, source, journals, expected in [
                ('all', 'all', ['panel', 'tenant', 'ssh'], [1, 3, 5, 6]),
                ('all', 'panel', ['panel'], [1]), ('all', 'tenant', ['tenant'], [3, 5]),
                ('ssh', 'all', ['ssh'], [6]), ('ssh', 'ssh', ['ssh'], [6]),
                ('login', 'all', ['panel', 'tenant'], [1, 3, 5]), ('login', 'tenant', ['tenant'], [3, 5]),
                ('ssh', 'tenant', [], []), ('login', 'ssh', [], [])]:
            with self.subTest(group=group, source=source):
                self.run.reset_mock()
                result = log.query(dict(group=group, source=source))
                self.assertEqual([r['ip'] for r in result['rows']], [f'192.0.2.{n}' for n in expected])
                self.assertEqual([call.args[0][-1] for call in self.run.call_args_list],
                                 [log._SOURCES[key][-1] for key in journals])
                self.assertNotIn('secret', str(result))

    def test_group_and_ip_filter_before_limiting(self):
        self.records['panel'] = [journal('HUILANG-ACCESS panel login_ok 192.0.2.1 1234')]
        for i in range(1, 61):
            self.records['panel'].append(journal('HUILANG-ACCESS panel visit 192.0.2.1 1234', i))
            self.records['panel'].append(journal('HUILANG-ACCESS panel login_fail 192.0.2.2 1234', i))
        result = log.query(dict(group='login', ip='::ffff:192.0.2.1', limit=50))
        self.assertEqual([r['event'] for r in result['rows']], ['登录成功'])

    def test_partial_errors_and_limit(self):
        self.records['ssh'] = subprocess.TimeoutExpired('journalctl', 1)
        self.records['tenant'] = OSError('secret')
        self.records['panel'] = [journal('HUILANG-ACCESS panel login_ok 8.8.8.8 9999', i) for i in range(100)]
        result = log.query({'limit': '50'})
        self.assertEqual(len(result['rows']), 50)
        self.assertEqual(result['rows'][0]['location'], '未知')
        self.assertEqual(len(result['warnings']), 2)
        self.assertNotIn('secret', str(result))

    def test_optional_geoip_db_per_address_and_mmdb_priority(self):
        self.records['panel'] = [journal('HUILANG-ACCESS panel login_ok 8.8.8.8 9999')] * 3
        (self.root / 'GeoIP.dat').touch()
        (self.root / 'GeoIPv6.dat').touch()
        legacy, modern, babel = Mock(), Mock(), Mock()
        babel.Locale.parse.return_value.territories = {'US': '美国', 'GB': '英国'}
        legacy.open.return_value.country_code_by_addr.return_value = 'US'
        legacy.open.return_value.country_code_by_addr_v6.return_value = 'GB'
        reader = modern.open_database.return_value
        reader.get.return_value = {'country': {'names': {'zh-CN': '某国'}}, 'city': {'names': {'en': 'Example'}}}
        with patch.dict(sys.modules, {'GeoIP': legacy, 'maxminddb': modern, 'babel': babel}):
            result = log.query({})
            self.assertEqual(result['rows'][0]['location'], '美国')
            legacy.open.return_value.country_code_by_addr.assert_called_once_with('8.8.8.8')
            self.records['tenant'] = [journal('HUILANG-ACCESS tenant login_ok 2606:4700:4700::1111 45678')]
            result = log.query({'source': 'tenant'})
            self.assertEqual(result['rows'][0]['location'], '英国')
            legacy.open.return_value.country_code_by_addr_v6.assert_called_once_with('2606:4700:4700::1111')
            babel.Locale.parse.assert_called_once_with('zh_CN')
            (self.root / 'GeoLite2-City.mmdb').touch()
            result = log.query({'source': 'panel'})
            reader.get.assert_called_once_with('8.8.8.8')
            reader.close.assert_called_once_with()
            self.assertEqual(result['rows'][0]['location'], '某国')
            reader.get.side_effect = ValueError('private')
            self.assertEqual(log.query({'source': 'panel'})['rows'][0]['location'], '美国')
            legacy.open.return_value.country_code_by_addr.return_value = None
            result = log.query({'source': 'panel'})
            self.assertEqual(result['rows'][0]['location'], '未知')
            self.assertTrue(result['warnings'])
            self.assertNotIn('private', str(result))

    def test_mmdb_localized_names_include_cities_without_provinces(self):
        data = {'country': {'iso_code': 'CN', 'names': {'zh-CN': '中国'}},
                'subdivisions': [{'names': {'zh-CN': '广东省'}}, {'names': {'zh-CN': '某区'}}],
                'city': {'names': {'zh-CN': '深圳市', 'en': 'Shenzhen'}}}
        self.assertEqual(log._mmdb_name(data), '中国 · 广东省 · 深圳市')
        data['city']['names'].pop('zh-CN')
        self.assertEqual(log._mmdb_name(data), '中国 · 广东省 · 深圳市')
        data['city'] = data['subdivisions'][0] = {'names': {'zh-CN': '北京市'}}
        self.assertEqual(log._mmdb_name(data), '中国 · 北京市')
        data['city'] = None
        data['subdivisions'] = [{'names': {'en': 'Beijing'}}]
        self.assertEqual(log._mmdb_name(data), '中国 · 北京市')
        del data['subdivisions']
        self.assertEqual(log._mmdb_name(data), '中国')
        data['city'] = {'names': {'zh-Hans': '深圳市', 'en': 'Example'}}
        self.assertEqual(log._mmdb_name(data), '中国 · 深圳市')
        del data['country']
        self.assertEqual(log._mmdb_name(data), '深圳市')  # 缺少国家，不猜测上级地名。

    def test_dbip_city_fills_less_specific_user_records_without_mixing_databases(self):
        self.records['panel'] = [journal(f'HUILANG-ACCESS panel login_ok {ip} 9999') for ip in
                                 ['8.8.8.8', '2001:4860:4860::8888', '9.9.9.9', '1.1.1.1', '8.8.4.4']]
        (self.root / 'GeoLite2-City.mmdb').touch()
        (self.root / 'GeoLite2-Country.mmdb').touch()
        self.dbip.touch()
        user, dbip, country, modern = Mock(), Mock(), Mock(), Mock()
        modern.open_database.side_effect = [user, dbip, country]
        base = {'country': {'names': {'zh-CN': '某国'}}}
        province = dict(base, subdivisions=[{'names': {'zh-CN': '某州'}}])
        user.get.side_effect = [base, None, dict(base, city={'names': {'zh-CN': '某市'}}), province, None]
        # DB-IP 的官方示例中省/市可只有英文；不同库的地名不能混用。
        dbip.get.side_effect = [
            {'country': {'iso_code': 'US', 'names': {'zh-CN': '美国'}},
             'subdivisions': [{'iso_code': 'CA', 'names': {'en': 'California'}}],
             'city': {'names': {'en': 'Mountain View'}}},
            {'country': {'iso_code': 'JP', 'names': {'zh-CN': '日本'}}, 'city': {'names': {'en': 'Tokyo'}}},
            ValueError('unreadable'), None,
        ]
        country.get.return_value = {'country': {'names': {'zh-CN': '美国'}}}
        with patch.dict(sys.modules, {'maxminddb': modern}):
            result = log.query({'source': 'panel'})
        self.assertIn('GeoLite2 City → DB-IP City Lite → GeoLite2 Country', result['geo'])
        self.assertEqual([row['location'] for row in result['rows']],
                         ['美国 · 加利福尼亚州 · 山景城', '日本 · 东京', '某国 · 某市', '某国 · 某州', '美国'])
        self.assertEqual([call.args[0] for call in dbip.get.call_args_list],
                         ['8.8.8.8', '2001:4860:4860::8888', '1.1.1.1', '8.8.4.4'])
        country.get.assert_called_once_with('8.8.4.4')
        for db in (user, dbip, country):
            db.close.assert_called_once_with()

    def test_lan_loopback_and_reserved_never_query_a_database(self):
        lookup = Mock()
        for address in ['10.0.0.1', '172.31.0.1', '192.168.1.1', '100.64.0.5', '::ffff:192.168.0.1',
                        '169.254.1.1', 'fd00::1', 'fe80::1']:
            self.assertEqual(log._location(log._address(address), lookup), '局域网')
        for address in ['127.0.0.1', '::1', '::ffff:127.0.0.2']:
            self.assertEqual(log._location(log._address(address), lookup), '本机')
        for address in ['0.0.0.0', '192.0.2.1', '2001:db8::1', '::']:
            self.assertEqual(log._location(log._address(address), lookup), '内网或保留地址')
        lookup.assert_not_called()

    def test_locations_handles_single_ip_ranges_and_anywhere(self):
        log._LOCATION_CACHE.clear()
        self.addCleanup(log._LOCATION_CACHE.clear)
        with patch.object(log, '_database',
                          return_value=('测试库', lambda ip: '中国 · 广东 · 深圳' if str(ip) == '1.1.1.1' else '')):
            result = log.locations(['Anywhere', 'Anywhere (v6)', '192.168.1.0/24', '1.1.1.1', 'bad'])
        self.assertEqual(result, {
            'Anywhere': '全部来源',
            'Anywhere (v6)': '全部来源',
            '192.168.1.0/24': '网段',
            '1.1.1.1': '中国 · 广东 · 深圳',
            'bad': '未知',
        })

    def test_iso_codes_fallback_without_babel_and_without_chinese_translations(self):
        for standard, item in [('3166-1', {'alpha_2': 'US', 'name': 'United States'}),
                               ('3166-2', {'code': 'US-CA', 'name': 'California'})]:
            (self.root / f'iso_{standard}.json').write_text(json.dumps({standard: [item]}), encoding='utf-8')
        data = {'country': {'iso_code': 'US'}, 'subdivisions': [{'iso_code': 'CA'}],
                'city': {'names': {'en': 'Example'}}}
        with patch.dict(sys.modules, {'babel': None}), patch('gettext.translation') as translations, \
                patch.object(geo_world, 'gazetteer', return_value=geo_world.Gazetteer()):
            translations.return_value.gettext.side_effect = {'United States': '美国', 'California': '加利福尼亚州'}.get
            self.assertEqual(log._mmdb_name(data), '美国 · 加利福尼亚州')
            log._region_names.cache_clear()
            translations.return_value.gettext.side_effect = lambda value: value
            self.assertEqual(log._mmdb_name(data), '')
            log._region_names.cache_clear()
            translations.side_effect = FileNotFoundError()
            self.assertEqual(log._mmdb_name(data), '')
            data['country']['names'] = {'en': 'United States'}
            self.assertEqual(log._mmdb_name(data), '')
        self.assertEqual(log._mmdb_name(data), '美国 · 加利福尼亚州')

    def test_chinese_only_log_results_offline_and_unknown_after_all_databases(self):
        addresses = ['8.8.8.8', '2606:4700:4700::1111', '1.1.1.1', '9.9.9.9']
        self.records['panel'] = [journal(f'HUILANG-ACCESS panel login_ok {ip} 1234') for ip in addresses]
        (self.root / 'GeoLite2-City.mmdb').touch()
        self.dbip.touch()
        module, user, backup = Mock(), Mock(), Mock()
        module.open_database.side_effect = [user, backup]
        unknown = {'country': {'iso_code': 'ZZ', 'names': {'en': 'Unknown'}},
                   'city': {'names': {'zh-CN': '城市 ABC', 'en': 'Example'}}}
        us = {'country': {'iso_code': 'US'}, 'subdivisions': [{'iso_code': 'CA'}],
              'city': {'names': {'en': 'Example'}}}
        user.get.side_effect = [unknown, us, us, unknown]
        backup.get.side_effect = [None, dict(us, city={'names': {'en': 'Fremont'}}), None,
                                  {'country': {'names': {'en': 'Germany'}}}]
        with patch.dict(sys.modules, {'maxminddb': module}), patch('socket.create_connection') as connect:
            result = log.query({'source': 'panel'})
        connect.assert_not_called()
        self.assertEqual([row['ip'] for row in result['rows']], addresses)
        self.assertEqual([row['location'] for row in result['rows']],
                         ['未知', '美国 · 加利福尼亚州 · 弗里蒙特', '美国 · 加利福尼亚州', '德国'])
        self.assertTrue(all(row['event'] == '登录成功' and row['port'] == '1234' for row in result['rows']))

    def test_per_ip_country_database_fallback_and_private_addresses(self):
        self.records['panel'] = [journal(f'HUILANG-ACCESS panel login_ok {ip} 9999', i) for i, ip in
                                 enumerate(['8.8.8.8', '1.1.1.1', '127.0.0.1', '192.168.1.1'])]
        city, country, modern = Mock(), Mock(), Mock()
        for kind in ('City', 'Country'):
            (self.root / f'GeoLite2-{kind}.mmdb').touch()
        modern.open_database.side_effect = [city, country]
        city.get.side_effect = [{'country': {'names': {'zh-CN': '某国'}}}, None]
        country.get.return_value = {'country': {'names': {'zh-CN': '美国'}}}
        with patch.dict(sys.modules, {'maxminddb': modern}):
            result = log.query({'group': 'login'})
        self.assertEqual([r['location'] for r in result['rows']], ['局域网', '本机', '某国', '美国'])
        self.assertEqual(city.get.call_count, 2)
        country.get.assert_called_once_with('8.8.8.8')
        city.close.assert_called_once_with()
        country.close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
