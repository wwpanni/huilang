"""Offline fixtures only: never read system logs or query real IP services."""
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import access_log as log


def journal(message, second=0):
    return json.dumps(dict(MESSAGE=message, __REALTIME_TIMESTAMP=str((1700000000 + second) * 10**6)))


class AccessLogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.records = {}

        def journalctl(argv, **kwargs):
            self.assertEqual(argv[0], 'journalctl')
            self.assertNotIn('shell', kwargs)
            self.assertLessEqual(kwargs['timeout'], 2)
            self.assertIn('--lines=500', argv)
            self.assertIn('--output-fields=MESSAGE', argv)
            self.assertNotIn('--all', argv)
            key = next(k for k, value in log._SOURCES.items() if value[1] in argv)
            output = self.records.get(key, [])
            if isinstance(output, Exception):
                raise output
            return subprocess.CompletedProcess(argv, 0, '\n'.join(output), '')

        for name, target in [('run', patch('subprocess.run', side_effect=journalctl)),
                             ('select', patch('select.select', return_value=([], [2], []))),
                             ('write', patch('os.write')), ('geo', patch.object(log, '_GEO_DIR', self.root))]:
            setattr(self, name, target.start())
            self.addCleanup(target.stop)

    def test_access_headers_logged_only_on_navigation(self):
        request = SimpleNamespace(remote_addr='::ffff:192.0.2.8', endpoint='panel.login', method='POST',
                                  form={'password': 'never-log'}, path='/private-login',
                                  headers={'X-Forwarded-For': '10.1.1.1'})
        response = SimpleNamespace(status_code=302)
        log.record_request('panel', request, response, '8080')
        self.write.assert_called_once_with(2, b'HUILANG-ACCESS panel login_ok 192.0.2.8 8080\n')
        for endpoint, method, status, event in [('index', 'GET', 200, 'visit'), ('login', 'POST', 200, 'login_fail'),
                                                ('logout', 'GET', 302, 'logout'), ('traffic', 'GET', 200, None),
                                                ('login', 'POST', 404, 'not_found')]:
            request.endpoint, request.method, response.status_code = endpoint, method, status
            self.write.reset_mock()
            port = Mock(return_value='40789')
            log.record_request('tenant', request, response, port)
            if event is None:
                self.write.assert_not_called()
                port.assert_not_called()
                continue
            expected_port = '40789' if status != 404 else '-'
            if status == 404:
                port.assert_not_called()
            expected = f'HUILANG-ACCESS tenant {event} 192.0.2.8 {expected_port}\n'.encode()
            self.write.assert_called_once_with(2, expected)

    def test_record_drops_malformed_input_and_does_not_block_on_backpressure(self):
        log.record('tenant', '127.0.0.1\nforged', 'visit')
        log.record('panel', '127.0.0.1', 'evil')
        log.record('ssh', '127.0.0.1', 'login_ok')
        self.select.return_value = ([], [], [])
        log.record('panel', '127.0.0.1', 'visit')
        self.write.assert_not_called()
        self.select.return_value = ([], [2], [])
        self.write.side_effect = BrokenPipeError()
        log.record('tenant', '192.0.2.1', 'login_ok', '123\nspoof')
        self.write.assert_called_once_with(2, b'HUILANG-ACCESS tenant login_ok 192.0.2.1 -\n')

    def test_filter_and_merge_events_without_raw_messages(self):
        self.records = {
            'panel': [journal('HUILANG-ACCESS panel login_fail 127.0.0.1 15432', 3),
                      journal('HUILANG-ACCESS tenant login_fail 127.0.0.1 15432'),
                      journal('HUILANG-ACCESS panel visit malformed 15432'), journal(None), 'malformed JSON'],
            'tenant': [journal('HUILANG-ACCESS tenant not_found 2001:db8::5 -', 4)],
            'ssh': [journal('Failed password for invalid user secret from 192.0.2.3 port 12345 ssh2', 1),
                    journal('Accepted publickey for secret from 192.0.2.4 port 54321 ssh2: KEY fingerprint', 5),
                    journal('Invalid user secret from 192.0.2.1 port 2222')],
            'firewall': [journal('[UFW BLOCK] IN=eth0 OUT= MAC=foo SRC=10.0.0.3 DST=192.0.2.4 PROTO=TCP DPT=443', 2),
                         journal('[UFW BLOCK] IN=eth0 OUT=eth1 SRC=192.0.2.2 DPT=999'),
                         journal('[UFW ALLOW] IN= OUT=eth1 SRC=192.0.2.2 DPT=999')]
        }
        result = log.query({'source': 'all'})
        self.assertEqual(self.run.call_count, 4)
        rows = result['rows']
        self.assertEqual([r['event'] for r in rows], ['登录成功', '访问不存在的地址', '登录失败', '拦截', '登录失败'])
        self.assertEqual(rows[0]['time'], datetime.fromtimestamp(1700000005).strftime('%Y-%m-%d %H:%M:%S'))
        self.assertEqual([r['port'] for r in rows], ['', '', '15432', '443', ''])
        self.assertEqual(rows[2]['location'], '本机')
        self.assertEqual(rows[3]['location'], '内网或保留地址')
        for field in ['secret', 'fingerprint', 'malformed', 'eth0']:
            self.assertNotIn(field, str(result))
        self.assertIn('无可用', result['geo'])
        result = log.query({'source': 'ssh', 'ip': '::ffff:192.0.2.3'})
        self.assertEqual([r['ip'] for r in result['rows']], ['192.0.2.3'])
        self.assertIn('_UID=0', self.run.call_args[0][0])
        self.assertNotIn('::ffff:192.0.2.3', self.run.call_args[0][0])

    def test_restrict_filters_before_launching_any_command(self):
        for data in [None, {'source': '-u.other'}, {'source': []}, {'limit': -1}, {'ip': []},
                     {'ip': '192.0.2.1/24'}, {'ip': '2026-01-01'}, {'ip': 'fe80::1%eth0'}]:
            with self.assertRaises(ValueError):
                log.query(data)
        self.run.assert_not_called()

    def test_partial_errors_and_limit(self):
        self.records['ssh'] = subprocess.TimeoutExpired('journalctl', 1)
        self.records['tenant'] = OSError('secret')
        self.records['panel'] = [journal('HUILANG-ACCESS panel visit 8.8.8.8 9999', i) for i in range(100)]
        result = log.query({'limit': '50'})
        self.assertEqual(len(result['rows']), 50)
        self.assertEqual(result['rows'][0]['location'], '未知')
        self.assertEqual(len(result['warnings']), 2)
        self.assertNotIn('secret', str(result))

    def test_optional_geoip_db_per_address_and_mmdb_priority(self):
        self.records['panel'] = [journal('HUILANG-ACCESS panel visit 8.8.8.8 9999')] * 3
        (self.root / 'GeoIP.dat').touch()
        (self.root / 'GeoIPv6.dat').touch()
        legacy, modern = Mock(), Mock()
        legacy.open.return_value.country_name_by_addr.return_value = 'Example'
        legacy.open.return_value.country_name_by_addr_v6.return_value = 'Example6'
        reader = modern.open_database.return_value
        reader.get.return_value = {'country': {'names': {'zh-CN': '某国'}}, 'city': {'names': {'en': 'Example'}}}
        with patch.dict(sys.modules, {'GeoIP': legacy, 'maxminddb': modern}):
            result = log.query({})
            self.assertEqual(result['rows'][0]['location'], 'Example')
            legacy.open.return_value.country_name_by_addr.assert_called_once_with('8.8.8.8')
            self.records['tenant'] = [journal('HUILANG-ACCESS tenant visit 2606:4700:4700::1111 45678')]
            result = log.query({'source': 'tenant'})
            self.assertEqual(result['rows'][0]['location'], 'Example6')
            (self.root / 'GeoLite2-City.mmdb').touch()
            result = log.query({'source': 'panel'})
            reader.get.assert_called_once_with('8.8.8.8')
            reader.close.assert_called_once_with()
            self.assertEqual(result['rows'][0]['location'], '某国 · Example')
            reader.get.side_effect = ValueError('private')
            result = log.query({'source': 'panel'})
            self.assertEqual(result['rows'][0]['location'], '未知')
            self.assertTrue(result['warnings'])


if __name__ == '__main__':
    unittest.main()
