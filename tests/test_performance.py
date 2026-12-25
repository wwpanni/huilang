"""Optional BBR, GOGC and Xray sniffing switches."""
import hashlib
import json
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import performance

try:
    from .test_tenant_access import ROOT, load_panel
except ImportError:
    from test_tenant_access import ROOT, load_panel


class PerformanceModuleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / 'performance.json'
        self.state = self.root / 'performance-restore.json'
        self.sysctl = self.root / 'sysctl.d' / '99-huilang-performance.conf'
        self.systemd = self.root / 'systemd'
        self.systemd.mkdir()
        self.qdisc = self.root / 'default_qdisc'
        self.cc = self.root / 'tcp_congestion_control'
        self.cc_list = self.root / 'tcp_available_congestion_control'
        self.ipv6_disable = self.root / 'disable_ipv6_all'
        self.ipv6_default = self.root / 'disable_ipv6_default'
        self.ipv6_lo = self.root / 'disable_ipv6_lo'
        self.ipv6_addrs = self.root / 'if_inet6'
        self.ipv6_route = self.root / 'ipv6_route'
        self.sysctl_ipv6 = self.root / 'sysctl.d' / '99-huilang-ipv6.conf'
        self.ipv6_state = self.root / 'ipv6-state.json'
        self.qdisc.write_text('fq_codel\n')
        self.cc.write_text('cubic\n')
        self.cc_list.write_text('cubic reno bbr\n')
        self.ipv6_disable.write_text('0\n')
        self.ipv6_default.write_text('0\n')
        self.ipv6_lo.write_text('0\n')
        self.ipv6_addrs.write_text(
            '240e0d20123456780000000000000001 02 40 00 00 eth0\n'
            'fe800000000000000000000000000001 02 40 20 80 eth0\n'
            '00000000000000000000000000000001 01 80 10 80 lo\n')
        self.ipv6_route.write_text(
            '00000000000000000000000000000000 00 00000000000000000000000000000000 00 '
            '00000000000000000000000000000000 00000400 00000000 00000000 00000000 eth0\n')
        for name, value in {
            'CONFIG': self.config,
            'RESTORE_STATE': self.state,
            'SYSCTL_FILE': self.sysctl,
            'SYSTEMD_DIR': self.systemd,
            'PROC_QDISC': self.qdisc,
            'PROC_CC': self.cc,
            'PROC_CC_LIST': self.cc_list,
            'PROC_IPV6_DISABLE': self.ipv6_disable,
            'PROC_IPV6_DEFAULT': self.ipv6_default,
            'PROC_IPV6_LO': self.ipv6_lo,
            'PROC_IPV6_ADDRS': self.ipv6_addrs,
            'PROC_IPV6_ROUTE': self.ipv6_route,
            'SYSCTL_IPV6_FILE': self.sysctl_ipv6,
            'IPV6_STATE': self.ipv6_state,
        }.items():
            guard = patch.object(performance, name, value)
            guard.start()
            self.addCleanup(guard.stop)

    def run_mock(self, calls, fail_bb=False, fail_ipv6=False):
        def run(args, timeout=30):
            calls.append(args)
            if args == ['systemctl', 'restart', 'systemd-sysctl.service']:
                if fail_ipv6 and self.sysctl_ipv6.exists() and 'disable_ipv6' in self.sysctl_ipv6.read_text():
                    raise RuntimeError('injected ipv6 failure')
                text = self.sysctl.read_text() if self.sysctl.exists() else ''
                if fail_bb and 'net.ipv4.tcp_congestion_control = bbr' in text:
                    raise RuntimeError('injected sysctl failure')
                values = {}
                for line in text.splitlines():
                    if '=' in line:
                        key, value = line.split('=', 1)
                        values[key.strip()] = value.strip()
                if 'net.core.default_qdisc' in values:
                    self.qdisc.write_text(values['net.core.default_qdisc'] + '\n')
                if 'net.ipv4.tcp_congestion_control' in values:
                    self.cc.write_text(values['net.ipv4.tcp_congestion_control'] + '\n')
                if self.sysctl_ipv6.exists():
                    values = {}
                    for line in self.sysctl_ipv6.read_text().splitlines():
                        if '=' in line:
                            key, value = line.split('=', 1)
                            values[key.strip()] = value.strip()
                    targets = {
                        'net.ipv6.conf.all.disable_ipv6': self.ipv6_disable,
                        'net.ipv6.conf.default.disable_ipv6': self.ipv6_default,
                        'net.ipv6.conf.lo.disable_ipv6': self.ipv6_lo,
                    }
                    for key, path in targets.items():
                        if key in values:
                            path.write_text(values[key] + '\n')
            if args[:2] == ['systemctl', 'list-units']:
                stdout = (
                    'xray.service loaded active running Xray\n'
                    'huilang-hysteria@demo.service loaded active running Hysteria\n'
                    'huilang-limit-xray@one.service loaded active running Xray\n'
                    'huilang-limit-hysteria@two.service loaded active running Hysteria\n'
                    'huilang-limit.service loaded active running Limit\n'
                    'fail2ban.service loaded active running Fail2ban\n'
                )
                return subprocess.CompletedProcess(args, 0, stdout, '')
            return subprocess.CompletedProcess(args, 0, '', '')
        return Mock(side_effect=run)

    def test_defaults_roundtrip_and_invalid_file(self):
        self.assertEqual(performance.settings(),
                         {'bbr': False, 'gogc': 50, 'sniffing_off': False, 'ipv6': True})
        self.assertTrue(performance.sniffing_enabled())
        self.assertEqual(performance.save(bbr=True, sniffing_off=True),
                         {'bbr': True, 'gogc': 50, 'sniffing_off': True, 'ipv6': True})
        self.assertEqual(performance.settings()['bbr'], True)
        self.assertFalse(performance.sniffing_enabled())
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o644)
        self.config.write_text(json.dumps({'bbr': False, 'gogc': True, 'sniffing_off': False}))
        self.assertEqual(performance.settings()['gogc'], 100)
        self.config.write_text(json.dumps({'gogc': 999}))
        self.assertEqual(performance.settings()['gogc'], 50)
        self.config.write_text('{broken')
        self.assertEqual(performance.settings(),
                         {'bbr': False, 'gogc': 50, 'sniffing_off': False, 'ipv6': True})

    def test_bbr_records_baseline_and_restores_it(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls)):
            performance.apply_bbr(True)
            self.assertEqual(self.qdisc.read_text().strip(), 'fq')
            self.assertEqual(self.cc.read_text().strip(), 'bbr')
            self.assertIn('net.core.default_qdisc = fq', self.sysctl.read_text())
            self.assertIn('net.ipv4.tcp_congestion_control = bbr', self.sysctl.read_text())
            state = json.loads(self.state.read_text())
            self.assertEqual(state['bbr'], {'default_qdisc': 'fq_codel', 'tcp_congestion_control': 'cubic'})
            performance.apply_bbr(False)
            self.assertEqual(self.qdisc.read_text().strip(), 'fq_codel')
            self.assertEqual(self.cc.read_text().strip(), 'cubic')
            self.assertFalse(self.sysctl.exists())
            self.assertNotIn('bbr', json.loads(self.state.read_text()) if self.state.exists() else {})
        self.assertIn(['systemctl', 'restart', 'systemd-sysctl.service'], calls)

    def test_bbr_unsupported_kernel_changes_nothing(self):
        self.cc_list.write_text('cubic reno\n')
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls)):
            with self.assertRaises(RuntimeError) as err:
                performance.apply_bbr(True)
        self.assertIn('不支持 BBR', str(err.exception))
        self.assertFalse(self.sysctl.exists())
        self.assertEqual(calls, [['modprobe', 'tcp_bbr']])

    def test_bbr_failure_restores_original_sysctl_and_cleans_file(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls, fail_bb=True)):
            with self.assertRaises(RuntimeError):
                performance.apply_bbr(True)
        self.assertEqual(self.qdisc.read_text().strip(), 'fq_codel')
        self.assertEqual(self.cc.read_text().strip(), 'cubic')
        self.assertFalse(self.sysctl.exists())
        self.assertIn('bbr', json.loads(self.state.read_text()))

    def test_gogc_dropins_and_restarts_only_active_related_units(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls)):
            performance.apply_gogc(100)
            for unit in performance.GOGC_UNITS:
                path = self.systemd / (unit + '.d') / '10-huilang-gogc.conf'
                self.assertEqual(path.read_text(), '[Service]\nEnvironment=GOGC=100\n')
            self.assertIn(['systemctl', 'daemon-reload'], calls)
            restarted = [call for call in calls if call[:2] == ['systemctl', 'restart'] and 'systemd-sysctl.service' not in call]
            self.assertEqual(len(restarted), 1)
            self.assertEqual(set(restarted[0][2:]), {
                'xray.service', 'huilang-hysteria@demo.service',
                'huilang-limit-xray@one.service', 'huilang-limit-hysteria@two.service'})
            calls.clear()
            performance.apply_gogc(150)
            for unit in performance.GOGC_UNITS:
                path = self.systemd / (unit + '.d') / '10-huilang-gogc.conf'
                self.assertEqual(path.read_text(), '[Service]\nEnvironment=GOGC=150\n')
            calls.clear()
            performance.apply_gogc(50)
            for unit in performance.GOGC_UNITS:
                self.assertFalse((self.systemd / (unit + '.d') / '10-huilang-gogc.conf').exists())
            self.assertIn(['systemctl', 'daemon-reload'], calls)

    def test_detect_reports_current_system_state(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls)):
            status = performance.detect()
            self.assertEqual(status['settings'],
                             {'bbr': False, 'gogc': 50, 'sniffing_off': False, 'ipv6': True})
            self.assertTrue(status['bbr']['supported'])
            self.assertEqual(status['bbr']['available'], ['cubic', 'reno', 'bbr'])
            self.assertEqual(status['bbr']['qdisc'], 'fq_codel')
            self.assertEqual(status['bbr']['cc'], 'cubic')
            self.assertFalse(status['bbr']['active'])
            self.assertIsNone(status['bbr']['baseline'])
            self.assertEqual(status['gogc']['dropins'], [])
            self.assertEqual(set(status['gogc']['active_units']), {
                'xray.service', 'huilang-hysteria@demo.service',
                'huilang-limit-xray@one.service', 'huilang-limit-hysteria@two.service'})
            self.assertIsNone(status['gogc']['error'])

            performance.apply_bbr(True)
            performance.apply_gogc(150)
            status = performance.detect()
            self.assertTrue(status['bbr']['active'])
            self.assertEqual(status['bbr']['baseline'], {
                'default_qdisc': 'fq_codel', 'tcp_congestion_control': 'cubic'})
            self.assertEqual(set(status['gogc']['dropins']), set(performance.GOGC_UNITS))
            self.assertEqual(set(status['gogc']['dropin_values'].values()), {150})
            self.assertTrue(status['ipv6']['kernel_enabled'])
            self.assertEqual(status['ipv6']['addresses'], ['240e:d20:1234:5678::1'])
            self.assertTrue(status['ipv6']['default_route'])
            self.assertTrue(status['ipv6']['available'])

    def test_form_state_uses_current_system_configuration(self):
        self.qdisc.write_text('fq\n')
        self.cc.write_text('bbr\n')
        self.config.write_text(json.dumps({'bbr': False, 'gogc': 100, 'sniffing_off': False}))
        state = performance.form_state({
            'main_total': 1, 'main_enabled': 0,
            'tenant_total': 0, 'tenant_enabled': 0, 'errors': [],
        })
        self.assertEqual(state, {'bbr': True, 'gogc': 50, 'sniffing_off': True, 'ipv6': True})

        for index, unit in enumerate(performance.GOGC_UNITS[:2]):
            path = self.systemd / (unit + '.d') / '10-huilang-gogc.conf'
            path.parent.mkdir(parents=True)
            path.write_text('[Service]\nEnvironment=GOGC=%d\n' % (150 if index == 0 else 50))
        state = performance.form_state({
            'main_total': 1, 'main_enabled': 1,
            'tenant_total': 0, 'tenant_enabled': 0, 'errors': [],
        })
        self.assertEqual(state, {'bbr': True, 'gogc': 100, 'sniffing_off': False, 'ipv6': True})

        for unit in performance.GOGC_UNITS:
            path = self.systemd / (unit + '.d') / '10-huilang-gogc.conf'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('[Service]\nEnvironment=GOGC=150\n')
        state = performance.form_state()
        self.assertEqual(state, {'bbr': True, 'gogc': 150, 'sniffing_off': False, 'ipv6': True})
        self.ipv6_disable.write_text('1\n')
        self.assertFalse(performance.form_state()['ipv6'])

    def test_detect_handles_missing_proc_and_service_errors(self):
        self.cc_list.unlink()
        with patch.object(performance, '_run', side_effect=RuntimeError('systemd unavailable')):
            status = performance.detect()
        self.assertFalse(status['bbr']['supported'])
        self.assertEqual(status['bbr']['available'], [])
        self.assertTrue(status['bbr']['errors'])
        self.assertEqual(status['gogc']['active_units'], [])
        self.assertIn('systemd unavailable', status['gogc']['error'])

    def test_ipv6_switch_writes_sysctl_and_verifies(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls)):
            performance.apply_ipv6(False)
            self.assertEqual(self.ipv6_disable.read_text().strip(), '1')
            self.assertEqual(self.ipv6_default.read_text().strip(), '1')
            self.assertEqual(self.ipv6_lo.read_text().strip(), '1')
            text = self.sysctl_ipv6.read_text()
            self.assertIn('net.ipv6.conf.all.disable_ipv6 = 1', text)
            performance.apply_ipv6(True)
            self.assertEqual(self.ipv6_disable.read_text().strip(), '0')
            self.assertIn('net.ipv6.conf.all.disable_ipv6 = 0', self.sysctl_ipv6.read_text())
        self.assertIn(['systemctl', 'restart', 'systemd-sysctl.service'], calls)

    def test_ipv6_reenable_restores_addresses_and_default_route(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls)):
            performance.apply_ipv6(False)
        self.assertTrue(self.ipv6_state.exists())
        snapshot = json.loads(self.ipv6_state.read_text())
        self.assertEqual(snapshot['addresses'], [
            {'address': '240e:d20:1234:5678::1', 'prefix': 64, 'dev': 'eth0'}])
        self.assertEqual(snapshot['default_routes'], [{'dev': 'eth0', 'metric': 1024}])
        self.ipv6_addrs.write_text('')
        self.ipv6_route.write_text('')
        calls.clear()
        with patch.object(performance, '_run', self.run_mock(calls)):
            performance.apply_ipv6(True)
        self.assertIn(
            ['ip', '-6', 'addr', 'replace', '240e:d20:1234:5678::1/64', 'dev', 'eth0'],
            calls,
        )
        self.assertIn(
            ['ip', '-6', 'route', 'replace', 'default', 'dev', 'eth0', 'metric', '1024'],
            calls,
        )
        self.assertFalse(self.ipv6_state.exists())

    def test_ipv6_switch_rolls_back_and_requires_kernel_support(self):
        calls = []
        with patch.object(performance, '_run', self.run_mock(calls, fail_ipv6=True)):
            with self.assertRaises(RuntimeError):
                performance.apply_ipv6(False)
        self.assertEqual(self.ipv6_disable.read_text().strip(), '0')
        self.assertFalse(self.sysctl_ipv6.exists())
        self.ipv6_disable.unlink()
        with self.assertRaises(RuntimeError) as err:
            performance.apply_ipv6(True)
        self.assertIn('IPv6', str(err.exception))


class LimitPerformanceConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        for name in ('main', 'limit/data', 'limit/xray', 'limit/hysteria/conf.d'):
            (self.base / name).mkdir(parents=True)
        (self.base / 'limit/panel_port').write_text('55001')
        (self.base / 'limit/data/tenants.json').write_text('{"tenants":[]}')
        (self.base / 'config.json').write_text('{"inbounds":[]}')
        commands = patch.object(subprocess, 'run', side_effect=AssertionError('Unexpected command'))
        commands.start()
        self.addCleanup(commands.stop)
        self.panel = load_panel(ROOT / 'limit/app.py', self.base)
        self.perf = self.panel['performance']
        self.perf.CONFIG = self.base / 'performance.json'

    def tenant(self):
        return {
            'id': 'one', 'enabled': True, 'used_up': 0, 'used_down': 0,
            'quota_bytes': 0, 'panel_port': 41001, 'api_port': 10185,
            'vless': [{'port': 21001, 'uuid': '00000000-0000-0000-0000-000000000001',
                       'security': 'none', 'network': 'tcp', 'sni': '', 'enabled': True}],
            'hy2': [],
        }

    def test_tenant_config_and_signature_follow_sniffing_switch(self):
        tenant = self.tenant()
        enabled = self.panel['build_tenant_config'](tenant, 10185)
        self.assertIn('sniffing', enabled['inbounds'][0])
        sig_enabled = self.panel['_sig']([tenant])
        self.assertEqual(self.panel['build_tenant_config'](tenant, 10185), enabled)
        self.perf.save(sniffing_off=True)
        disabled = self.panel['build_tenant_config'](tenant, 10185)
        self.assertNotIn('sniffing', disabled['inbounds'][0])
        sig_disabled = self.panel['_sig']([tenant])
        self.assertNotEqual(sig_enabled, sig_disabled)
        self.perf.save(sniffing_off=False)
        self.assertEqual(self.panel['_sig']([tenant]), sig_enabled)
        self.assertEqual(self.panel['build_tenant_config'](tenant, 10185), enabled)


if __name__ == '__main__':
    unittest.main()
