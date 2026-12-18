"""Tenant metering and runtime recovery with local fixtures and fake services."""
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from billing import used_bytes

if __package__:
    from .test_tenant_access import ROOT, load_panel
else:
    from test_tenant_access import ROOT, load_panel


def tenant(tid='a', **fields):
    t = dict(id=tid, panel_port=41001, api_port=10185, quota_bytes=1000,
             vless=[dict(port=21001, uuid='one')], hy2=[], fwd=[])
    t.update(fields)
    return t


def forward(**fields):
    return dict(id='f', listen_port=22001, target_ip='example.org', target_port=443,
                tcp=True, udp=True, **fields)


def hy2(**fields):
    return dict(id='h', port=30001, password='placeholder', sni='example.org', listen='127.0.0.1:31001',
                secret='mock', **fields)


def stat(name, up=None, down=None, kind='user'):
    return [dict(name=f'{kind}>>>{name}>>>traffic>>>{direction}', value=str(value))
            for direction, value in [('uplink', up), ('downlink', down)] if value is not None]


def usage(row):
    return row.get('used_up', 0), row.get('used_down', 0), used_bytes(row)


class TenantBillingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.base = base / 'limit'
        for name in ('data', 'xray', 'hysteria/conf.d'):
            (self.base / name).mkdir(parents=True)
        (self.base / 'panel_port').write_text('55001')
        for target, fake in [('socket.socket', AssertionError('unexpected socket')),
                             ('subprocess.run', self.xray), ('urllib.request.urlopen', self.urlopen)]:
            guard = patch(target, side_effect=fake)
            guard.start()
            self.addCleanup(guard.stop)
        self.p = load_panel(ROOT / 'limit/app.py', base)
        self.read = self.p['load_tenants']
        self.save = self.p['save_tenants']
        self.recover = self.p['_recover_runtime']
        self.collect = self.p['_collect_once']
        self.sig = Path(self.p['XRAY_SIG'])
        self.stats, self.hy = [], {}
        self.active, self.failures, self.calls = set(), set(), []
        self.p.update(_priv_reply=self.helper, _run=self.systemctl)
        self.xunit = 'huilang-limit-xray@a'
        self.hunit = 'huilang-limit-hysteria@ta-hy2-h'

    def xray(self, cmd, **kwargs):
        self.assertEqual(cmd[:3], ['xray', 'api', 'statsquery'])
        if isinstance(self.stats, Exception):
            raise self.stats
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({'stat': self.stats}))

    def urlopen(self, req, timeout):
        self.assertEqual(req.full_url, 'http://127.0.0.1:31001/traffic')
        self.assertEqual(req.get_header('Authorization'), 'mock')
        if isinstance(self.hy, Exception):
            raise self.hy
        return io.BytesIO(json.dumps(self.hy).encode())

    def helper(self, **req):
        if req['op'] == 'iptables_redir':
            self.calls.append(('redirect', req['ports']))
            return {'ok': True}
        self.assertEqual(req['op'], 'systemctl')
        action, unit = req['action'], req['unit']
        self.calls.append((action, unit))
        self.assertIn(action, ('disable', 'start', 'restart'))
        if (action, unit) in self.failures:
            return {'ok': False}
        if action == 'disable':
            self.active.discard(unit)
        else:
            self.active.add(unit)
        return {'ok': True}

    def systemctl(self, cmd):
        self.assertEqual(cmd[:2], ['systemctl', 'is-active'])
        live = cmd[-1] in self.active
        return subprocess.CompletedProcess(cmd, 0 if live else 3, stdout='active' if live else 'inactive')

    def running(self, *tenants):
        # Existing processes already have the persisted raw baselines.
        self.save(list(tenants))
        self.sig.write_text(self.p['_sig'](self.read()))
        self.p['_next_check'] = float('inf')
        self.active.update(self.p['_services'](self.read())[0])

    def test_upgrade_counts_each_direction_once_even_with_obsolete_estimates(self):
        t = tenant(retired_up=8, retired_down=2, used_up=50, used_down=60,
                   hy2=[hy2()], fwd=[forward(last_up=20, used_up=20)])
        t['vless'][0].update(used_down=30, last_down=30)
        self.running(t)
        self.stats = (stat('ta-v21001', 4, 31) + stat('ta-fwd-f-tcp', 15, 1, 'inbound')
                      + stat('ta-fwd-f-udp', 7, 3, 'inbound')
                      + stat('ta-vless-21001', 4, 31, 'inbound'))  # no double count
        self.hy = {'u': {'tx': 3, 'rx': 2}}
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (59, 67, 126))  # historical ledger higher than node sum
        self.assertEqual((t['retired_up'], t['retired_down']), (8, 2))
        self.assertNotIn('billed_bytes', t)
        self.assertEqual(usage(t['vless'][0]), (4, 31, 35))
        self.assertEqual(usage(t['fwd'][0]), (22, 4, 26))
        self.assertEqual(usage(t['hy2'][0]), (3, 2, 5))
        t.update(billing_factor=2, billed_bytes=252, retired_billed=20, meter_epoch=1)
        self.save([t])
        self.stats = stat('ta-v21001', 6) + stat('ta-fwd-f-udp', down=4, kind='inbound')
        self.hy['u']['rx'] += 4
        self.collect()
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (61, 72, 133))
        self.assertEqual(usage(t['vless'][0]), (6, 31, 37))
        self.assertEqual(usage(t['fwd'][0]), (22, 5, 27))
        self.assertEqual(usage(t['hy2'][0]), (3, 6, 9))
        self.assertFalse(self.calls)

    def test_failed_and_partial_api_replies_do_not_reset_baselines(self):
        self.running(tenant(hy2=[hy2()], fwd=[forward()]))
        self.stats = (stat('ta-v21001', 10, 5) + stat('ta-fwd-f-tcp', 15, 1, 'inbound')
                      + stat('ta-fwd-f-udp', 5, 8, 'inbound'))
        self.hy = {'u': {'tx': 3, 'rx': 2}}
        self.collect()
        before = self.read()[0]
        self.stats, self.hy = subprocess.TimeoutExpired('mock', 6), TimeoutError()
        self.collect()
        self.stats, self.hy = [], {'u': {'tx': 0}}
        self.collect()
        self.assertEqual(self.read()[0], before)
        self.stats = stat('ta-v21001', 11) + stat('ta-fwd-f-tcp', 16, kind='inbound')
        self.hy = {}
        self.collect()
        self.stats = (stat('ta-v21001', 11, 7) + stat('ta-fwd-f-udp', 6, 8, 'inbound')
                      + stat('ta-fwd-f-tcp', 16, 0, 'inbound'))
        self.hy = {'u': {'tx': 4, 'rx': 2}}
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (37, 18, 55))
        self.assertEqual(t['fwd'][0]['last_down'], 8)
        self.stats = [{'name': 'user>>>ta-v21001>>>traffic>>>uplink'}]
        self.collect()
        self.stats = stat('ta-v21001', 14, 1) + stat('ta-fwd-f-tcp', 2, 3, 'inbound')
        self.collect()
        self.assertEqual(usage(self.read()[0]), (53, 22, 75))

    def test_partial_legacy_forward_waits_until_baseline_can_be_split(self):
        self.running(tenant(fwd=[forward(last_up=40, used_up=40)]))
        self.stats = stat('ta-fwd-f-tcp', 25, kind='inbound')
        self.collect()
        self.assertEqual(usage(self.read()[0]), (40, 0, 40))
        self.stats += stat('ta-fwd-f-udp', 20, kind='inbound')
        self.collect()
        self.assertEqual(usage(self.read()[0]), (45, 0, 45))

    def test_restart_reset_and_locked_sample_discard_stale_polls(self):
        self.running(tenant(used_up=7, vless=[dict(port=21001, uuid='one', used_up=7, last_up=7)]))
        store = self.p['traffic_store']

        def concurrent_edit(_server):
            with self.p['_lock']():
                t = self.read()[0]
                if step == 'restart':
                    t.update(runtime_epoch=1)
                elif step == 'reset':
                    t.update(meter_epoch=1, used_up=0)
                    t['vless'][0].update(used_up=0)
                else:
                    with patch.object(store, 'get_xray_maps', return_value=({'ta-v21001': {'up': 17}}, {})):
                        self.assertTrue(self.p['sample_tenant'](t))
                self.save([t])
            return {'ta-v21001': {'up': 12}}, {}

        for step, expected in [('restart', (7, 0, 7)), ('reset', (0, 0, 0)), ('sample', (10, 0, 10))]:
            with patch.object(store, 'get_xray_maps', side_effect=concurrent_edit):
                self.collect()
            self.assertEqual(usage(self.read()[0]), expected)
        self.stats = stat('ta-v21001', 19)
        self.collect()
        self.assertEqual(usage(self.read()[0]), (12, 0, 12))

    def test_two_up_eight_down_consume_ten_not_twenty(self):
        gib = 1 << 30
        self.running(tenant(quota_bytes=11*gib, billing_factor=2))
        self.stats = stat('ta-v21001', 2*gib, 8*gib)
        self.collect()
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (2*gib, 8*gib, 10*gib))
        self.assertFalse(self.p['billing'].exhausted(t))
        self.stats = stat('ta-v21001', 2*gib, 9*gib)
        self.collect()
        self.assertTrue(self.read()[0]['exhausted'])
        self.assertFalse(self.active)

    def test_at_quota_stops_all_protocols_keeps_login_and_restores_only_enabled_nodes(self):
        t = tenant(quota_bytes=15, hy2=[hy2()], fwd=[forward()])
        t['vless'].append(dict(port=21002, uuid='two', enabled=False))
        self.running(t)
        self.stats = stat('ta-v21001', 3, 2) + stat('ta-fwd-f-tcp', 2, 3, 'inbound')
        self.hy = {'u': {'tx': 1, 'rx': 4}}
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (6, 9, 15))
        self.assertTrue(t['exhausted'])
        self.assertFalse(t['enabled'])
        self.assertEqual(self.calls, [('disable', self.xunit), ('disable', self.hunit), ('redirect', [41001])])
        self.assertFalse(self.active)
        self.collect()
        self.assertEqual(usage(self.read()[0]), (6, 9, 15))
        t['quota_bytes'] = 1000
        self.p['billing'].reconcile(t, allow_restore=True)
        self.save([t])
        self.recover()
        self.assertEqual(self.active, {self.xunit, self.hunit})
        config = json.loads((self.base / 'xray/a.json').read_text())
        ports = [ib['port'] for ib in config['inbounds']]
        self.assertIn(21001, ports)
        self.assertIn(22001, ports)
        self.assertNotIn(21002, ports)
        t = self.read()[0]
        self.assertEqual(usage(t), (6, 9, 15))
        self.assertNotIn('last_protocols', t['fwd'][0])
        self.assertEqual(t['hy2'][0]['last_down'], 0)
        self.collect()  # same absolute readings but from brand-new services
        self.assertEqual(usage(self.read()[0]), (12, 18, 30))

    def test_boot_reconciles_ledger_and_retries_partial_failures_before_other_starts(self):
        other = tenant('b', panel_port=41002, api_port=10186)
        other['vless'][0].update(last_up=50, used_up=50)
        flagged = tenant('c', panel_port=41003, api_port=10187, exhausted=True)
        limited = tenant(quota_bytes=35, hy2=[hy2()], retired_up=10, retired_down=10)
        limited['vless'][0].update(used_up=15)
        self.save([other, flagged, limited])
        self.active.update([self.xunit, self.hunit])
        self.failures = {('disable', self.xunit), ('start', 'huilang-limit-xray@b')}
        with self.assertLogs(self.p['app'].logger, 'ERROR'), self.assertRaises(self.p['ApplyError']):
            self.recover()
        self.assertIn(('disable', self.hunit), self.calls[:-1])
        self.assertEqual(self.calls[-1], ('start', 'huilang-limit-xray@b'))
        self.assertEqual(self.active, {self.xunit})
        self.assertFalse(self.sig.exists())
        self.assertTrue(all(t['exhausted'] and not t['enabled'] for t in self.read()[1:]))
        self.failures = {('disable', self.xunit)}
        with self.assertLogs(self.p['app'].logger, 'ERROR'), self.assertRaises(self.p['ApplyError']):
            self.recover()
        self.assertEqual(self.read()[0]['vless'][0]['last_up'], 0)
        self.failures.clear()
        self.recover()
        self.assertEqual(self.active, {'huilang-limit-xray@b'})
        self.assertTrue(self.sig.exists())
        self.assertEqual(usage(self.read()[0]), (50, 0, 50))

    def test_failed_restore_then_repeated_quota_hit_does_not_trust_old_signature(self):
        self.save([tenant(quota_bytes=10, used_up=10, hy2=[hy2()])])
        self.recover()
        exhausted_sig = self.sig.read_text()
        t = self.read()[0]
        t['quota_bytes'] = 15
        self.p['billing'].reconcile(t, allow_restore=True)
        self.save([t])
        self.failures.add(('start', self.hunit))
        with self.assertLogs(self.p['app'].logger, 'ERROR'), self.assertRaises(self.p['ApplyError']):
            self.recover()
        self.assertEqual(self.active, {self.xunit})
        self.stats = stat('ta-v21001', 5)
        self.collect()
        self.assertEqual(self.p['_sig'](self.read()), exhausted_sig)
        self.assertFalse(self.active)
        self.assertTrue(self.read()[0]['exhausted'])

    def test_mutation_cannot_delete_traffic_or_restart_a_just_exhausted_tenant(self):
        self.running(tenant(quota_bytes=5))
        self.stats = stat('ta-v21001', 2, 3)
        mutate = Mock()
        with self.assertRaises(self.p['ApplyError']):
            self.p['_mutate']('a', mutate)
        mutate.assert_not_called()
        self.assertFalse(self.active)
        self.assertEqual(usage(self.read()[0]), (2, 3, 5))

    def test_collector_keeps_sampling_after_boot_error_and_reads_interval_each_loop(self):
        self.p.update(_recover_runtime=Mock(side_effect=self.p['ApplyError']()), _collect_once=Mock())
        with patch.object(self.p['billing'], 'interval', side_effect=[2, 7]), \
                patch.object(self.p['time'], 'sleep', side_effect=[None, StopIteration]) as sleep, \
                self.assertLogs(self.p['app'].logger, 'ERROR'), self.assertRaises(StopIteration):
            self.p['_collector']()
        self.assertEqual(self.p['_collect_once'].call_count, 2)
        self.assertEqual([x.args for x in sleep.call_args_list], [(2,), (7,)])


if __name__ == '__main__':
    unittest.main()
