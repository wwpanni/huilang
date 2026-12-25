"""Tenant metering and runtime recovery with local fixtures and fake services."""
import json
from datetime import datetime
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import huilang_time as server_time
import port_usage
from billing import used_bytes

if __package__:
    from .test_tenant_access import ROOT, load_panel
else:
    from test_tenant_access import ROOT, load_panel


def tenant(tid='a', **fields):
    t = dict(id=tid, panel_port=41001, api_port=10185, quota_bytes=1000,
             vless=[dict(port=21001, uuid='one')], hy2=[])
    t.update(fields)
    return t


def legacy_forward(**fields):
    return dict(id='f', listen_port=22001, target_ip='example.org', target_port=443,
                tcp=True, udp=True, **fields)


def hy2(**fields):
    return dict(id='h', port=30001, password='placeholder', sni='example.org', listen='127.0.0.1:31001',
                secret='mock', **fields)


GEN = 'a' * 32


def owners(t):
    return [owner for _, _, _, _, owner in port_usage.tenant_nodes(t)]


def frame(t, *counts, generation=GEN):
    keys = owners(t)
    assert len(keys) == len(counts)
    return {owner: [generation, up, down] for owner, (up, down) in zip(keys, counts)}


def usage(row):
    return row.get('used_up', 0), row.get('used_down', 0), used_bytes(row)


class TenantBillingTests(unittest.TestCase):
    def setUp(self):
        zone = patch.object(server_time, 'zone', return_value=server_time.ZoneInfo('Asia/Shanghai'))
        zone.start()
        self.addCleanup(zone.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.base = base / 'limit'
        for name in ('data', 'xray', 'hysteria/conf.d'):
            (self.base / name).mkdir(parents=True)
        (self.base / 'panel_port').write_text('55001')
        for target in ('socket.socket', 'subprocess.run', 'urllib.request.urlopen'):
            guard = patch(target, side_effect=AssertionError('Unexpected operation: ' + target))
            guard.start()
            self.addCleanup(guard.stop)
        self.p = load_panel(ROOT / 'limit/app.py', base)
        self.read = self.p['load_tenants']
        self.save = self.p['save_tenants']
        self.recover = self.p['_recover_runtime']
        self.collect = self.p['_collect_once']
        self.sig = Path(self.p['XRAY_SIG'])
        self.samples, self.requests = {}, []
        self.active, self.failures, self.calls = set(), set(), []
        self.read_frame = self.p['_port_frame']
        self.p.update(_priv_reply=self.helper, _run=self.systemctl, PORT_FRAME=str(base / 'frame.json'),
                      _port_frame=lambda: (self.p['time'].monotonic(), self.samples, ''))
        self.xunit = 'huilang-limit-xray@a'
        self.hunit = 'huilang-limit-hysteria@ta-hy2-h'

    def helper(self, **req):
        if req['op'] == 'meter_read':
            self.requests.append(req['owners'])
            return {'ok': True, 'out': {k: self.samples[k] for k in req['owners'] if k in self.samples}}
        if req['op'] == 'iptables_redir':
            self.calls.append(('redirect', req['ports']))
            return {'ok': True}
        if req['op'] == 'ufw':
            self.calls.append(('ufw', req['action'], req['port'], req['proto'], req['comment']))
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
        # Existing listeners have already received their first, unbilled frame.
        for t in tenants:
            for node, _, _, _, key in port_usage.tenant_nodes(t):
                node.setdefault('port_meter', [key, GEN, 0, 0])
        self.save(list(tenants))
        self.sig.write_text(self.p['_sig'](self.read()))
        self.p['_next_check'] = float('inf')
        self.active.update(self.p['_services'](self.read())[0])

    def test_billing_counts_each_tenants_enabled_nodes_once(self):
        first = tenant(hy2=[hy2()])
        first['vless'].append(dict(port=21002, uuid='paused', enabled=False))
        second = tenant('b', panel_port=41002, api_port=10186)
        self.running(first, second)
        paused, = owners(tenant(vless=[dict(port=21002, uuid='paused')]))
        self.samples = {**frame(first, (50, 100), (15, 23)), **frame(second, (60, 25)),
                        paused: [GEN, 990, 900]}
        self.collect()
        self.collect()  # repeated readings must not charge the same traffic twice
        a, b = self.read()
        self.assertEqual(usage(a), (65, 123, 188))
        self.assertEqual(usage(a['vless'][1]), (0, 0, 0))
        self.assertEqual(usage(b), (60, 25, 85))
        self.assertFalse(self.requests)

    def test_first_read_generation_and_regression_only_establish_baselines(self):
        t = tenant(used_up=3, used_down=4)
        t['vless'][0].update(last_up=3, last_down=4, used_up=3, used_down=4)
        self.save([t])
        for gen, counts, expected in [(GEN, (50, 20), (3, 4, 7)),
                                      (GEN, (51, 23), (4, 7, 11)),
                                      ('b' * 32, (700, 600), (4, 7, 11)),
                                      ('b' * 32, (701, 1), (4, 7, 11)),
                                      ('b' * 32, (703, 2), (6, 8, 14))]:
            self.collect(frame(t, counts, generation=gen))
            current, = self.read()
            self.assertEqual(usage(current), expected)
            self.assertEqual(usage(current['vless'][0]), expected)
            self.assertEqual(current['vless'][0]['port_meter'], [owners(t)[0], gen, *counts])

    def test_upgrade_counts_each_direction_once_even_with_obsolete_estimates(self):
        t = tenant(retired_up=8, retired_down=2, used_up=50, used_down=60,
                   hy2=[hy2()], fwd=[legacy_forward(last_up=20, used_up=20)])
        t['vless'][0].update(used_down=30, last_down=30)
        self.running(t)
        self.samples = frame(t, (4, 1), (3, 2))
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (57, 63, 120))  # historical ledger higher than node sum
        self.assertEqual((t['retired_up'], t['retired_down']), (28, 2))
        self.assertNotIn('billed_bytes', t)
        self.assertEqual(usage(t['vless'][0]), (4, 31, 35))
        self.assertNotIn('fwd', t)
        self.assertEqual(usage(t['retired_fwd'][0]), (20, 0, 20))
        self.assertEqual(usage(t['hy2'][0]), (3, 2, 5))
        t.update(billing_factor=2, billed_bytes=252, retired_billed=20)
        self.save([t])
        self.samples = frame(t, (6, 1), (3, 6))
        self.collect()
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (59, 67, 126))
        self.assertEqual(usage(t['vless'][0]), (6, 31, 37))
        self.assertEqual((t['retired_up'], t['retired_down']), (28, 2))
        self.assertEqual(usage(t['hy2'][0]), (3, 6, 9))
        self.assertFalse(self.calls)

    def test_failed_and_partial_frames_do_not_reset_baselines(self):
        t = tenant(hy2=[hy2()])
        self.running(t)
        self.collect(frame(t, (10, 5), (3, 2)))
        before = self.read()[0]
        v, h = owners(t)
        self.collect({})
        self.collect({v: [GEN, 11], h: [GEN, True, 3]})
        self.assertEqual(self.read()[0], before)
        self.collect({v: [GEN, 11, 5]})
        self.assertEqual(self.read()[0]['hy2'][0]['port_meter'], [h, GEN, 3, 2])
        self.collect(frame(t, (11, 7), (4, 2)))
        self.assertEqual(usage(self.read()[0]), (15, 9, 24))

    def test_upgrade_stops_forward_only_instance_withdraws_rules_and_preserves_usage(self):
        rule = legacy_forward(last_up=40, used_up=40, used_down=5)
        self.save([tenant(vless=[], allowed_protocols=['fwd'], fwd=[rule])])
        self.active.add(self.xunit)
        config = self.base / 'xray/a.json'
        config.write_text('{}')
        label = 'HL 端口转发 示例 · 租户:甲'
        Path(self.p['UFW_TRACK']).write_text(json.dumps([[22001, p, label] for p in ('tcp','udp')]))
        self.recover()
        self.assertFalse(config.exists())
        self.assertFalse(self.active)
        self.assertIn(('redirect', [41001]), self.calls)
        self.assertEqual([c for c in self.calls if c[0] == 'ufw'],
                         [('ufw', 'delete', 22001, p, label) for p in ('tcp', 'udp')])
        self.calls.clear()
        self.collect()
        self.recover()
        self.assertFalse(self.calls)
        t, = self.read()
        self.assertEqual(usage(t), (40, 5, 45))
        self.assertEqual(t['retired_fwd'], [rule])
        self.assertEqual(t['allowed_protocols'], [])
        self.p['billing'].reset_usage(t)
        self.save([t])
        self.collect()
        self.assertEqual(usage(self.read()[0]), (0, 0, 0))

    def test_manual_read_rejects_older_settlement_even_after_panel_restart(self):
        a, b = tenant(), tenant('b', panel_port=41002, api_port=10186)
        self.running(a, b)
        self.samples = frame(a, (17, 3))
        clock = self.p['time'] = Mock()
        clock.monotonic.return_value = 12
        self.p['_mutate']('a', lambda *_: None)
        self.assertEqual(self.requests, [owners(a)])
        # Reload the worker, not just the ledger. An old frame must still bill
        # tenant B, without rolling back A's newer raw counter or generation.
        restarted = load_panel(ROOT / 'limit/app.py', self.base.parent)
        restarted.update(time=clock, _recover_runtime=Mock(), _port_frame=Mock(side_effect=AssertionError))
        collect = restarted['_collect_once']
        stale = {**frame(a, (12, 1), generation='b' * 32), **frame(b, (25, 1))}
        collect(stale, at=11)
        collect(stale, at=12)
        a, b = self.read()
        self.assertEqual(usage(a), (17, 3, 20))
        self.assertEqual(usage(b), (25, 1, 26))
        self.assertEqual(a['vless'][0]['port_meter'], [owners(a)[0], GEN, 17, 3])
        clock.monotonic.return_value = 13
        collect(frame(a, (19, 3)), at=13)
        self.assertEqual(usage(self.read()[0]), (19, 3, 22))
        # A machine reboot resets the monotonic clock and starts a new counter.
        clock.monotonic.return_value = 2
        collect(frame(a, (100, 50), generation='b' * 32), at=1)
        collect(frame(a, (101, 53), generation='b' * 32), at=2)
        self.assertEqual(usage(self.read()[0]), (20, 6, 26))

    def test_edit_samples_only_known_owners_and_batches_to_helper_limit(self):
        t = tenant(quota_bytes=10000, vless=[dict(port=21000+i, uuid=str(i)) for i in range(130)])
        self.running(t)
        t['vless'][-1].pop('port_meter')
        keys = owners(t)
        self.samples = {key: [GEN, 1, 1] for key in keys}
        self.assertTrue(self.p['sample_tenant'](t))
        self.assertEqual(self.requests, [keys[:128], keys[128:129]])
        self.assertEqual(usage(t), (129, 129, 258))
        self.p['billing'].reset_usage(t)
        self.requests.clear()
        self.p['sample_tenant'](t)
        self.assertFalse(self.requests)
        self.assertEqual(usage(t), (0, 0, 0))

    def test_partial_or_failed_manual_read_uses_fresh_frame_only_for_missing_rows(self):
        t = tenant(hy2=[hy2()])
        self.running(t)
        v, h = owners(t)
        clock = self.p['time'] = Mock()
        clock.monotonic.return_value = 10
        self.p['_priv_reply'] = Mock(side_effect=[
            {'ok': True, 'out': {v: [GEN, 17, 3], h: [GEN, 1]}},
            {'ok': False}, {'ok': False}])
        self.p['_port_frame'] = Mock(side_effect=[
            (9, frame(t, (12, 1), (4, 5)), ''), (8, frame(t, (1, 1), (1, 1)), ''),
            (11, frame(t, (18, 4), (5, 6)), '')])
        self.p['_mutate']('a', lambda *_: None)
        self.assertEqual(usage(self.read()[0]), (21, 8, 29))
        self.p['_mutate']('a', lambda *_: None)
        self.assertEqual(usage(self.read()[0]), (21, 8, 29))
        clock.monotonic.return_value = 11
        self.p['_mutate']('a', lambda *_: None)
        self.assertEqual(usage(self.read()[0]), (23, 10, 33))

    def test_resumed_node_does_not_charge_traffic_while_paused(self):
        t = tenant(path='tenant')
        self.running(t)
        self.samples = frame(t, (7, 3))
        app = self.p['app']
        origin = 'https://panel.example:41001'
        client = app.test_client()
        stale_at = self.p['time'].monotonic()
        with client.session_transaction(base_url=origin) as session:
            session.update({'auth:a': True, 't:a': self.p['time'].time()})
        with patch.object(self.p['access_log'], 'record'):
            for toggle in ('0', '1'):
                r = client.post('/tenant/toggle/vless/21001', base_url=origin,
                                data={'enabled': toggle, 'request_id': toggle * 32})
                self.assertTrue(r.json['ok'])
                node = self.read()[0]['vless'][0]
                self.assertNotIn('port_meter', node)
                self.assertEqual(usage(node), (7, 3, 10))
        self.collect(frame(t, (5, 1)), at=stale_at)
        self.assertNotIn('port_meter', self.read()[0]['vless'][0])
        self.collect(frame(t, (80, 30)))
        self.assertEqual(usage(self.read()[0]), (7, 3, 10))
        self.collect(frame(t, (83, 32)))
        self.assertEqual(usage(self.read()[0]), (10, 5, 15))

    def test_two_up_eight_down_consume_ten_not_twenty(self):
        gib = 1 << 30
        t = tenant(quota_bytes=11*gib, billing_factor=2)
        self.running(t)
        self.samples = frame(t, (2*gib, 8*gib))
        self.collect()
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (2*gib, 8*gib, 10*gib))
        self.assertFalse(self.p['billing'].exhausted(t))
        self.samples = frame(t, (2*gib, 9*gib))
        self.collect()
        self.assertTrue(self.read()[0]['exhausted'])
        self.assertFalse(self.active)

    def test_at_quota_stops_all_protocols_keeps_login_and_restores_only_enabled_nodes(self):
        t = tenant(quota_bytes=15, hy2=[hy2()])
        t['vless'].append(dict(port=21002, uuid='two', enabled=False))
        self.running(t)
        self.samples = frame(t, (5, 5), (1, 4))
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
        self.assertNotIn(22001, ports)
        self.assertNotIn(21002, ports)
        t = self.read()[0]
        self.assertEqual(usage(t), (6, 9, 15))
        self.assertNotIn('fwd', t)
        self.assertEqual(t['hy2'][0]['port_meter'][-1], 4)
        self.collect()  # restarted services still share the same kernel baseline
        self.assertEqual(usage(self.read()[0]), (6, 9, 15))
        self.collect(frame(t, (6, 7), (3, 4)))
        self.assertEqual(usage(self.read()[0]), (9, 11, 20))

    def _monthly_clock(self):
        policy = self.p['billing']
        policy.time = Mock()

        def at(date):
            stamp = server_time.wall(datetime.fromisoformat(date + 'T09:10:11'))
            policy.time.time.return_value = stamp
            return stamp

        return policy, at

    def test_all_terms_refill_each_calendar_month_but_never_on_final_expiry(self):
        policy, at = self._monthly_clock()
        dates = ['2027-01-31', '2027-02-28', '2027-03-31', '2027-04-30', '2027-05-31',
                 '2027-06-30', '2027-07-31', '2027-08-31', '2027-09-30', '2027-10-31',
                 '2027-11-30', '2027-12-31', '2028-01-31']
        for months in (1, 3, 6, 12):
            with self.subTest(months=months):
                at(dates[0])
                a = tenant()
                policy.set_validity(a, f'{months}m')
                self.assertEqual(policy.usage(a, str)['expiry'], dates[months] + ' 09:10:11')
                for i in range(1, months + 1):
                    a['used_down'] = 400
                    expected = dates[i] + ' 09:10:11' if i < months else ''
                    self.assertEqual(policy.usage(a, str)['next_reset'], expected)
                    boundary = at(dates[i])
                    policy.time.time.return_value = boundary - 1
                    self.assertFalse(policy.apply_due(a))
                    policy.time.time.return_value = boundary
                    self.assertEqual(policy.apply_due(a), i < months)
                    self.assertFalse(policy.apply_due(a))
                    self.assertEqual(used_bytes(a), 0 if i < months else 400)
                    self.assertEqual(a['quota_bytes'], 1000)
                self.assertTrue(policy.expired(a))
                self.assertEqual(a.get('meter_epoch', 0), months - 1)

    def test_monthly_quota_hold_releases_at_boot_after_missed_months_once(self):
        policy, at = self._monthly_clock()
        at('2027-12-31')
        a = tenant(used_down=1000, hy2=[hy2()])
        policy.set_validity(a, '6m')
        self.save([a])
        self.recover()
        a, = self.read()
        self.assertFalse(self.active)
        self.assertIn('下次重置', self.p['_tenant_block'](a))
        at('2028-03-05')
        self.recover()
        self.recover()
        a, = self.read()
        self.assertEqual((a['meter_epoch'], used_bytes(a), a['quota_bytes']), (1, 0, 1000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-03-31 09:10:11')
        self.assertEqual(self.active, {self.xunit, self.hunit})
        self.samples = frame(a, (20, 40), (0, 0))
        self.collect()
        at('2028-03-31')
        self.collect()
        self.collect()  # outgoing owners are stale after the scheduled reset
        a, = self.read()
        self.collect(frame(a, (20, 40), (0, 0)))
        self.samples = frame(a, (23, 44), (0, 0))
        self.collect()
        a, = self.read()
        self.assertEqual((a['meter_epoch'], usage(a)), (2, (3, 4, 7)))

    def test_monthly_renewals_preserve_day_across_short_months_and_prepaid_price_changes(self):
        policy, at = self._monthly_clock()
        at('2028-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '1m')
        policy.adjust_quota(a, 2000, '3m', 'reset')
        policy.adjust_quota(a, 3000, '6m', 'reset')
        self.assertEqual(used_bytes(a), 111)
        self.assertEqual(policy.usage(a, str)['expiry'], '2028-11-30 09:10:11')
        at('2028-04-02')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(a['quota_bytes'], 2000)
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-04-30 09:10:11')
        policy.adjust_quota(a, 2500, None, 'keep')
        at('2028-04-30')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(a['quota_bytes'], 2500)
        self.assertEqual(policy.next_reset(a)['quota_bytes'], 3000)
        at('2028-07-31')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(a['quota_bytes'], 3000)
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-08-31 09:10:11')

    def test_custom_renewal_date_resets_at_selected_day_and_keeps_old_month_until_then(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '1m')
        at('2027-02-10')
        selected = policy.renewal_time('2027-04-15T12:34')
        revision = policy.admin_usage(a, str)['revision']
        message = policy.adjust_quota(a, 2000, '3m', 'date', revision, renewal_at=selected)
        self.assertIn('2027-04-15 12:34:00', message)
        self.assertEqual(policy.usage(a, str)['expiry'], '2027-05-31 09:10:11')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-28 09:10:11')

        at('2027-02-28')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 1000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-31 09:10:11')

        a['used_down'] = 222
        at('2027-03-31')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 1000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-04-15 12:34:00')

        a['used_down'] = 333
        selected_stamp = server_time.wall(datetime.fromisoformat('2027-04-15T12:34:00'))
        policy.time.time.return_value = selected_stamp - 1
        self.assertFalse(policy.apply_due(a))
        policy.time.time.return_value = selected_stamp
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 2000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-05-15 12:34:00')

        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-05-15T12:34:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 2000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '')
        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-05-31T09:10:11'))
        self.assertTrue(policy.expired(a))

    def test_custom_renewal_monthly_day_and_time_starts_at_next_occurrence(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '1m')
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        message = policy.adjust_quota(a, 2000, '3m', 'date', revision,
                                      monthly_day='15', monthly_time='12:34')
        self.assertIn('每月 15 日 12:34', message)
        self.assertEqual(policy.usage(a, str)['expiry'], '2027-05-31 09:10:11')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-15 12:34:00')

        a['used_down'] = 222
        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-02-15T12:34:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 2000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-15 12:34:00')
        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-05-15T12:34:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(policy.usage(a, str)['next_reset'], '')
        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-05-31T09:10:11'))
        self.assertTrue(policy.expired(a))

    def test_custom_renewal_monthly_day_clamps_short_month_and_rolls_passed_time(self):
        policy, at = self._monthly_clock()
        at('2027-02-10')
        a = tenant()
        policy.set_validity(a, '6m')
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 2000, '6m', 'date', revision,
                            monthly_day='31', monthly_time='12:00')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-28 12:00:00')
        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-02-28T12:00:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-31 12:00:00')

        b = tenant()
        policy.set_validity(b, '3m')
        at('2027-02-10')
        revision = policy.admin_usage(b, str)['revision']
        policy.adjust_quota(b, 2000, '3m', 'date', revision,
                            monthly_day='10', monthly_time='09:00')
        self.assertEqual(policy.usage(b, str)['next_reset'], '2027-03-10 09:00:00')

    def test_custom_renewal_monthly_day_validates_fields_and_new_expiry(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant()
        policy.set_validity(a, '1m')
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        saved = json.loads(json.dumps(a))
        for kwargs in [
            dict(monthly_day='0', monthly_time='12:00'),
            dict(monthly_day='15', monthly_time='25:00'),
            dict(monthly_day='15', monthly_time=''),
            dict(monthly_day=None, monthly_time='12:00'),
        ]:
            with self.assertRaises(ValueError):
                policy.adjust_quota(a, 2000, '3m', 'date', revision, **kwargs)
            self.assertEqual(a, saved)
        policy.time.time.return_value = server_time.wall(datetime.fromisoformat('2027-02-20T09:00:00'))
        revision = policy.admin_usage(a, str)['revision']
        new_end = server_time.wall(datetime.fromisoformat('2027-03-10T09:00:00'))
        with self.assertRaises(ValueError):
            policy.adjust_quota(a, 2000, new_end, 'date', revision,
                                monthly_day='15', monthly_time='12:00')
        self.assertEqual(a, saved)

    def test_custom_renewal_date_rejects_invalid_bounds_without_mutating(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant()
        policy.set_validity(a, '1m')
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        selected = policy.renewal_time('2027-04-15T12:34')
        saved = json.loads(json.dumps(a))
        for kwargs in [
            dict(expected=None, renewal_at=selected),
            dict(expected=revision, renewal_at=None),
            dict(expected=revision, renewal_at=server_time.wall(datetime.fromisoformat('2027-02-01T00:00:00'))),
            dict(expected=revision, renewal_at=server_time.wall(datetime.fromisoformat('2027-05-31T09:10:11'))),
        ]:
            with self.assertRaises(ValueError):
                policy.adjust_quota(a, 2000, '3m', 'date', **kwargs)
            self.assertEqual(a, saved)

    def test_keep_adjusts_monthly_schedule_without_resetting_usage(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '3m')
        self.assertEqual((policy.admin_usage(a, str)['reset_day'],
                          policy.admin_usage(a, str)['reset_time']), (31, '09:10'))
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        message = policy.adjust_quota(a, 1000, None, 'keep', revision,
                                      monthly_day='15', monthly_time='12:34')
        self.assertIn('每月 15 日 12:34', message)
        self.assertEqual(used_bytes(a), 111)
        self.assertEqual(policy.usage(a, str)['expiry'], '2027-04-30 09:10:11')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-15 12:34:00')
        self.assertEqual((policy.admin_usage(a, str)['reset_day'],
                          policy.admin_usage(a, str)['reset_time']), (15, '12:34'))
        policy.time.time.return_value = server_time.wall(
            datetime.fromisoformat('2027-02-15T12:34:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 1000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-15 12:34:00')

    def test_reset_renewal_uses_selected_monthly_day_after_expiry(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '1m')
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 2000, '3m', 'reset', revision,
                            monthly_day='15', monthly_time='12:34')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-28 09:10:11')
        self.assertTrue(a['quota_resets'][0].get('reanchor'))
        self.assertEqual(a['quota_resets'][0]['day'], 15)
        policy.time.time.return_value = server_time.wall(
            datetime.fromisoformat('2027-02-28T09:10:11'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 2000))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-15 12:34:00')
        policy.time.time.return_value = server_time.wall(
            datetime.fromisoformat('2027-03-15T12:34:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-04-15 12:34:00')
        self.assertEqual(policy.usage(a, str)['expiry'], '2027-05-31 09:10:11')

    def test_immediate_renewal_uses_selected_monthly_day(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '1m')
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 2000, '3m', 'immediate', revision,
                            monthly_day='15', monthly_time='12:34')
        self.assertEqual(used_bytes(a), 0)
        self.assertEqual(policy.usage(a, str)['expiry'], '2027-05-10 09:10:11')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-15 12:34:00')
        policy.time.time.return_value = server_time.wall(
            datetime.fromisoformat('2027-02-15T12:34:00'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-15 12:34:00')

    def test_custom_shortening_can_keep_usage_or_reset_immediately(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        b = tenant('b', used_down=222)
        policy.set_validity(a, '3m')
        policy.set_validity(b, '3m')
        at('2027-02-10')
        short = server_time.wall(datetime.fromisoformat('2027-03-10T09:00:00'))
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 1000, short, 'keep', revision,
                            monthly_day='15', monthly_time='12:34')
        self.assertEqual(used_bytes(a), 111)
        self.assertEqual(policy.usage(a, str)['expiry'], '2027-03-10 09:00:00')
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-15 12:34:00')
        revision = policy.admin_usage(b, str)['revision']
        policy.adjust_quota(b, 2000, short, 'immediate', revision,
                            monthly_day='15', monthly_time='12:34')
        self.assertEqual(used_bytes(b), 0)
        self.assertEqual(policy.usage(b, str)['expiry'], '2027-03-10 09:00:00')
        self.assertEqual(policy.usage(b, str)['next_reset'], '2027-02-15 12:34:00')

    def test_keep_schedule_change_reanchors_prepaid_switch(self):
        policy, at = self._monthly_clock()
        at('2027-01-31')
        a = tenant(used_down=111)
        policy.set_validity(a, '1m')
        at('2027-02-10')
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 2000, '3m', 'reset', revision)
        at('2027-02-12')
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 1000, None, 'keep', revision,
                            monthly_day='15', monthly_time='12:34')
        self.assertEqual(a['quota_resets'][0]['day'], 15)
        self.assertTrue(a['quota_resets'][0].get('reanchor'))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-02-15 12:34:00')
        policy.time.time.return_value = server_time.wall(
            datetime.fromisoformat('2027-02-28T09:10:11'))
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2027-03-15 12:34:00')

    def test_next_month_edit_preserves_later_prepaid_change_and_original_day(self):
        policy, at = self._monthly_clock()
        at('2028-01-31')
        gb = policy.GIB
        a = tenant(used_down=30*gb, quota_bytes=100*gb)
        policy.set_validity(a, '3m')
        policy.adjust_quota(a, 300*gb, '3m', 'reset')
        final = a['expires_at']
        for amount in (200, 80, 150):
            revision = policy.admin_usage(a, str)['revision']
            policy.adjust_quota(a, 100*gb, None, 'keep', revision, next_quota=amount*gb)
            self.assertEqual([x['quota_bytes'] for x in a['quota_resets']], [amount*gb, 300*gb])
            self.assertEqual((a['expires_at'], a['quota_bytes'], used_bytes(a)), (final, 100*gb, 30*gb))
        for date, quota, following in [('2028-02-29', 150, 150), ('2028-03-31', 150, 300),
                                       ('2028-04-30', 300, 300), ('2028-05-31', 300, 300)]:
            self.assertEqual(policy.usage(a, str)['next_reset'], date + ' 09:10:11')
            at(date)
            self.assertTrue(policy.apply_due(a))
            self.assertFalse(policy.apply_due(a))
            self.assertEqual((a['quota_bytes'], used_bytes(a)), (quota*gb, 0))
            self.assertEqual(policy.usage(a, str)['next_quota_gb'], following)

    def test_current_month_topup_and_future_downgrade_are_independent(self):
        policy, at = self._monthly_clock()
        at('2028-01-19')
        gb = policy.GIB
        a = tenant(used_down=100*gb, quota_bytes=100*gb)
        policy.set_validity(a, '12m')
        policy.reconcile(a)
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 100*gb, None, 'keep', revision, next_quota=50*gb)
        self.assertFalse(a['enabled'])
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 110*gb, None, 'keep', revision, next_quota=50*gb)
        self.assertTrue(a['enabled'])
        self.assertEqual((a['quota_bytes'], used_bytes(a)), (110*gb, 100*gb))
        at('2028-03-25')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((a['quota_bytes'], used_bytes(a)), (50*gb, 0))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-04-19 09:10:11')
        revision = policy.admin_usage(a, str)['revision']
        policy.adjust_quota(a, 90*gb, None, 'keep', revision, next_quota=50*gb)
        at('2028-04-19')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual(a['quota_bytes'], 50*gb)

    def test_no_future_quota_without_a_scheduled_refill(self):
        policy, at = self._monthly_clock()
        for term in (0, '1m', '3m'):
            at('2028-01-19')
            a = tenant(quota_bytes=100*policy.GIB)
            policy.set_validity(a, term)
            if term == '3m':
                at('2028-04-19')
                policy.apply_due(a)
            view = policy.admin_usage(a, str)
            self.assertIsNone(view['next_quota_gb'])
            with self.assertRaisesRegex(ValueError, '没有可调整的下次重置'):
                policy.adjust_quota(a, a['quota_bytes'], None, 'keep', view['revision'], next_quota=200*policy.GIB)
            self.assertNotIn('quota_resets', a)

    def test_custom_deadline_keep_and_manual_clear_do_not_shift_monthly_schedule(self):
        policy, at = self._monthly_clock()
        end = at('2028-06-12')
        at('2028-03-19')
        a = tenant(used_down=12)
        policy.adjust_quota(a, 1000, end, 'keep')
        self.assertEqual(used_bytes(a), 12)
        at('2028-04-09')
        policy.reset_usage(a)
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-04-19 09:10:11')
        a['used_up'] = 17
        policy.adjust_quota(a, 1500, '12m', 'keep')
        self.assertEqual(used_bytes(a), 17)
        at('2028-04-19')
        self.assertTrue(policy.apply_due(a))
        self.assertEqual((used_bytes(a), a['quota_bytes']), (0, 1500))
        policy.adjust_quota(a, 1500, 0, 'keep')
        a['used_up'] = 15
        at('2029-05-19')
        self.assertFalse(policy.apply_due(a))
        self.assertIsNone(policy.next_reset(a))
        self.assertEqual(used_bytes(a), 15)

    def test_legacy_monthly_migration_preserves_usage_and_first_prepaid_boundary(self):
        policy, at = self._monthly_clock()
        end = at('2028-11-19')
        paid = at('2028-05-19')
        at('2028-03-25')
        a = tenant(used_down=125, expires_at=end, quota_resets=[dict(at=paid, quota_bytes=1500)])
        b = tenant('b', used_up=140, panel_port=41002, api_port=10186)
        self.save([a, b])
        self.recover()
        a, b = self.read()
        self.assertEqual(used_bytes(a), 125)
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-04-19 09:10:11')
        self.assertNotIn('quota_next', b)
        at('2028-04-19')
        self.recover()
        a, b = self.read()
        self.assertEqual((used_bytes(a), a['quota_bytes'], used_bytes(b)), (0, 1000, 140))
        self.assertEqual(policy.next_reset(a)['at'], paid)
        at('2028-05-19')
        self.recover()
        a, b = self.read()
        self.assertEqual((a['quota_bytes'], a['meter_epoch']), (1500, 2))
        self.assertEqual(policy.usage(a, str)['next_reset'], '2028-06-19 09:10:11')

    def test_immediate_custom_renewal_changes_calendar_but_preserves_manual_stops_and_counters(self):
        policy = self.p['billing']
        policy.time = Mock()
        policy.time.time.return_value = server_time.wall(datetime(2028, 1, 4))
        a = tenant(enabled=False, used_down=500, hy2=[hy2(used_down=350, last_down=1234)])
        a['vless'][0].update(used_down=150, last_down=5678, clients=[dict(used_down=150)])
        policy.set_validity(a, '1m')
        policy.time.time.return_value = server_time.wall(datetime(2028, 1, 27, 18, 59, 47))
        end = policy.validity('custom', '2028-04-02T09:45')
        policy.adjust_quota(a, 750, end, 'immediate', policy.admin_usage(a, str)['revision'])
        self.assertFalse(a['enabled'])
        for item in [a, *a['vless'], *a['hy2'], *a['vless'][0]['clients']]:
            self.assertEqual(usage(item), (0, 0, 0))
        self.assertEqual((a['hy2'][0]['last_down'], a['vless'][0]['last_down']), (1234, 5678))
        view = policy.usage(a, str)
        self.assertEqual((view['expiry'], view['next_reset']), ('2028-04-02 09:45:00', '2028-02-27 18:59:47'))

    def test_period_rollover_clears_every_ledger_and_rejects_prior_owners(self):
        policy = self.p['billing']
        policy.time = Mock()
        policy.time.time.return_value = 999
        a = tenant(expires_at=1000, retired_up=3, retired_down=4, fwd=[legacy_forward(used_up=60)], hy2=[hy2()])
        policy.adjust_quota(a, 2000, 2000, 'reset')
        self.running(a, tenant('b', panel_port=41002, api_port=10186, used_up=10))
        self.samples = frame(a, (10, 20), (7, 8))
        self.collect()
        self.assertEqual(usage(self.read()[0])[2], 112)
        policy.time.time.return_value = 1000
        self.samples = frame(a, (10, 20), (7, 11))
        self.collect()
        a, b = self.read()
        self.assertEqual(usage(b), (10, 0, 10))
        self.assertEqual(a['retired_fwd'][0]['used_up'], 60)
        for item in [a, *a['vless'], *a['hy2']]:
            self.assertEqual(usage(item), (0, 0, 0))
        self.assertEqual((a['retired_up'], a['retired_down'], a['meter_epoch']), (0, 0, 1))
        self.assertEqual(a['quota_bytes'], 2000)
        self.assertEqual(a['hy2'][0]['port_meter'][-1], 11)
        self.assertFalse(self.calls)
        self.collect({key: [GEN, 1000, 500] for key in self.samples})
        self.assertEqual(usage(self.read()[0]), (0, 0, 0))
        self.collect(frame(a, (10, 20), (7, 11)))
        self.assertEqual(usage(self.read()[0]), (0, 0, 0))
        self.samples = frame(a, (14, 21), (7, 13))
        self.collect()
        self.collect()
        self.assertEqual(usage(self.read()[0]), (4, 3, 7))

    def test_prepaid_quota_hold_stays_until_boundary_and_recovers_only_active_nodes(self):
        policy = self.p['billing']
        policy.time = Mock()
        policy.time.time.return_value = 999
        a = tenant(expires_at=1000, quota_bytes=10, hy2=[hy2()])
        a['vless'].append(dict(port=21002, uuid='paused', enabled=False))
        self.running(a)
        self.samples = frame(a, (5, 5), (0, 0))
        self.collect()
        self.assertFalse(self.active)
        a, = self.read()
        policy.adjust_quota(a, 2000, 2000, 'reset')
        self.save([a])
        self.collect()
        self.assertFalse(self.active)
        self.assertEqual(self.read()[0]['quota_bytes'], 10)
        self.assertIn('下次重置', self.p['_tenant_block'](a))
        policy.time.time.return_value = 1000
        self.collect()
        self.assertEqual(self.active, {self.xunit, self.hunit})
        a, = self.read()
        self.assertEqual(usage(a), (0, 0, 0))
        self.assertFalse(a['exhausted'])
        self.assertFalse(a['vless'][1]['enabled'])
        self.assertTrue(self.p['_serving'](a))

    def test_boot_catches_up_prepaid_terms_once_without_reenabling_expired_or_manual_stops(self):
        policy = self.p['billing']
        policy.time = Mock()
        policy.time.time.return_value = 999
        for now, manual, live in [(2500, False, True), (2500, True, False), (3000, False, False)]:
            with self.subTest(now=now, manual=manual):
                policy.time.time.return_value = 999
                a = tenant(expires_at=1000, used_down=1000, enabled=not manual)
                policy.adjust_quota(a, 2000, 2000, 'reset')
                policy.adjust_quota(a, 3000, 3000, 'reset')
                self.save([a])
                policy.time.time.return_value = now
                self.p['_next_check'] = 0
                self.recover()
                self.recover()
                a, = self.read()
                self.assertNotIn('quota_resets', a)
                self.assertEqual((a['quota_bytes'], a['meter_epoch'], usage(a)[2]), (3000, 1, 0))
                self.assertEqual(policy.expired(a), now == 3000)
                self.assertEqual(a['enabled'], live)
                self.assertEqual(self.xunit in self.active, live)

    def test_final_sample_deadline_stop_and_renewal_preserve_switches(self):
        policy = self.p['billing']
        policy.time = Mock()
        policy.time.time.return_value = 999
        t = tenant(expires_at=1000, hy2=[hy2()])
        t['vless'].append(dict(port=21002, uuid='two', enabled=False))
        self.running(t)
        self.collect()
        self.assertFalse(self.calls)
        self.samples = frame(t, (6, 7), (1, 2))
        policy.time.time.return_value = 1000
        self.collect()
        self.assertEqual(self.calls, [('disable', self.xunit), ('disable', self.hunit), ('redirect', [41001])])
        self.assertFalse(self.active)
        t, = self.read()
        self.assertFalse(t['exhausted'])
        self.assertTrue(t['expired'])
        self.assertEqual(usage(t)[2], 16)
        policy.time.time.return_value = 998
        self.collect()
        self.assertFalse(self.active)  # Clock rollback alone cannot renew an expired account.
        policy.set_validity(t, 2000)
        policy.reconcile(t, renew=True)
        self.save([t])
        self.recover()
        self.assertEqual(self.active, {self.xunit, self.hunit})
        config = json.loads((self.base / 'xray/a.json').read_text())
        self.assertNotIn(21002, [n['port'] for n in config['inbounds']])
        self.assertEqual(usage(self.read()[0])[2], 16)

    def test_boot_expiry_malformed_deadline_and_legacy_manual_stop(self):
        policy = self.p['billing']
        self.save([tenant(expires_at=1, enabled=False, hy2=[hy2()]),
                   tenant('b', panel_port=41002, api_port=10186, expires_at='invalid'),
                   tenant('c', panel_port=41003, api_port=10187)])
        self.recover()
        self.assertEqual(self.active, {'huilang-limit-xray@c'})
        a, b, c = self.read()
        self.assertTrue(a['expired'] and b['expired'])
        self.assertEqual(policy.usage(c, str)['expiry'], '不限时')
        for item in (a, b):
            policy.set_validity(item, 0)
            policy.reconcile(item, renew=True)
        self.assertFalse(a['enabled'])
        self.assertTrue(b['enabled'])

    def test_boot_reconciles_ledger_and_retries_partial_failures_before_other_starts(self):
        other = tenant('b', panel_port=41002, api_port=10186)
        baseline = [owners(other)[0], GEN, 50, 0]
        other['vless'][0].update(port_meter=baseline, used_up=50)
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
        self.assertEqual(self.read()[0]['vless'][0]['port_meter'], baseline)
        self.failures.clear()
        self.recover()
        self.assertEqual(self.active, {'huilang-limit-xray@b'})
        self.assertTrue(self.sig.exists())
        self.assertEqual(usage(self.read()[0]), (50, 0, 50))

    def test_failed_restore_then_repeated_quota_hit_does_not_trust_old_signature(self):
        t = tenant(quota_bytes=10, used_up=10, hy2=[hy2()])
        t['vless'][0]['port_meter'] = [owners(t)[0], GEN, 10, 0]
        self.save([t])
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
        self.samples = frame(t, (15, 0), (0, 0))
        self.collect()
        self.assertEqual(self.p['_sig'](self.read()), exhausted_sig)
        self.assertFalse(self.active)
        self.assertTrue(self.read()[0]['exhausted'])

    def test_mutation_cannot_delete_traffic_or_restart_a_just_exhausted_tenant(self):
        self.running(tenant(quota_bytes=5))
        self.samples = frame(tenant(), (2, 3))
        mutate = Mock()
        with self.assertRaises(self.p['ApplyError']):
            self.p['_mutate']('a', mutate)
        mutate.assert_not_called()
        self.assertFalse(self.active)
        self.assertEqual(usage(self.read()[0]), (2, 3, 5))

    def test_live_and_settlement_frames_use_separate_intervals(self):
        self.p['billing'].save(15, 3)
        with patch.object(self.p['port_usage'], 'read_frame') as read:
            self.read_frame()
            read.assert_called_once_with(self.p['PORT_FRAME'], 3)

    def test_collector_rejects_replays_and_checks_runtime_when_frames_stop(self):
        clock = self.p['time'] = Mock()
        clock.monotonic.side_effect = [9, 10, 10.25, 10.5, 14.75, 15, 15.25, 17.25]
        clock.sleep.side_effect = [None] * 6 + [StopIteration]
        collect = Mock()
        self.p.update(_recover_runtime=Mock(side_effect=self.p['ApplyError']()), _collect_once=collect)
        first, second = frame(tenant(), (1, 2)), frame(tenant(), (10, 20))
        replies = [(10, first, ''), (10, first, ''), (9, second, ''), (10, first, ''),
                   (15, {}, port_usage.UNAVAILABLE), (15.25, second, port_usage.UNAVAILABLE),
                   (16, {}, port_usage.UNAVAILABLE)]
        intervals = [5] * 5 + [2] * 2
        with patch.object(self.p['billing'], 'interval', side_effect=intervals), \
                patch.object(self.p['port_usage'], 'read_settlement', side_effect=replies) as read, \
                self.assertLogs(self.p['app'].logger, 'ERROR'), self.assertRaises(StopIteration):
            self.p['_collector']()
        self.assertEqual(read.call_args_list, [call(self.p['PORT_FRAME'], n) for n in intervals])
        self.assertEqual(collect.call_args_list, [call(first, at=10), call({}), call(second, at=15.25), call({})])
        self.assertEqual(clock.sleep.call_args_list, [call(.25)] * len(replies))


if __name__ == '__main__':
    unittest.main()
