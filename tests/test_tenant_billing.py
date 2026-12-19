"""Tenant metering and runtime recovery with local fixtures and fake services."""
import io
import json
from datetime import datetime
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
             vless=[dict(port=21001, uuid='one')], hy2=[])
    t.update(fields)
    return t


def legacy_forward(**fields):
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
        # Existing processes already have the persisted raw baselines.
        self.save(list(tenants))
        self.sig.write_text(self.p['_sig'](self.read()))
        self.p['_next_check'] = float('inf')
        self.active.update(self.p['_services'](self.read())[0])

    def test_live_rate_sums_both_directions_of_active_nodes_without_charging(self):
        first = tenant(hy2=[hy2()])
        first['vless'].append(dict(port=21002, uuid='paused', enabled=False))
        self.running(first, tenant('b', panel_port=41002, api_port=10186))
        self.p['billing'].save(30)
        before = self.read()
        a, b = self.read()
        download = self.p['_download_rate']
        sample = self.p['_sample_live_rate']
        with patch.object(self.p['time'], 'monotonic', return_value=100) as clock:
            self.stats = (stat('ta-v21001', 40, 80) + stat('ta-v21002', 5, 6)
                          + stat('ta-vless-21001', 40, 80, 'inbound') + stat('tb-v21001', 10, 20))
            self.hy = {'u': {'tx': 12, 'rx': 18}}
            for t in (a, b):
                self.assertEqual(download(t), '—')
                sample(t)
                self.assertEqual(download(t), '—')
            clock.return_value += 2.5
            self.stats = (stat('ta-v21001', 50, 100) + stat('ta-v21002', 990, 900)
                          + stat('ta-vless-21001', 50, 100, 'inbound') + stat('tb-v21001', 60, 25))
            self.hy = {'u': {'tx': 15, 'rx': 23}}
            sample(a)
            sample(b)
            self.assertEqual(download(a), '15.2 B/s')  # (10 + 20 + 3 + 5) / 2.5
            self.assertEqual(download(b), '22.0 B/s')
            self.assertEqual([a, b], before)
            self.assertEqual(self.read(), before)
            self.collect()
            self.assertEqual(usage(self.read()[0]), (65, 123, 188))
            self.assertEqual(download(a), '15.2 B/s')  # billing did not replace the sample
            clock.return_value += 1
            sample(a)
            self.assertEqual(download(a), '0 B/s')
            self.collect()
            self.assertEqual(usage(self.read()[0]), (65, 123, 188))

    def test_rate_sampler_only_watches_open_dashboards_and_skips_slow_reads(self):
        self.running(tenant(), tenant('b', panel_port=41002, api_port=10186))
        a, b = self.read()
        pool, pending = Mock(), {}
        refresh, watch = self.p['_refresh_rates'], self.p['_download_rate']
        with patch.object(self.p['time'], 'monotonic', return_value=100) as clock:
            refresh(pool, pending)
            pool.submit.assert_not_called()
            watch(a)
            watch(a)  # a second tab does not start a second sampler
            self.assertTrue(self.p['_rate_wake'].is_set())
            refresh(pool, pending)
            pool.submit.assert_called_once_with(self.p['_sample_live_rate'], a)
            pending['a'].done.return_value = False
            clock.return_value += 1
            watch(b)
            refresh(pool, pending)
            self.assertEqual(pool.submit.call_count, 2)
            pool.submit.assert_called_with(self.p['_sample_live_rate'], b)
            self.p['_sample_live_rate'](a)
            self.assertIn('a', self.p['_rate_samples'])
            clock.return_value += 4
            refresh(pool, pending)
            self.assertFalse(self.p['_rate_wake'].is_set())
            self.assertFalse(self.p['_rate_watch'])
            self.p['_sample_live_rate'](b)  # a late result cannot resurrect the cache
            self.assertFalse(self.p['_rate_samples'])
            self.assertEqual(pool.submit.call_count, 2)

    def test_live_rate_expires_and_avoids_spikes_after_resets_or_missing_samples(self):
        self.running(tenant(quota_bytes=0))
        def rate():
            return self.p['_download_rate'](self.read()[0])

        with patch.object(self.p['time'], 'monotonic', return_value=100) as clock:
            self.assertEqual(rate(), '—')
            for up, down, expected in [
                (1000, 2000, '—'),
                (1010, 2020, '30.0 B/s'),
                (500, 2020, '0 B/s'),
                (None, 2030, '10.0 B/s'),
                (10000, 200, '—'),
                (11000, 224, '1.0 KB/s'),
                (12000, None, '1000.0 B/s'),
                (None, None, '—'),
                (40000, 30000, '—'),
                (40000, 30000 + 1024**2, '1.0 MB/s'),
            ]:
                self.stats = stat('ta-v21001', up, down)
                clock.return_value += 1
                self.p['_sample_live_rate'](self.read()[0])
                self.assertEqual(rate(), expected)
            clock.return_value += 4
            self.assertEqual(rate(), '—')
            self.p['_sample_live_rate'](self.read()[0])
            self.assertEqual(rate(), '—')
            for field in ('meter_epoch', 'runtime_epoch'):
                t, = self.read()
                t[field] = 1
                self.save([t])
                self.assertEqual(rate(), '—')
                clock.return_value += 1
                self.p['_sample_live_rate'](t)
                self.assertEqual(rate(), '—')
                clock.return_value += 1
                self.p['_sample_live_rate'](t)
                self.assertEqual(rate(), '0 B/s')
            t, = self.read()
            for change in (dict(enabled=False), dict(expires_at=1), dict(quota_bytes=1, used_up=1),
                           dict(vless=[]), dict(vless=[dict(port=21001, enabled=False)])):
                self.assertEqual(self.p['_download_rate'](dict(t, **change)), '0 B/s')
                self.assertNotIn('a', self.p['_rate_watch'])

    def test_upgrade_counts_each_direction_once_even_with_obsolete_estimates(self):
        t = tenant(retired_up=8, retired_down=2, used_up=50, used_down=60,
                   hy2=[hy2()], fwd=[legacy_forward(last_up=20, used_up=20)])
        t['vless'][0].update(used_down=30, last_down=30)
        self.running(t)
        self.stats = (stat('ta-v21001', 4, 31) + stat('ta-fwd-f-tcp', 15, 1, 'inbound')
                      + stat('ta-fwd-f-udp', 7, 3, 'inbound')
                      + stat('ta-vless-21001', 4, 31, 'inbound'))  # no double count
        self.hy = {'u': {'tx': 3, 'rx': 2}}
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (57, 63, 120))  # historical ledger higher than node sum
        self.assertEqual((t['retired_up'], t['retired_down']), (28, 2))
        self.assertNotIn('billed_bytes', t)
        self.assertEqual(usage(t['vless'][0]), (4, 31, 35))
        self.assertNotIn('fwd', t)
        self.assertEqual(usage(t['retired_fwd'][0]), (20, 0, 20))
        self.assertEqual(usage(t['hy2'][0]), (3, 2, 5))
        t.update(billing_factor=2, billed_bytes=252, retired_billed=20, meter_epoch=1)
        self.save([t])
        self.stats = stat('ta-v21001', 6)
        self.hy['u']['rx'] += 4
        self.collect()
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (59, 67, 126))
        self.assertEqual(usage(t['vless'][0]), (6, 31, 37))
        self.assertEqual((t['retired_up'], t['retired_down']), (28, 2))
        self.assertEqual(usage(t['hy2'][0]), (3, 6, 9))
        self.assertFalse(self.calls)

    def test_failed_and_partial_api_replies_do_not_reset_baselines(self):
        self.running(tenant(hy2=[hy2()]))
        self.stats = stat('ta-v21001', 10, 5)
        self.hy = {'u': {'tx': 3, 'rx': 2}}
        self.collect()
        before = self.read()[0]
        self.stats, self.hy = subprocess.TimeoutExpired('mock', 6), TimeoutError()
        self.collect()
        self.stats, self.hy = [], {'u': {'tx': 0}}
        self.collect()
        self.assertEqual(self.read()[0], before)
        self.stats = stat('ta-v21001', 11)
        self.hy = {}
        self.collect()
        self.assertEqual(self.read()[0]['vless'][0]['last_down'], 5)
        self.stats = stat('ta-v21001', 11, 7)
        self.hy = {'u': {'tx': 4, 'rx': 2}}
        self.collect()
        t = self.read()[0]
        self.assertEqual(usage(t), (15, 9, 24))
        self.stats = [{'name': 'user>>>ta-v21001>>>traffic>>>uplink'}]
        self.collect()
        self.stats = stat('ta-v21001', 14, 1)
        self.collect()
        self.assertEqual(usage(self.read()[0]), (29, 10, 39))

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
                    with patch.object(store, 'get_xray_users', return_value={'ta-v21001': {'up': 17}}):
                        self.assertTrue(self.p['sample_tenant'](t))
                self.save([t])
            return {'ta-v21001': {'up': 12}}

        for step, expected in [('restart', (7, 0, 7)), ('reset', (0, 0, 0)), ('sample', (10, 0, 10))]:
            with patch.object(store, 'get_xray_users', side_effect=concurrent_edit):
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
        t = tenant(quota_bytes=15, hy2=[hy2()])
        t['vless'].append(dict(port=21002, uuid='two', enabled=False))
        self.running(t)
        self.stats = stat('ta-v21001', 5, 5)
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
        self.assertNotIn(22001, ports)
        self.assertNotIn(21002, ports)
        t = self.read()[0]
        self.assertEqual(usage(t), (6, 9, 15))
        self.assertNotIn('fwd', t)
        self.assertEqual(t['hy2'][0]['last_down'], 0)
        self.collect()  # same absolute readings but from brand-new services
        self.assertEqual(usage(self.read()[0]), (12, 18, 30))

    def _monthly_clock(self):
        policy = self.p['billing']
        policy.time = Mock()

        def at(date):
            stamp = int(datetime.fromisoformat(date + 'T09:10:11').replace(tzinfo=policy.BEIJING).timestamp())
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
        self.stats = stat('ta-v21001', 20, 40)
        self.collect()
        at('2028-03-31')
        self.collect()
        self.stats = stat('ta-v21001', 23, 44)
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
        policy.time.time.return_value = datetime(2028, 1, 4, tzinfo=policy.BEIJING).timestamp()
        a = tenant(enabled=False, used_down=500, hy2=[hy2(used_down=350, last_down=1234)])
        a['vless'][0].update(used_down=150, last_down=5678, clients=[dict(used_down=150)])
        policy.set_validity(a, '1m')
        policy.time.time.return_value = datetime(2028, 1, 27, 18, 59, 47, tzinfo=policy.BEIJING).timestamp()
        end = policy.validity('custom', '2028-04-02T09:45')
        policy.adjust_quota(a, 750, end, 'immediate', policy.admin_usage(a, str)['revision'])
        self.assertFalse(a['enabled'])
        for item in [a, *a['vless'], *a['hy2'], *a['vless'][0]['clients']]:
            self.assertEqual(usage(item), (0, 0, 0))
        self.assertEqual((a['hy2'][0]['last_down'], a['vless'][0]['last_down']), (1234, 5678))
        view = policy.usage(a, str)
        self.assertEqual((view['expiry'], view['next_reset']), ('2028-04-02 09:45:00', '2028-02-27 18:59:47'))

    def test_period_rollover_clears_every_ledger_but_keeps_live_counter_baselines(self):
        policy = self.p['billing']
        policy.time = Mock()
        policy.time.time.return_value = 999
        a = tenant(expires_at=1000, retired_up=3, retired_down=4, fwd=[legacy_forward(used_up=60)], hy2=[hy2()])
        policy.adjust_quota(a, 2000, 2000, 'reset')
        self.running(a, tenant('b', panel_port=41002, api_port=10186, used_up=10))
        self.stats = stat('ta-v21001', 10, 20)
        self.hy = {'u': {'tx': 7, 'rx': 8}}
        self.collect()
        self.assertEqual(usage(self.read()[0])[2], 112)
        policy.time.time.return_value = 1000
        self.hy['u']['rx'] += 3
        self.collect()
        a, b = self.read()
        self.assertEqual(usage(b), (10, 0, 10))
        self.assertEqual(a['retired_fwd'][0]['used_up'], 60)
        for item in [a, *a['vless'], *a['hy2']]:
            self.assertEqual(usage(item), (0, 0, 0))
        self.assertEqual((a['retired_up'], a['retired_down'], a['meter_epoch']), (0, 0, 1))
        self.assertEqual(a['quota_bytes'], 2000)
        self.assertEqual(a['hy2'][0]['last_down'], 11)
        self.assertFalse(self.calls)
        self.stats = stat('ta-v21001', 14, 21)
        self.hy['u']['rx'] += 2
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
        self.stats = stat('ta-v21001', 5, 5)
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
        self.stats = stat('ta-v21001', 6, 7)
        self.hy = {'u': {'tx': 1, 'rx': 2}}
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
