"""Exercise live zone changes with fixed instants, never the host's clock or TZ."""
from copy import deepcopy
from datetime import datetime
import unittest
from unittest.mock import patch

import billing
import huilang_time as clock


def instant(text):
    return int(datetime.fromisoformat(text).replace(tzinfo=clock.ZoneInfo('UTC')).timestamp())


class BillingZoneTests(unittest.TestCase):
    def setUp(self):
        server_zone = patch.object(clock, 'zone', return_value=clock.ZoneInfo('UTC'))
        self.zone = server_zone.start()
        self.addCleanup(server_zone.stop)
        timer = patch.object(billing, 'time')
        self.now = timer.start().time
        self.addCleanup(timer.stop)
        self.now.return_value = instant('2028-01-01')

    def test_custom_deadline_uses_server_zone_rejects_gap_and_chooses_first_fold(self):
        self.zone.return_value = clock.ZoneInfo('America/New_York')
        with self.assertRaisesRegex(ValueError, 'America/New_York'):
            billing.validity('custom', '2028-03-12T02:30')
        first = billing.validity('custom', '2028-11-05T01:30')
        self.assertEqual(first, instant('2028-11-05 05:30'))
        self.now.return_value = first + 1
        with self.assertRaisesRegex(ValueError, '晚于当前时间'):
            billing.validity('custom', '2028-11-05T01:30')
        self.zone.return_value = clock.ZoneInfo('Asia/Kathmandu')
        self.assertEqual(billing.validity('custom', '2028-12-31T23:59'), instant('2028-12-31 18:14'))

    def test_gap_shifts_one_reset_only_including_prepaid_renewal_preview(self):
        self.zone.return_value = clock.ZoneInfo('America/New_York')
        self.now.return_value = instant('2028-01-12 07:30:22')
        t = dict(quota_bytes=100, used_up=33)
        billing.set_validity(t, '1m')
        for term, date in [('1m', '2028-03-12 03:30:22'), ('3m', '2028-06-12 02:30:22')]:
            view = billing.admin_usage(t, str)
            self.assertEqual(view['renewal_dates'][term], date)
            note = billing.adjust_quota(t, 200, term, 'reset', view['revision'])
            self.assertIn('America/New_York', note)
            self.assertEqual(billing.usage(t, str)['expiry'], date)
        self.assertEqual(t['used_up'], 33)
        for utc in ('02-12 07:30:22', '03-12 07:30:22', '04-12 06:30:22', '05-12 06:30:22'):
            self.now.return_value = instant('2028-' + utc)
            self.assertEqual(billing.next_reset(t)['at'], self.now.return_value)
            self.assertTrue(billing.apply_due(t))
            self.assertFalse(billing.apply_due(t))
        self.assertIsNone(billing.next_reset(t))
        self.assertEqual(t['expires_at'], instant('2028-06-12 06:30:22'))

    def test_fold_resets_only_once_and_restores_local_time(self):
        self.zone.return_value = clock.ZoneInfo('America/New_York')
        self.now.return_value = instant('2028-10-05 05:15')
        t = dict(quota_bytes=100)
        billing.set_validity(t, '3m')
        self.now.return_value = instant('2028-11-05 05:15')
        self.assertTrue(billing.apply_due(t))
        t['used_down'] = 19
        self.now.return_value = instant('2028-11-05 06:15')
        self.assertFalse(billing.apply_due(t))
        self.assertEqual((t['used_down'], t['quota_next']), (19, instant('2028-12-05 06:15')))

    def test_zone_change_keeps_absolute_queue_and_stale_dialog_cannot_buy_term(self):
        self.zone.return_value = clock.ZoneInfo('Asia/Shanghai')
        self.now.return_value = instant('2028-01-31 16:30')
        t = dict(quota_bytes=100, used_up=21)
        billing.set_validity(t, '3m')
        billing.adjust_quota(t, 200, '3m', 'reset')
        revision = billing.admin_usage(t, str)['revision']
        original = deepcopy(t)
        self.zone.return_value = clock.ZoneInfo('UTC')
        self.assertFalse(billing.ensure_monthly(t))
        self.assertFalse(billing.apply_due(t))
        view = billing.admin_usage(t, str)
        self.assertNotEqual(view['revision'], revision)
        self.assertEqual((view['expiry'], view['next_reset'], view['last_reset']),
                         ('2028-07-31 16:30:00', '2028-02-29 16:30:00', '2028-04-30 16:30:00'))
        with self.assertRaisesRegex(ValueError, '刷新'):
            billing.adjust_quota(t, 300, '3m', 'immediate', revision)
        self.assertEqual(t, original)
        # The new local anchor is the 29th. Its second occurrence, April 29,
        # is the old April 30 switch, not a separate one-day bonus period.
        for date, quota in [('02-29', 100), ('03-29', 100), ('04-30', 200)]:
            self.now.return_value = instant('2028-' + date + ' 16:30')
            self.assertEqual(billing.next_reset(t)['at'], self.now.return_value)
            self.assertTrue(billing.apply_due(t))
            self.assertEqual(t['quota_bytes'], quota)
        self.assertEqual(t['expires_at'], original['expires_at'])
        self.assertEqual(t['quota_next'], instant('2028-05-30 16:30'))

    def test_legacy_month_boundary_reanchors_to_local_last_day_not_tomorrow(self):
        # An old Feb 1 00:30 cursor in Shanghai is Jan 31 16:30 UTC.
        first, end = instant('2028-01-31 16:30'), instant('2028-05-31 16:30')
        for cursor in ({}, dict(quota_day=1, quota_next=first)):
            self.now.return_value = first - 1
            t = dict(expires_at=end, quota_bytes=100, used_up=50, **cursor)
            self.assertEqual(billing.ensure_monthly(t), not cursor)
            self.assertEqual((t['quota_next'], t['used_up']), (first, 50))
            for date in ('01-31', '02-29', '03-31', '04-30'):
                self.now.return_value = instant('2028-' + date + ' 16:30')
                self.assertEqual(billing.next_reset(t)['at'], self.now.return_value)
                self.assertTrue(billing.apply_due(t))
                self.assertEqual((t['quota_day'], t['quota_zone']), (31, 'UTC'))
            self.assertIsNone(billing.next_reset(t))
            self.assertEqual(t['meter_epoch'], 4)

    def test_short_month_keeps_original_day_when_converted_date_still_matches(self):
        first = instant('2028-02-29 05:00')
        t = dict(quota_bytes=100, quota_day=31, quota_next=first,
                 expires_at=instant('2028-05-31 05:00'))
        self.now.return_value = first
        self.assertTrue(billing.apply_due(t))
        self.assertEqual(t['quota_next'], instant('2028-03-31 05:00'))

    def test_repeated_zone_switches_do_not_create_a_thirteenth_period(self):
        self.zone.return_value = clock.ZoneInfo('Asia/Shanghai')
        self.now.return_value = instant('2028-01-31 16:30')
        t = dict(quota_bytes=100)
        billing.set_validity(t, '12m')
        self.zone.return_value = clock.ZoneInfo('UTC')
        for i in range(11):
            if i == 2:
                self.zone.return_value = clock.ZoneInfo('Europe/London')
            self.now.return_value = billing.next_reset(t)['at']
            self.assertTrue(billing.apply_due(t))
        self.assertIsNone(billing.next_reset(t))
        self.assertEqual(t['expires_at'], instant('2029-01-31 16:30'))

    def test_legacy_queue_uses_new_calendar_after_switch_and_honors_custom_nearby_reset(self):
        self.zone.return_value = clock.ZoneInfo('America/New_York')
        first = instant('2028-02-15 15:00')
        # The March 15 refill now falls at 14:00 UTC. A deliberately separate
        # 16:00 UTC prepaid switch is not a duplicate of the old 15:00 reset.
        paid = instant('2028-03-15 16:00')
        t = dict(quota_bytes=100, quota_day=15, quota_next=first,
                 quota_resets=[dict(at=paid, quota_bytes=200, day=16)],
                 expires_at=instant('2028-05-15 16:00'))
        for stamp, quota in [(first, 100), (instant('2028-03-15 14:00'), 100), (paid, 200)]:
            self.now.return_value = stamp
            self.assertEqual(billing.next_reset(t)['at'], stamp)
            self.assertTrue(billing.apply_due(t))
            self.assertEqual(t['quota_bytes'], quota)
        self.assertEqual(t['quota_next'], instant('2028-04-15 16:00'))

    def test_original_final_anniversary_does_not_grant_extra_hour_after_dst_change(self):
        self.zone.return_value = clock.ZoneInfo('America/New_York')
        first = instant('2028-02-15 15:00')
        t = dict(quota_bytes=100, quota_day=15, quota_next=first,
                 expires_at=instant('2028-03-15 15:00'))
        self.now.return_value = first
        self.assertTrue(billing.apply_due(t))
        self.assertIsNone(billing.next_reset(t))
        t['used_up'] = 35
        self.now.return_value = t['expires_at'] - 1
        self.assertFalse(billing.apply_due(t))
        self.assertEqual(t['used_up'], 35)

    def test_extreme_deadline_remains_valid_when_display_would_overflow(self):
        self.zone.return_value = clock.ZoneInfo('Pacific/Kiritimati')
        t = dict(expires_at=253402271999, quota_bytes=100)
        view = billing.admin_usage(t, str)
        self.assertFalse(view['expired'])
        self.assertEqual(view['expiry'], '超出显示范围')
        self.assertEqual(view['renewal_dates']['1m'], '')
        with self.assertRaisesRegex(ValueError, '超出范围'):
            billing.set_validity(t, '1m')
        self.assertEqual(t['expires_at'], 253402271999)
