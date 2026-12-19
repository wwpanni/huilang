"""Run with python3 -B -m unittest discover -s tests -p test_panel_tasks.py."""

import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import Mock, call, patch

import panel_tasks as tasks


class PanelTasksTest(unittest.TestCase):
    def mocked(self, patcher):
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.mocked(patch.object(tasks, "DB_PATH", Path(temp.name) / "tasks.sqlite3"))
        self.clock = self.mocked(patch.object(tasks, "time", wraps=time))
        self.zone = self.mocked(patch.object(tasks.clock, 'zone', return_value=tasks.clock.ZoneInfo('UTC')))
        self.at("2026-01-05 12:30:01")  # Monday, in server local time
        self.signal = self.mocked(patch.object(tasks, "signal"))
        self.admin = Mock()
        self.admin.install.return_value = "已安装"
        self.admin.uninstall.return_value = "已卸载"
        self.disk = Mock()
        self.disk.run_scheduled.return_value = "清理完成"
        self.mocked(patch.dict(sys.modules, fail2ban_admin=self.admin, disk_admin=self.disk))
        self.start = self.mocked(patch.object(tasks.subprocess, "run"))
        self.start.return_value = subprocess.CompletedProcess([], 0, "", "")

    def at(self, local):
        dt = datetime.fromisoformat(local)
        self.clock.time.return_value = (dt if dt.tzinfo else dt.replace(tzinfo=self.zone.return_value)).timestamp()

    def add(self, kind="firewall_save", schedule="now", **kwargs):
        tasks.change("add", dict(kind=kind, schedule=schedule, **kwargs))
        return {"id": self.latest()["id"]}

    def latest(self):
        return tasks.snapshot()["tasks"][0]

    def test_zone_change_keeps_absolute_once_even_if_paused(self):
        once = self.add(schedule='once', at='2026-01-06T02:00')
        tasks.change('toggle', once)
        self.zone.return_value = tasks.clock.ZoneInfo('Asia/Shanghai')
        tasks.refresh_timezone()
        self.assertEqual(self.latest()['at'], '2026-01-06T10:00')
        tasks.change('toggle', once)
        with self.assertRaisesRegex(ValueError, '相同'):
            self.add(schedule='once', at='2026-01-06T10:00')
        self.zone.return_value = tasks.clock.ZoneInfo('Asia/Tokyo')
        self.assertEqual(self.latest()['next_run'], '2026-01-06 11:00:00')
        self.at('2026-01-06 11:00')
        tasks.run_due()
        self.zone.return_value = tasks.clock.ZoneInfo('America/New_York')
        tasks.run_due()
        self.start.assert_called_once()
        self.assertEqual(tasks.snapshot()['logs'][0]['time'], '2026-01-05 21:00:00')
        self.assertEqual(self.latest()['last_run'], '2026-01-05 21:00:00')

    def test_recurring_wall_clock_prevents_westward_repeat_and_handles_late_tick(self):
        self.add(schedule='daily', at='20:30')
        self.add(schedule='weekly', at='20:30', weekday=1)
        self.zone.return_value = tasks.clock.ZoneInfo('Asia/Shanghai')  # Monday 20:30:01
        tasks.run_due()
        self.assertEqual(self.start.call_count, 2)
        self.zone.return_value = tasks.clock.ZoneInfo('UTC')
        weekly, daily = tasks.snapshot()['tasks']
        self.assertEqual(weekly['next_run'], '2026-01-12 20:30:00')
        self.assertEqual(daily['next_run'], '2026-01-06 20:30:00')
        self.at('2026-01-05 20:30')
        tasks.run_due()
        self.assertEqual(self.start.call_count, 2)

    def test_due_occurrence_keeps_scheduled_date_across_midnight_zone_switch(self):
        self.add(schedule='daily', at='23:50')
        self.at('2026-01-05 23:51')
        self.zone.return_value = tasks.clock.ZoneInfo('Asia/Shanghai')  # Tuesday 07:51
        tasks.run_due()
        self.assertEqual(self.latest()['next_run'], '2026-01-06 23:50:00')
        self.start.assert_called_once()
        self.at('2026-01-06 23:50')
        tasks.run_due()
        self.assertEqual(self.start.call_count, 2)

    def test_overdue_weekly_is_not_repeated_when_switching_back_across_midnight(self):
        self.add(schedule='weekly', at='00:05', weekday=2)
        self.at('2026-01-06 00:06')
        self.zone.return_value = tasks.clock.ZoneInfo('America/New_York')  # Monday 19:06
        tasks.run_due()
        self.assertEqual(self.latest()['next_run'], '2026-01-13 00:05:00')
        self.at('2026-01-06 00:05')
        tasks.run_due()
        self.start.assert_called_once()

    def test_manual_due_and_running_entries_are_not_removed_when_zone_changes(self):
        manual = self.add(schedule='daily', at='22:15')
        tasks.change('run', manual)
        self.add(schedule='daily', at='12:31')
        self.at('2026-01-05 12:32')
        self.zone.return_value = tasks.clock.ZoneInfo('Asia/Tokyo')
        def execute(task):
            self.zone.return_value = tasks.clock.ZoneInfo('Asia/Shanghai')
            tasks.refresh_timezone()
            self.assertEqual([row['status'] for row in tasks.snapshot()['tasks']].count('running'), 1)
            return 'ok'
        with patch.object(tasks, '_execute', side_effect=execute) as executed:
            tasks.run_due()
        self.assertEqual(executed.call_count, 2)
        daily, manual = tasks.snapshot()['tasks']
        self.assertEqual((daily['status'], manual['status']), ('success', 'success'))
        self.assertEqual(daily['next_run'], '2026-01-06 12:31:00')
        self.assertEqual(manual['next_run'], '2026-01-05 22:15:00')

    def test_dst_gap_rolls_forward_and_fold_runs_once(self):
        self.zone.return_value = tasks.clock.ZoneInfo('America/New_York')
        self.at('2026-03-08 01:05')
        with self.assertRaisesRegex(ValueError, '有效时间'):
            self.add(schedule='once', at='2026-03-08T02:30')
        gap = self.add(schedule='daily', at='02:30')
        self.assertEqual(self.latest()['next_run'], '2026-03-08 03:30:00')
        self.at('2026-03-08 03:30')
        tasks.run_due()
        self.assertEqual(self.latest()['next_run'], '2026-03-09 02:30:00')
        tasks.change('delete', gap)
        self.at('2026-11-01 00:30')
        self.add(schedule='daily', at='01:30')
        self.at('2026-11-01 01:30-04:00')
        tasks.run_due()
        self.at('2026-11-01 01:30-05:00')
        tasks.run_due()
        self.assertEqual(self.start.call_count, 2)
        self.assertEqual(self.latest()['next_run'], '2026-11-02 01:30:00')

    def test_now_api_fixed_commands_and_history(self):
        info = tasks.snapshot()
        self.assertEqual(info["tasks"], [])
        self.assertEqual(info["logs"], [])
        self.assertEqual(info["now"], "2026-01-05 12:30:01")
        self.assertTrue(info["timezone"])
        first = self.add(name="  规则；仅显示  ", command="not a command")
        self.assertEqual(self.latest(), dict(first, name="规则；仅显示", kind="firewall_save",
                         schedule="now", at="", weekday=0, enabled=True, next_run=info["now"],
                         status="waiting", last_run="", message="", items=[]))
        self.add("cert_renew")
        self.start.assert_not_called()
        tasks.run_due()
        tasks.run_due()
        self.assertEqual([item.args[0] for item in self.start.call_args_list], [
            ["systemctl", "start", "huilang-firewall-save.service"],
            ["systemctl", "start", "huilang-cert-renew.service"],
        ])
        for item in self.start.call_args_list:
            self.assertFalse(item.kwargs.get("shell"))
            self.assertGreater(item.kwargs["timeout"], 0)
        for row in tasks.snapshot()["tasks"]:
            self.assertIs(row["enabled"], False)
            self.assertEqual(row["next_run"], "")
            self.assertEqual(row["last_run"], info["now"])
            self.assertEqual(row["status"], "success")
        tasks.change("delete", first)
        self.assertEqual(len(tasks.snapshot()["tasks"]), 1)
        logs = tasks.snapshot()["logs"]
        self.assertEqual(len(logs), 2)
        self.assertEqual(logs[1]["name"], "规则；仅显示")
        self.assertEqual(logs[1]["time"], info["now"])
        self.assertEqual(logs[1]["status"], "success")

    def test_cleanup_rejects_invalid_or_corrupt_items(self):
        invalid = [None, [], "temp", {"temp": True}, [True], [[]], [{}], ["temp", "temp"],
                   ["logs"], ["cache"], ["locks", "journal"], ["/tmp"], ["temp,cert"]]
        for params in [{}, {"items": ["temp"], "path": "/tmp"}] + [{"items": i} for i in invalid]:
            with self.subTest(params=params), self.assertRaises(ValueError):
                self.add("disk_cleanup", **params)
        self.assertEqual(tasks.snapshot()["tasks"], [])
        self.add("disk_cleanup", items=["temp"])
        with tasks._db(write=True) as db:
            db.execute("UPDATE tasks SET items='temp,cache'")
        tasks.run_due()
        self.assertEqual(self.latest()["status"], "failed")
        self.disk.run_scheduled.assert_not_called()
        self.start.assert_not_called()

    def test_cleanup_once_and_retry_use_saved_items_and_limit_messages(self):
        items = ["temp", "cert", "locks"]
        task = self.add("disk_cleanup", "once", at="2026-01-06T13:00", items=items)
        self.assertEqual(self.latest()["name"], "磁盘清理")
        self.assertEqual(self.latest()["items"], items)
        self.disk.run_scheduled.side_effect = [RuntimeError("清理忙"), "好" * 600]
        tasks.run_due()
        self.disk.run_scheduled.assert_not_called()
        self.at("2026-01-06 13:00")
        tasks.run_due()
        self.assertFalse(self.latest()["enabled"])
        self.assertEqual(self.latest()["message"], "清理忙")
        tasks.change("run", dict(task, items=["cache"]))
        tasks.run_due()
        self.assertEqual(self.disk.run_scheduled.call_args_list, [call(items), call(items)])
        self.assertEqual(self.latest()["message"], "好" * 500)
        logs = tasks.snapshot()["logs"]
        self.assertEqual([log["status"] for log in logs], ["success", "failed"])
        self.assertEqual(logs[0]["message"], "好" * 500)
        self.start.assert_not_called()

    def test_cleanup_recurring_pause_resume_and_failure(self):
        daily = self.add("disk_cleanup", "daily", at="12:31", items=["cert"])
        tasks.change("toggle", daily)
        with self.assertRaisesRegex(ValueError, "启用"):
            tasks.change("run", daily)
        self.at("2026-01-05 12:31")
        tasks.run_due()
        self.disk.run_scheduled.assert_not_called()
        tasks.change("toggle", daily)
        tasks.change("run", daily)
        self.add("disk_cleanup", "weekly", at="12:32", weekday=1, items=["locks", "temp"])
        self.disk.run_scheduled.side_effect = ["成功", ValueError("暂不可用")]
        self.at("2026-01-05 12:32")
        tasks.run_due()
        self.assertEqual(self.disk.run_scheduled.call_args_list, [call(["cert"]), call(["locks", "temp"])])
        weekly, daily = tasks.snapshot()["tasks"]
        self.assertEqual(daily["next_run"], "2026-01-06 12:31:00")
        self.assertEqual(weekly["next_run"], "2026-01-12 12:32:00")
        self.assertEqual(weekly["status"], "failed")
        self.assertEqual(weekly["message"], "暂不可用")

    def test_cleanup_concurrent_upgrade_preserves_existing_task_and_log(self):
        old_id = "a" * 32
        with closing(sqlite3.connect(tasks.DB_PATH)) as db, db:
            db.execute("""CREATE TABLE tasks (id TEXT PRIMARY KEY, name TEXT, kind TEXT, schedule TEXT,
                          at TEXT, weekday INTEGER, enabled INTEGER, next_run INTEGER,
                          status TEXT, last_run INTEGER, message TEXT)""")
            db.execute("CREATE TABLE logs (name TEXT, time INTEGER, status TEXT, message TEXT)")
            db.execute("""INSERT INTO tasks VALUES (?, '旧任务', 'firewall_save', 'now', '', 0,
                          0, NULL, 'success', 1, '已保存')""", (old_id,))
            db.execute("INSERT INTO logs VALUES ('旧任务', 1, 'success', '已保存')")
        before = tasks.snapshot()
        self.assertEqual(before["tasks"][0]["items"], [])
        barrier = Barrier(4)

        def submit(_):
            barrier.wait(timeout=5)
            try:
                tasks.change("add", dict(kind="disk_cleanup", schedule="now", items=["locks"]))
                return True
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(submit, range(4))), 1)
        after = tasks.snapshot()
        self.assertEqual(after["tasks"][1:], before["tasks"])
        self.assertEqual(after["logs"], before["logs"])
        tasks.change("run", {"id": old_id})
        tasks.run_due()
        self.start.assert_called_once()
        self.disk.run_scheduled.assert_called_once_with(["locks"])
        self.assertEqual(self.latest()["message"], "清理完成")
        self.assertEqual(tasks.snapshot()["logs"][2:], before["logs"])

    def test_once_delayed_and_manual_retry(self):
        install = self.add("install_fail2ban", "once", at="2026-01-06T13:00")
        tasks.run_due()
        self.admin.install.assert_not_called()
        self.at("2026-01-11 14:01:09")
        self.admin.install.side_effect = [RuntimeError("安装失败"), "重试成功"]
        tasks.run_due()
        self.assertEqual(self.latest()["status"], "failed")
        self.assertEqual(self.latest()["message"], "安装失败")
        with self.assertRaises(ValueError):
            tasks.change("toggle", install)
        tasks.change("run", install)
        with self.assertRaises(ValueError):
            tasks.change("run", install)
        tasks.run_due()
        self.assertEqual(self.latest()["message"], "重试成功")
        self.assertEqual([log["status"] for log in tasks.snapshot()["logs"]], ["success", "failed"])
        self.assertEqual(self.admin.install.call_count, 2)
        self.start.assert_not_called()

    def test_uninstall_requires_explicit_confirmation_on_add_resume_and_retry(self):
        kind = 'uninstall_fail2ban'
        for confirm in (None, 'true', 1, False, ['true']):
            with self.subTest(confirm=confirm), self.assertRaisesRegex(ValueError, '确认卸载'):
                self.add(kind, confirm_uninstall=confirm)
        for schedule in ('daily', 'weekly'):
            with self.assertRaisesRegex(ValueError, '单次'):
                self.add(kind, schedule, at='10:00', weekday=2, confirm_uninstall=True)
        row = self.add(kind, 'once', at='2026-01-07T01:20', confirm_uninstall=True)
        confirmed = dict(row, confirm_uninstall=True)
        self.assertEqual(self.latest()['name'], '卸载 Fail2ban')
        tasks.change('toggle', row)  # 暂停不要求确认
        for action in ('toggle', 'run'):
            with self.assertRaisesRegex(ValueError, '确认卸载'):
                tasks.change(action, dict(row, kind='install_fail2ban'))
        tasks.change('toggle', confirmed)
        with self.assertRaisesRegex(ValueError, '确认卸载'):
            tasks.change('run', row)
        tasks.run_due()
        self.admin.uninstall.assert_not_called()
        self.at('2026-01-07 01:20:01')
        tasks.run_due()
        tasks.run_due()
        self.assertEqual(self.latest()['message'], '已卸载')
        self.assertFalse(self.latest()['enabled'])
        self.admin.uninstall.assert_called_once_with()
        with self.assertRaisesRegex(ValueError, '确认卸载'):
            tasks.change('run', row)
        tasks.change('run', confirmed)
        tasks.run_due()
        self.assertEqual(self.admin.uninstall.call_count, 2)
        tasks.change('delete', row)
        self.admin.install.assert_not_called()
        self.start.assert_not_called()

    def test_package_changes_mutually_exclusive(self):
        install = self.add('install_fail2ban')
        with self.assertRaisesRegex(ValueError, '已有'):
            self.add('uninstall_fail2ban', confirm_uninstall=True)
        tasks.change('toggle', install)
        remove = self.add('uninstall_fail2ban', confirm_uninstall=True)
        for action in ('toggle', 'run'):
            with self.assertRaisesRegex(ValueError, '已有'):
                tasks.change(action, install)
        with self.assertRaisesRegex(ValueError, '已有'):
            self.add('install_fail2ban')
        self.admin.uninstall.side_effect = RuntimeError('不是 APT 安装')
        tasks.run_due()
        self.assertEqual(self.latest()['status'], 'failed')
        self.assertFalse(self.latest()['enabled'])
        tasks.change('toggle', install)
        with self.assertRaisesRegex(ValueError, '已有'):
            tasks.change('run', dict(remove, confirm_uninstall=True))

    def test_daily_pause_resume_and_manual_run(self):
        daily = self.add(schedule="daily", at="12:30")
        self.assertEqual(self.latest()["next_run"], "2026-01-06 12:30:00")
        tasks.change("toggle", daily)
        self.assertFalse(self.latest()["enabled"])
        self.assertEqual(self.latest()["next_run"], "")
        with self.assertRaises(ValueError):
            tasks.change("run", daily)
        self.at("2026-01-09 12:00")
        tasks.run_due()
        self.start.assert_not_called()
        tasks.change("toggle", daily)
        tasks.change("run", daily)
        tasks.run_due()
        self.assertEqual(self.latest()["next_run"], "2026-01-09 12:30:00")
        self.at("2026-01-16 12:30")
        tasks.run_due()
        tasks.run_due()
        self.assertEqual(self.start.call_count, 2)
        self.assertEqual(self.latest()["next_run"], "2026-01-17 12:30:00")

    def test_weekly_failure_does_not_cancel_schedule(self):
        self.add("cert_renew", "weekly", weekday="7", at="00:15")
        self.assertEqual(self.latest()["weekday"], 7)
        self.assertEqual(self.latest()["next_run"], "2026-01-11 00:15:00")
        self.start.return_value = subprocess.CompletedProcess([], 1, "", "服务失败\n")
        self.at("2026-01-11 00:15")
        tasks.run_due()
        row = self.latest()
        self.assertTrue(row["enabled"])
        self.assertEqual(row["next_run"], "2026-01-18 00:15:00")
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["message"], "服务失败")

    def test_early_run_consumes_once_and_due_tasks_survive_worker_budget(self):
        task = self.add("cert_renew", "once", at="2026-01-09T13:00")
        tasks.change("run", task)
        self.add()
        self.clock.monotonic.side_effect = [0, 1, 61]
        tasks.run_due()
        self.assertEqual([t["status"] for t in tasks.snapshot()["tasks"]], ["waiting", "success"])
        self.clock.monotonic.side_effect = None
        self.at("2026-01-09 13:01")
        tasks.run_due()
        self.assertEqual(self.start.call_count, 2)
        self.assertEqual(self.latest()["status"], "success")

    def test_task_limit_and_db_failure(self):
        self.mocked(patch.object(tasks, "MAX_TASKS", 1))
        task = self.add()
        with self.assertRaisesRegex(ValueError, "上限"):
            self.add("cert_renew")
        tasks.change("delete", task)
        self.add("cert_renew")
        with patch.object(tasks, "DB_PATH", tasks.DB_PATH.parent):
            with self.assertRaisesRegex(RuntimeError, "数据库"):
                tasks.snapshot()

    def test_bad_input_never_dispatches(self):
        for data in [None, {}, [], {"kind": "other"}, {"kind": []}, {"schedule": "cron"},
                     {"schedule": []}, {"name": "\0"}, {"name": "a" * 61}, {"name": {}},
                     {"schedule": "daily", "at": "24:00"}, {"schedule": "daily", "at": "1:00"},
                     {"schedule": "weekly", "at": "10:00", "weekday": True},
                     {"schedule": "weekly", "at": "10:00", "weekday": 8},
                     {"schedule": "once", "at": "2026-01-05T12:30"},
                     {"schedule": "once", "at": "2027-02-29T00:00"},
                     {"schedule": "once", "at": "2027-01-01 00:00"},
                     {"schedule": "once", "at": "2027-1-01T00:00"},
                     {"kind": "install_fail2ban", "schedule": "daily", "at": "00:00"}]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                if isinstance(data, dict) and data:
                    data = {"kind": "cert_renew", "schedule": "now", **data}
                tasks.change("add", data)
        for action, data in [("run", {"id": []}), ("delete", {"id": "a" * 32}), ("other", {})]:
            with self.assertRaises(ValueError):
                tasks.change(action, data)
        tasks.run_due()
        self.assertFalse(tasks.snapshot()["tasks"])
        self.admin.install.assert_not_called()
        self.start.assert_not_called()

    def test_duplicate_check_includes_reenabling(self):
        original = self.add(schedule="daily", at="11:00")
        with self.assertRaises(ValueError):
            self.add(schedule="daily", at="11:00", name="重复")
        tasks.change("toggle", original)
        self.add(schedule="daily", at="11:00")
        with self.assertRaises(ValueError):
            tasks.change("toggle", original)
        install = self.add("install_fail2ban")
        tasks.change("toggle", install)
        self.add("install_fail2ban", "once", at="2027-01-01T12:00")
        for action in ["toggle", "run"]:
            with self.assertRaises(ValueError):
                tasks.change(action, install)

    def test_concurrent_install_submissions_only_queue_once(self):
        barrier = Barrier(8)

        def add_install(_):
            barrier.wait(timeout=5)
            try:
                tasks.change("add", {"kind": "install_fail2ban", "schedule": "now"})
                return True
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(add_install, range(8))), 1)
        self.assertEqual(len(tasks.snapshot()["tasks"]), 1)

    def test_install_does_not_lock_web_or_allow_another_worker(self):
        current = self.add("install_fail2ban")
        started, resume = Event(), Event()

        def blocked_install():
            started.set()
            self.assertTrue(resume.wait(timeout=5))
            return "安装完成"

        self.admin.install.side_effect = blocked_install
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(tasks.run_due)
            try:
                self.assertTrue(started.wait(timeout=5))
                self.assertEqual(self.latest()["status"], "running")
                for action in ["run", "delete", "toggle"]:
                    with self.assertRaises(ValueError):
                        tasks.change(action, current)
                with self.assertRaises(ValueError):
                    self.add("install_fail2ban")
                self.add("cert_renew")
                tasks.run_due()  # Non-blocking flock; neither recovery nor a second worker.
                self.start.assert_not_called()
                self.assertFalse(tasks.snapshot()["logs"])
            finally:
                resume.set()
            worker.result(timeout=5)
        self.start.assert_called_once()
        self.admin.install.assert_called_once()
        self.assertEqual(tasks.snapshot()["tasks"][1]["status"], "success")

    def test_crash_recovery_marks_unknown_results_and_advances_recurrence(self):
        self.add("install_fail2ban")
        self.add(schedule="daily", at="12:31")
        self.at("2026-01-05 12:31")
        self.admin.install.side_effect = SystemExit
        with self.assertRaises(SystemExit):
            tasks.run_due()
        self.assertEqual(tasks.snapshot()["tasks"][1]["status"], "running")
        self.start.side_effect = SystemExit
        with self.assertRaises(SystemExit):
            tasks.run_due()
        self.at("2026-01-07 13:00")
        tasks.run_due()
        daily, once = tasks.snapshot()["tasks"]
        self.assertEqual(once["status"], "failed")
        self.assertFalse(once["enabled"])
        self.assertEqual(daily["status"], "failed")
        self.assertTrue(daily["enabled"])
        self.assertEqual(daily["next_run"], "2026-01-08 12:31:00")
        self.assertEqual(len(tasks.snapshot()["logs"]), 2)
        self.admin.install.assert_called_once()
        self.start.assert_called_once()

    def test_timeout_and_log_limits(self):
        self.mocked(patch.object(tasks, "MAX_LOGS", 2))
        self.add("install_fail2ban")
        self.add("cert_renew")
        self.admin.install.side_effect = lambda: self.signal.signal.call_args.args[1](None, None)
        self.start.side_effect = subprocess.TimeoutExpired("systemctl", 660)
        tasks.run_due()
        self.assertEqual(self.signal.alarm.call_args_list, [call(900), call(0)])
        for log in tasks.snapshot()["logs"]:
            self.assertEqual(log["status"], "failed")
            self.assertIn("超时", log["message"])
        self.start.side_effect = RuntimeError("x" * 1000)
        self.add(name="最后一条")
        tasks.run_due()
        logs = tasks.snapshot()["logs"]
        self.assertEqual(len(logs), 2)
        self.assertEqual(logs[0]["name"], "最后一条")
        self.assertEqual(len(logs[0]["message"]), 500)


if __name__ == "__main__":
    unittest.main()
