"""HuiLang 计划任务。Web 进程只读写队列，systemd oneshot 串行执行。"""

import fcntl
import os
import re
import signal
import sqlite3
import subprocess
import time
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timedelta

import huilang_time as clock


DB_PATH = "/opt/huilang/main/panel_tasks.sqlite3"
MAX_TASKS = 100
MAX_LOGS = 100
NAMES = {
    "install_fail2ban": "安装 Fail2ban",
    "uninstall_fail2ban": "卸载 Fail2ban",
    "firewall_save": "保存防火墙快照",
    "cert_issue": "申请或重新申请 IP 证书",
    "cert_enable": "开启 IP 证书自动续期",
    "cert_renew": "检查面板证书续期",
    "disk_cleanup": "磁盘清理",
}
CLEANUP_ITEMS = ("locks", "temp", "cert")
PACKAGE_TASKS = ("install_fail2ban", "uninstall_fail2ban")
CERT_ACTIONS = ("cert_issue", "cert_enable")
SERVICES = {
    "firewall_save": ("huilang-firewall-save.service", 90),
    "cert_renew": ("huilang-cert-renew.service", 660),
}
RECURRING = ("daily", "weekly")


@contextmanager
def _db(write=False):
    # 每个请求/领任务/写结果都是独立短事务。不要跨越任何外部调用持有事务。
    try:
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            # 先在自动提交模式初始化表，避免首次并发快照时两个读事务同时升级写锁。
            db.execute("""CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY, name TEXT, kind TEXT, schedule TEXT,
                at TEXT, weekday INTEGER, enabled INTEGER, next_run INTEGER,
                status TEXT, last_run INTEGER, message TEXT, items TEXT NOT NULL DEFAULT '',
                once_at INTEGER, manual INTEGER NOT NULL DEFAULT 0, last_day TEXT, next_day TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS logs (
                name TEXT, time INTEGER, status TEXT, message TEXT)""")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                # 旧库首次写入时持写锁检查并升级，避免多个进程同时添加同一列。
                if write:
                    columns = {row["name"] for row in db.execute("PRAGMA table_info(tasks)")}
                    for key, spec in (("items", "TEXT NOT NULL DEFAULT ''"), ("once_at", "INTEGER"),
                                      ("manual", "INTEGER NOT NULL DEFAULT 0"), ("last_day", "TEXT"),
                                      ("next_day", "TEXT")):
                        if key not in columns:
                            db.execute(f"ALTER TABLE tasks ADD COLUMN {key} {spec}")
                    db.execute("CREATE TABLE IF NOT EXISTS task_meta (key TEXT PRIMARY KEY, value TEXT)")
                yield db
    except sqlite3.Error as exc:
        raise RuntimeError("无法读写计划任务数据库") from exc


def _format(ts, tz):
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):  # 例如 9999 年末切换到更东的时区
        return "超出可显示范围"


def _once(at, tz):
    target = datetime.strptime(at, "%Y-%m-%dT%H:%M")
    if target.isoformat(timespec="minutes") != at:
        raise ValueError
    return clock.wall(target.replace(tzinfo=tz), strict=True)


def _migrate(db, task, now, tz):
    # 旧库没有时区和手动标志。单次以落库秒数为准；已暂停的只能按当前时区还原。
    due = task["next_run"]
    if task["schedule"] == "once":
        if due is None:
            try:
                due = _once(task["at"], tz)
            except (ValueError, OSError, OverflowError):
                return
        db.execute("UPDATE tasks SET once_at=? WHERE id=?", (due, task["id"]))
    elif task["schedule"] in RECURRING:
        # 已到期的一律留在队列里。与计划时分不符的 waiting 通常来自「立即执行」。
        if task["status"] == "waiting" and due is not None and due <= now:
            task["manual"] = _format(due, tz)[11:] != task["at"] + ":00"
        if task["last_run"] is not None:
            last = datetime.fromtimestamp(task["last_run"], tz)
            if (task["schedule"] == "daily" or last.isoweekday() == task["weekday"]) and \
                    last.strftime("%H:%M") >= task["at"]:
                task["last_day"] = last.date().isoformat()
        planned = _format(due, tz)[:10] if due is not None and not task['manual'] else None
        db.execute("UPDATE tasks SET manual=?,last_day=?,next_day=? WHERE id=?",
                   (task["manual"], task["last_day"], planned, task["id"]))


def _sync_timezone(db, now, tz):
    revision = clock.revision(tz)
    previous = db.execute("SELECT value FROM task_meta WHERE key='timezone'").fetchone()
    if previous and previous[0] == revision:
        return
    for row in db.execute("SELECT * FROM tasks WHERE schedule IN ('once','daily','weekly')").fetchall():
        task = dict(row)
        if not previous:
            _migrate(db, task, now, tz)
        if (task["schedule"] not in RECURRING or not task["enabled"] or task["manual"]
                or task["status"] == "running"):
            continue
        if task["next_run"] is not None and task["next_run"] <= now:
            continue
        # 已经到期的不撤回；按分钟领取，切区当分钟的计划仍能触发。
        due, planned = _next_run(task, now - now % 60 - 1, tz)
        db.execute("UPDATE tasks SET next_run=?,next_day=? WHERE id=?", (due, planned, task["id"]))
    db.execute("INSERT OR REPLACE INTO task_meta VALUES ('timezone',?)", (revision,))


@contextmanager
def _queue():
    # 时间、时区和队列在同一短事务内取样，各 Web/worker 进程共用数据库里的时区标记。
    with _db(write=True) as db:
        now, tz = int(time.time()), clock.zone()
        _sync_timezone(db, now, tz)
        yield db, now, tz


def refresh_timezone():
    """切区前后均可调用。只同步队列，不唤醒 worker，也不接管 running 任务。"""
    with _queue():
        pass


def snapshot():
    with _queue() as (db, now, tz):
        tasks = [dict(row) for row in db.execute("SELECT * FROM tasks ORDER BY rowid DESC")]
        logs = [dict(row) for row in db.execute("SELECT * FROM logs ORDER BY rowid DESC")]
    for task in tasks:
        once_at = task.pop("once_at")
        task.pop("manual")
        task.pop("last_day")
        task.pop("next_day")
        if once_at is not None:
            task["at"] = _format(once_at, tz)[:16].replace(" ", "T")
        task["items"] = task["items"].split(",") if task.get("items") else []
        task["enabled"] = bool(task["enabled"])
        task["next_run"] = _format(task["next_run"], tz)
        task["last_run"] = _format(task["last_run"], tz)
    for log in logs:
        log["time"] = _format(log["time"], tz)
    return {"tasks": tasks, "logs": logs, "now": _format(now, tz), "timezone": clock.label(now, tz)}


def _next_run(task, now, tz):
    """返回绝对秒和周期所属的本地计划日期。切区或延迟领取都不改变已到期任务的日期。"""
    schedule, at = task["schedule"], task["at"]
    if schedule == "now":
        return now, None
    if schedule == "once":
        try:
            ts = task.get("once_at")
            if ts is None:
                ts = _once(at, tz)
            if ts <= now:
                raise ValueError
            return ts, None
        except (ValueError, OSError, OverflowError):
            raise ValueError("请选择未来的有效时间（YYYY-MM-DDTHH:MM）") from None
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", at):
        raise ValueError("执行时间应为 HH:MM（24 小时制）")
    local = datetime.fromtimestamp(now, tz)
    target = local.replace(hour=int(at[:2]), minute=int(at[3:]), second=0, microsecond=0, fold=0)
    if schedule == "weekly":
        target += timedelta(days=(task["weekday"] - local.isoweekday()) % 7)
    # 只按绝对秒判断是否已过，DST 缺口顺延，折叠只取第一次。西移后也不重跑旧日期。
    last_day = task.get("last_day")
    while clock.wall(target) <= now or (last_day and target.date().isoformat() <= last_day):
        target += timedelta(days=7 if schedule == "weekly" else 1)
    return clock.wall(target), target.date().isoformat()


def _check_submission(db, task, data):
    # 调用方持有 BEGIN IMMEDIATE；两个并发的 add/run/toggle 不会同时通过检查。
    if task['kind'] in (*CERT_ACTIONS, 'cert_renew'):
        if data.keys() - {'kind', 'name', 'schedule', 'at', 'weekday', 'id'}:
            raise ValueError('无效的证书操作参数')
        if db.execute("""SELECT 1 FROM tasks WHERE enabled=1 AND id<>?
                          AND kind IN (?,?,?) AND (schedule='now' OR status='running')""",
                      (task['id'], *CERT_ACTIONS, 'cert_renew')).fetchone():
            raise ValueError('已有待执行或正在运行的证书任务')
    if task["kind"] in PACKAGE_TASKS:
        if task["kind"] == "uninstall_fail2ban" and data.get("confirm_uninstall") is not True:
            raise ValueError("卸载会停止 Fail2ban 防护，请先确认卸载")
        if db.execute("SELECT 1 FROM tasks WHERE enabled=1 AND kind IN (?,?) AND id<>?",
                      (*PACKAGE_TASKS, task["id"])).fetchone():
            raise ValueError("已有待执行或正在运行的 Fail2ban 安装或卸载任务")
    elif db.execute("""SELECT 1 FROM tasks WHERE enabled=1 AND id<>:id
                     AND kind=:kind AND schedule=:schedule AND weekday=:weekday
                     AND ((schedule='once' AND once_at=:once_at) OR (schedule<>'once' AND at=:at))""",
                    task).fetchone():
        raise ValueError("已有相同的计划任务")


def _cleanup_items(items):
    # 只保存固定标识，执行前也要校验，不能从队列传入路径或其他清理操作。
    if not isinstance(items, list) or not items:
        raise ValueError("请至少选择一项磁盘清理内容")
    if (len(items) > len(CLEANUP_ITEMS) or any(item not in CLEANUP_ITEMS for item in items)
            or len(set(items)) != len(items)):
        raise ValueError("不支持或重复的磁盘清理项")
    return items


def _add(db, data, now, tz):
    kind, schedule = data.get("kind"), data.get("schedule")
    if not isinstance(kind, str) or kind not in NAMES:
        raise ValueError("不支持的任务类型")
    if schedule not in ("now", "once", "daily", "weekly"):
        raise ValueError("不支持的执行周期")
    if kind in PACKAGE_TASKS and schedule in RECURRING:
        raise ValueError(NAMES[kind] + " 仅支持立即或单次执行")
    if kind in CERT_ACTIONS and schedule != 'now':
        raise ValueError(NAMES[kind] + ' 仅支持立即执行')
    name = data.get("name", "")
    if not isinstance(name, str) or not name.isprintable() or len(name) > 60:
        raise ValueError("任务名称最多 60 个字符，不能包含控制字符")
    at = "" if schedule == "now" else data.get("at")
    if not isinstance(at, str):
        raise ValueError("请选择执行时间")
    weekday = 0
    if schedule == "weekly":
        day = data.get("weekday")
        if type(day) not in (str, int) or not re.fullmatch("[1-7]", str(day)):
            raise ValueError("请选择星期（1 至 7）")
        weekday = int(day)
    items = ""
    if kind == "disk_cleanup":
        if data.keys() - {"kind", "schedule", "name", "at", "weekday", "items"}:
            raise ValueError("无效的磁盘清理参数")
        items = ",".join(_cleanup_items(data.get("items")))
    task = dict(id=uuid.uuid4().hex, name=name.strip() or NAMES[kind], kind=kind,
                schedule=schedule, at=at, weekday=weekday, items=items)
    task["next_run"], task["next_day"] = _next_run(task, now, tz)
    task["once_at"] = task["next_run"] if schedule == "once" else None
    _check_submission(db, task, data)
    if db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] >= MAX_TASKS:
        raise ValueError("任务数量已达上限，请删除不再需要的任务")
    db.execute("""INSERT INTO tasks (id,name,kind,schedule,at,weekday,items,enabled,next_run,next_day,once_at,status,message)
                  VALUES (:id,:name,:kind,:schedule,:at,:weekday,:items,1,:next_run,:next_day,:once_at,'waiting','')""", task)
    return "任务已加入执行队列" if schedule == "now" else "计划任务已添加"


def change(action, data):
    """只写队列。提前执行会消耗单次计划，但保留周期计划的原定时分和星期。"""
    if not isinstance(data, dict) or action not in ("add", "run", "toggle", "delete"):
        raise ValueError("无效的计划任务操作")
    with _queue() as (db, now, tz):
        if action == "add":
            return _add(db, data, now, tz)
        task_id = data.get("id")
        if not isinstance(task_id, str) or not re.fullmatch("[a-f0-9]{32}", task_id):
            raise ValueError("无效的任务 ID")
        row = db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if not row:
            raise ValueError("任务不存在")
        task = dict(row)
        if task["status"] == "running":
            raise ValueError("任务正在运行，请等待完成")
        if action == "delete":
            db.execute("DELETE FROM tasks WHERE id=?", (task_id,))
            return "任务已删除"
        if action == "toggle" and task["enabled"]:
            db.execute("UPDATE tasks SET enabled=0,next_run=NULL,next_day=NULL,manual=0 WHERE id=?", (task_id,))
            return "任务已暂停"
        if action == "run":
            if not task["enabled"] and task["schedule"] in RECURRING:
                raise ValueError("请先启用周期任务")
            if task["enabled"] and task["next_run"] <= now:
                raise ValueError("任务已在执行队列中")
            due, planned = now, None
        else:
            if task["last_run"] is not None and task["schedule"] not in RECURRING:
                raise ValueError("单次任务已执行，请使用立即执行重试")
            due, planned = _next_run(task, now, tz)
        _check_submission(db, task, data)
        db.execute("""UPDATE tasks SET enabled=1,next_run=?,next_day=?,manual=?,status='waiting',message=''
                      WHERE id=?""", (due, planned, action == "run", task_id))
        return "任务已加入执行队列" if action == "run" else "任务已启用"


class _PackageTimeout(BaseException):
    """避免软件包管理函数的普通 except Exception 吞掉整项任务的超时。"""


def _package_task(kind):
    # 仅在独立 oneshot 主线程调用，软件包模块另设各条命令的超时。
    def expired(signum, frame):
        raise _PackageTimeout

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(900)
    try:
        import fail2ban_admin
        if kind == 'uninstall_fail2ban':
            return fail2ban_admin.uninstall()
        return fail2ban_admin.install()
    except _PackageTimeout:
        raise TimeoutError(NAMES[kind] + " 超时") from None
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _execute(task):
    kind = task["kind"]
    if kind == "disk_cleanup":
        import disk_admin
        return disk_admin.run_scheduled(_cleanup_items(task["items"].split(",")))
    if kind in PACKAGE_TASKS:
        return _package_task(kind)
    if kind in CERT_ACTIONS:
        import cert_admin
        return cert_admin.run(kind)
    unit, timeout = SERVICES[kind]
    result = subprocess.run(["systemctl", "start", unit], timeout=timeout,
                            capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"{unit} 执行失败（退出码 {result.returncode}）")
    return NAMES[kind] + "完成"


def _finish(db, task, status, message, now, tz):
    due, planned = _next_run(task, now, tz) if task["schedule"] in RECURRING else (None, None)
    message = str(message)[:500]
    db.execute("""UPDATE tasks SET enabled=?,next_run=?,next_day=?,status=?,message=?,manual=0 WHERE id=?""",
               (due is not None, due, planned, status, message, task["id"]))
    db.execute("INSERT INTO logs VALUES (?,?,?,?)", (task["name"], now, status, message))
    db.execute("DELETE FROM logs WHERE rowid NOT IN (SELECT rowid FROM logs ORDER BY rowid DESC LIMIT ?)",
               (MAX_LOGS,))


def _claim():
    with _queue() as (db, now, tz):
        task = db.execute("""SELECT * FROM tasks WHERE enabled=1 AND next_run<=?
                             ORDER BY next_run,rowid LIMIT 1""", (now,)).fetchone()
        if task:
            task = dict(task)
            if task["schedule"] in RECURRING and not task["manual"]:
                # 记计划日期而非领取日期，否则跨日切区可能挤掉下一天或重跑同一天。
                task["last_day"] = task["next_day"] or _format(task["next_run"], tz)[:10]
            db.execute("""UPDATE tasks SET status='running',last_run=?,last_day=?,next_run=NULL,next_day=NULL,message=''
                          WHERE id=?""", (now, task["last_day"], task["id"]))
        return task


def run_due():
    """timer 和手动唤起共用一个进程锁。崩溃/重启会释放锁，不自动重试已领取的单次任务。"""
    with open(os.fspath(DB_PATH) + ".lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        # 只有持锁 worker 可以执行任务，所以此时遗留的 running 必然来自已中断的进程。
        with _queue() as (db, now, tz):
            for task in db.execute("SELECT * FROM tasks WHERE status='running'").fetchall():
                _finish(db, dict(task), "failed", "上次执行中断，请检查结果后再决定是否重试", now, tz)
        deadline = time.monotonic() + 60  # 最后领取的任务仍可跑完；systemd TimeoutStartSec=18min
        while time.monotonic() < deadline:
            task = _claim()
            if not task:
                break
            try:
                message = _execute(task)
                status = "success"
            except subprocess.TimeoutExpired:
                status, message = "failed", "命令执行超时，请检查系统服务状态"
            except Exception as exc:
                status, message = "failed", str(exc) or type(exc).__name__
            with _queue() as (db, now, tz):
                _finish(db, task, status, message, now, tz)


if __name__ == "__main__":
    run_due()
