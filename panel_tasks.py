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
                status TEXT, last_run INTEGER, message TEXT, items TEXT NOT NULL DEFAULT '')""")
            db.execute("""CREATE TABLE IF NOT EXISTS logs (
                name TEXT, time INTEGER, status TEXT, message TEXT)""")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                # 旧库首次写入时持写锁检查并升级，避免多个进程同时添加同一列。
                if write and not any(row["name"] == "items" for row in db.execute("PRAGMA table_info(tasks)")):
                    db.execute("ALTER TABLE tasks ADD COLUMN items TEXT NOT NULL DEFAULT ''")
                yield db
    except sqlite3.Error as exc:
        raise RuntimeError("无法读写计划任务数据库") from exc


def _format(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts is not None else ""


def snapshot():
    with _db() as db:
        tasks = [dict(row) for row in db.execute("SELECT * FROM tasks ORDER BY rowid DESC")]
        logs = [dict(row) for row in db.execute("SELECT * FROM logs ORDER BY rowid DESC")]
    for task in tasks:
        task["items"] = task["items"].split(",") if task.get("items") else []
        task["enabled"] = bool(task["enabled"])
        task["next_run"] = _format(task["next_run"])
        task["last_run"] = _format(task["last_run"])
    for log in logs:
        log["time"] = _format(log["time"])
    now = int(time.time())
    return {"tasks": tasks, "logs": logs, "now": _format(now),
            "timezone": time.strftime("%Z (UTC%z)", time.localtime(now))}


def _next_run(task, now):
    """按服务器本地日历计算下一次；周期任务错过多次也只补跑一次。"""
    schedule, at = task["schedule"], task["at"]
    if schedule == "now":
        return now
    local = datetime.fromtimestamp(now)
    if schedule == "once":
        try:
            target = datetime.strptime(at, "%Y-%m-%dT%H:%M")
            if target.isoformat(timespec="minutes") != at:
                raise ValueError
            ts = int(target.timestamp())
            if ts <= now or datetime.fromtimestamp(ts) != target:  # 夏令时跳过的本地时刻
                raise ValueError
            return ts
        except (ValueError, OSError, OverflowError):
            raise ValueError("请选择未来的有效时间（YYYY-MM-DDTHH:MM）") from None
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", at):
        raise ValueError("执行时间应为 HH:MM（24 小时制）")
    target = local.replace(hour=int(at[:2]), minute=int(at[3:]), second=0, microsecond=0, fold=0)
    if schedule == "weekly":
        target += timedelta(days=(task["weekday"] - local.isoweekday()) % 7)
    if target <= local or target.timestamp() <= now:
        target += timedelta(days=7 if schedule == "weekly" else 1)
    return int(target.timestamp())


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
                     AND kind=:kind AND schedule=:schedule AND at=:at AND weekday=:weekday""",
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


def _add(db, data, now):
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
    task["next_run"] = _next_run(task, now)
    _check_submission(db, task, data)
    if db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] >= MAX_TASKS:
        raise ValueError("任务数量已达上限，请删除不再需要的任务")
    db.execute("""INSERT INTO tasks (id,name,kind,schedule,at,weekday,items,enabled,next_run,status,message)
                  VALUES (:id,:name,:kind,:schedule,:at,:weekday,:items,1,:next_run,'waiting','')""", task)
    return "任务已加入执行队列" if schedule == "now" else "计划任务已添加"


def change(action, data):
    """只写队列。提前执行会消耗单次计划，但保留周期计划的原定时分和星期。"""
    if not isinstance(data, dict) or action not in ("add", "run", "toggle", "delete"):
        raise ValueError("无效的计划任务操作")
    with _db(write=True) as db:
        now = int(time.time())
        if action == "add":
            return _add(db, data, now)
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
            db.execute("UPDATE tasks SET enabled=0,next_run=NULL WHERE id=?", (task_id,))
            return "任务已暂停"
        if action == "run":
            if not task["enabled"] and task["schedule"] in RECURRING:
                raise ValueError("请先启用周期任务")
            if task["enabled"] and task["next_run"] <= now:
                raise ValueError("任务已在执行队列中")
            due = now
        else:
            if task["last_run"] is not None and task["schedule"] not in RECURRING:
                raise ValueError("单次任务已执行，请使用立即执行重试")
            due = _next_run(task, now)
        _check_submission(db, task, data)
        db.execute("""UPDATE tasks SET enabled=1,next_run=?,status='waiting',message=''
                      WHERE id=?""", (due, task_id))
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


def _finish(db, task, status, message):
    now = int(time.time())
    due = _next_run(task, now) if task["schedule"] in RECURRING else None
    message = str(message)[:500]
    db.execute("""UPDATE tasks SET enabled=?,next_run=?,status=?,message=? WHERE id=?""",
               (due is not None, due, status, message, task["id"]))
    db.execute("INSERT INTO logs VALUES (?,?,?,?)", (task["name"], now, status, message))
    db.execute("DELETE FROM logs WHERE rowid NOT IN (SELECT rowid FROM logs ORDER BY rowid DESC LIMIT ?)",
               (MAX_LOGS,))


def _claim():
    with _db(write=True) as db:
        now = int(time.time())
        task = db.execute("""SELECT * FROM tasks WHERE enabled=1 AND next_run<=?
                             ORDER BY next_run,rowid LIMIT 1""", (now,)).fetchone()
        if task:
            db.execute("""UPDATE tasks SET status='running',last_run=?,next_run=NULL,message=''
                          WHERE id=?""", (now, task["id"]))
        return task


def run_due():
    """timer 和手动唤起共用一个进程锁。崩溃/重启会释放锁，不自动重试已领取的单次任务。"""
    with open(os.fspath(DB_PATH) + ".lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        # 只有持锁 worker 可以执行任务，所以此时遗留的 running 必然来自已中断的进程。
        with _db(write=True) as db:
            for task in db.execute("SELECT * FROM tasks WHERE status='running'").fetchall():
                _finish(db, task, "failed", "上次执行中断，请检查结果后再决定是否重试")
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
            with _db(write=True) as db:
                _finish(db, task, status, message)


if __name__ == "__main__":
    run_due()
