"""Host shell terminal sessions for the main admin panel.

Reuses the session mechanics of docker_terminal (PTY preferred, pipes as a
fallback) but runs a local shell as root.  Sessions live in the panel worker's
memory and are closed when the page closes them or they stay idle.
"""
import fcntl
import os
import pty
import shutil
import subprocess
import termios
import threading
import time

from docker_terminal import _Session

MAX_SESSIONS = 4
IDLE_SECONDS = 600
MAX_INPUT = 4096

_lock = threading.Lock()
_sessions = {}


def _prune():
    now = time.time()
    stale = []
    with _lock:
        for session_id, session in list(_sessions.items()):
            with session.lock:
                dead = not session.alive
            idle = now - session.last_used
            if idle > IDLE_SECONDS or (dead and idle > 30):
                stale.append(_sessions.pop(session_id))
    for session in stale:
        session.close()


def _get(session_id):
    if not isinstance(session_id, str) or len(session_id) != 32:
        raise ValueError('无效的终端会话')
    with _lock:
        session = _sessions.get(session_id)
    if session is None:
        raise ValueError('终端会话不存在或已关闭')
    with session.lock:
        alive = session.alive
    if alive:
        session.last_used = time.time()
    return session


def shell_command(interactive=False):
    shell = shutil.which('bash') or shutil.which('sh') or '/bin/sh'
    return [shell, '-i'] if interactive else [shell]


def _pty_setup():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def open_terminal(command=None):
    _prune()
    master = slave = None
    try:
        master, slave = pty.openpty()
    except OSError:
        master = slave = None
    if command is None:
        command = shell_command(interactive=master is not None)
    else:
        command = [str(part) for part in command]
    environment = dict(os.environ, TERM='xterm-256color', LC_ALL='C.UTF-8')
    try:
        if master is not None:
            proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave,
                                    close_fds=True, preexec_fn=_pty_setup, env=environment)
        else:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, bufsize=0, close_fds=True,
                                    start_new_session=True, env=environment)
    except (OSError, ValueError, subprocess.SubprocessError):
        if master is not None:
            os.close(master)
            os.close(slave)
        raise RuntimeError('无法启动终端，请检查系统 shell') from None
    if master is not None:
        os.close(slave)
    session = _Session('host', proc, master)
    with _lock:
        if len(_sessions) >= MAX_SESSIONS:
            session.close()
            raise RuntimeError('并发终端会话过多，请先关闭其他终端')
        _sessions[session.id] = session
    return session.id


def terminal_input(session_id, text, *, enter=True):
    if not isinstance(text, str):
        raise ValueError('无效的终端输入')
    if len(text) > MAX_INPUT or '\x00' in text:
        raise ValueError('输入过长或包含无效字符')
    cleaned = ''.join(ch for ch in text if ch in '\t\x03' or ord(ch) >= 32)
    session = _get(session_id)
    if not cleaned and not enter:
        return False
    if enter:
        session.send_command(cleaned, '\r' if session.master is not None else '\n')
    else:
        if not cleaned:
            return False
        session.send(cleaned)
    return True


def terminal_poll(session_id, since=0):
    try:
        since = int(since)
    except (TypeError, ValueError):
        since = 0
    if since < 0:
        since = 0
    session = _get(session_id)
    chunk, next_offset, alive = session.poll(since)
    return dict(session=session.id, chunk=chunk, next=next_offset, alive=alive)


def close_terminal(session_id):
    if not isinstance(session_id, str) or len(session_id) != 32:
        raise ValueError('无效的终端会话')
    with _lock:
        session = _sessions.pop(session_id, None)
    if session is None:
        return '终端已关闭'
    session.close()
    return '终端已关闭'
