"""Interactive PTY terminal sessions for Docker containers.

The main panel runs as one gunicorn process with threads, so each terminal is
a `docker exec` child attached to a local PTY; a reader thread collects its
output into a bounded buffer.  When no PTY can be allocated the child is run
with pipes instead.  The browser polls for output and posts input lines over
the existing HTTPS panel endpoints, avoiding new ports, extra TLS certificates
or WebSocket dependencies.  Sessions are line-oriented (send a command and
Enter), with Ctrl+C supported when a PTY is available.
"""
import os
import pty
import re
import secrets
import shutil
import signal
import subprocess
import threading
import time

MAX_SESSIONS = 8
IDLE_SECONDS = 600
MAX_OUTPUT = 200_000
MAX_INPUT = 4096

_CONTAINER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
_SESSION = re.compile(r'^[a-f0-9]{32}$')
_ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*(?:\x07|\x1b\\)|\x1b[@-_]')

_lock = threading.Lock()
_sessions = {}


def _clean(text):
    text = _ANSI.sub('', text)
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    return ''.join(ch for ch in text if ch in '\n\t' or ord(ch) >= 32)


def _container_id(value):
    if not isinstance(value, str) or not _CONTAINER.match(value):
        raise ValueError('无效的容器 ID 或名称')
    return value


def _session_id(value):
    if not isinstance(value, str) or not _SESSION.match(value):
        raise ValueError('无效的终端会话')
    return value


def docker_exec_command(container_id, docker=None, *, allocate_tty=True):
    """Command inside the container: prefer bash, otherwise sh."""
    docker = docker or shutil.which('docker')
    if not docker:
        raise RuntimeError('请先安装 Docker')
    command = [docker, 'exec', '-i']
    if allocate_tty:
        command.append('-t')
    command.extend([container_id, '/bin/sh', '-c',
                    'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi'])
    return command


def _container_running(docker, container_id):
    try:
        result = subprocess.run([docker, 'inspect', '--format', '{{.State.Running}}', container_id],
                                capture_output=True, text=True, errors='replace', timeout=8)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('无法确认容器状态，请检查 Docker 服务') from None
    if result.returncode:
        raise ValueError('容器不存在或无权访问')
    return result.stdout.strip() == 'true'


class _Session:
    def __init__(self, container_id, proc, master=None):
        self.id = secrets.token_hex(16)
        self.container = container_id
        self.proc = proc
        self.master = master
        self.read_fd = master if master is not None else proc.stdout.fileno()
        self.write_fd = master if master is not None else proc.stdin.fileno()
        self.lock = threading.Lock()
        self.buffer = ''
        self.base = 0
        self.total = 0
        self.alive = True
        self.last_used = time.time()
        self.last_command = ('', 0.0)
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while True:
            try:
                data = os.read(self.read_fd, 4096)
            except OSError:
                break
            if not data:
                break
            text = _clean(data.decode('utf-8', 'replace'))
            if not text:
                continue
            with self.lock:
                self.buffer += text
                if len(self.buffer) > MAX_OUTPUT:
                    cut = len(self.buffer) - MAX_OUTPUT
                    self.buffer = self.buffer[cut:]
                    self.base += cut
                self.total += len(text)
        with self.lock:
            self.alive = False

    def poll(self, since):
        with self.lock:
            if since < self.base:
                since = self.base
            chunk = self.buffer[since - self.base:]
            next_offset = self.total
            alive = self.alive
        self.last_used = time.time()
        return chunk, next_offset, alive

    def send(self, text):
        with self.lock:
            alive = self.alive
        if not alive:
            raise RuntimeError('终端会话已结束，请重新打开终端')
        self.last_used = time.time()
        try:
            os.write(self.write_fd, text.encode('utf-8'))
        except OSError:
            raise RuntimeError('终端会话已结束，请重新打开终端') from None

    def send_command(self, text, newline):
        """Write one command line, dropping an identical retry within 0.4s."""
        with self.lock:
            alive = self.alive
            if not alive:
                raise RuntimeError('终端会话已结束，请重新打开终端')
            now = time.monotonic()
            if (text and self.last_command[0] == text
                    and now - self.last_command[1] < 0.4):
                return False
            self.last_command = (text, now)
        self.last_used = time.time()
        try:
            os.write(self.write_fd, (text + newline).encode('utf-8'))
        except OSError:
            raise RuntimeError('终端会话已结束，请重新打开终端') from None
        return True

    def close(self):
        proc = self.proc
        try:
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGHUP)
                except OSError:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            if self.master is not None:
                try:
                    os.close(self.master)
                except OSError:
                    pass
            else:
                for stream in (proc.stdin, proc.stdout):
                    try:
                        stream.close()
                    except OSError:
                        pass
            with self.lock:
                self.alive = False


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
    session_id = _session_id(session_id)
    with _lock:
        session = _sessions.get(session_id)
    if session is None:
        raise ValueError('终端会话不存在或已关闭')
    with session.lock:
        alive = session.alive
    if alive:
        session.last_used = time.time()
    return session


def open_terminal(container_id, *, command=None):
    """Start a PTY shell session for a running container; returns its session id."""
    container_id = _container_id(container_id)
    _prune()
    master = slave = None
    try:
        master, slave = pty.openpty()
    except OSError:
        master = slave = None
    allocate_tty = master is not None
    if command is None:
        docker = shutil.which('docker')
        if not docker:
            if master is not None:
                os.close(master)
                os.close(slave)
            raise RuntimeError('请先安装 Docker')
        if not _container_running(docker, container_id):
            if master is not None:
                os.close(master)
                os.close(slave)
            raise ValueError('容器未运行，无法进入终端')
        command = docker_exec_command(container_id, docker, allocate_tty=allocate_tty)
    else:
        command = [str(part) for part in command]
    environment = dict(os.environ, TERM='xterm-256color', LC_ALL='C.UTF-8')
    try:
        if allocate_tty:
            proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave,
                                    close_fds=True, start_new_session=True, env=environment)
        else:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, bufsize=0, close_fds=True,
                                    start_new_session=True, env=environment)
    except (OSError, ValueError):
        if master is not None:
            os.close(master)
            os.close(slave)
        raise RuntimeError('无法启动容器终端，请检查 Docker 与容器状态') from None
    if allocate_tty:
        os.close(slave)
    session = _Session(container_id, proc, master)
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
    session_id = _session_id(session_id)
    with _lock:
        session = _sessions.pop(session_id, None)
    if session is None:
        return '终端已关闭'
    session.close()
    return '终端已关闭'
