"""PTY-backed container terminal sessions (no Docker daemon required)."""
import subprocess
import time
import unittest
from unittest.mock import patch

import docker_terminal as term


class DockerTerminalTests(unittest.TestCase):
    def setUp(self):
        term._sessions.clear()

    def tearDown(self):
        for session in list(term._sessions.values()):
            session.close()
        term._sessions.clear()

    def test_docker_exec_command_prefers_bash_then_sh(self):
        command = term.docker_exec_command('web', docker='/usr/bin/docker')
        self.assertEqual(command[:6], ['/usr/bin/docker', 'exec', '-i', '-t', 'web', '/bin/sh'])
        self.assertIn('exec bash', command[-1])
        self.assertIn('exec sh', command[-1])

    def test_container_state_checks(self):
        with patch.object(term.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 0, 'true\n', '')):
            self.assertTrue(term._container_running('/usr/bin/docker', 'web'))
        with patch.object(term.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 0, 'false\n', '')):
            self.assertFalse(term._container_running('/usr/bin/docker', 'web'))
        with patch.object(term.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 1, '', 'No such container')):
            with self.assertRaisesRegex(ValueError, '容器不存在'):
                term._container_running('/usr/bin/docker', 'web')

    def test_open_requires_docker_and_running_container(self):
        with patch.object(term.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(RuntimeError, '请先安装 Docker'):
                term.open_terminal('web')
        with patch.object(term.shutil, 'which', return_value='/usr/bin/docker'), \
                patch.object(term, '_container_running', return_value=False):
            with self.assertRaisesRegex(ValueError, '容器未运行'):
                term.open_terminal('web')
        for bad in ('', '-x', 'a b', '../x', None):
            with self.assertRaises(ValueError):
                term.open_terminal(bad, command=['/bin/sh'])

    def test_shell_roundtrip_and_exit(self):
        session = term.open_terminal('web', command=['/bin/sh'])
        try:
            term.terminal_input(session, 'echo hi-123')
            output, since = '', 0
            deadline = time.time() + 5
            while time.time() < deadline:
                data = term.terminal_poll(session, since)
                since = data['next']
                output += data['chunk']
                if 'hi-123' in output:
                    break
                time.sleep(0.05)
            self.assertIn('hi-123', output)
            term.terminal_input(session, 'exit')
            alive = True
            deadline = time.time() + 5
            while time.time() < deadline:
                data = term.terminal_poll(session, since)
                since = data['next']
                if not data['alive']:
                    alive = False
                    break
                time.sleep(0.05)
            self.assertFalse(alive)
        finally:
            term.close_terminal(session)

    def test_input_validation_and_closed_session(self):
        session = term.open_terminal('web', command=['/bin/sh'])
        with self.assertRaises(ValueError):
            term.terminal_input(session, 'x' * 5000)
        with self.assertRaises(ValueError):
            term.terminal_input(session, 'a\x00b')
        self.assertFalse(term.terminal_input(session, '', enter=False))
        with self.assertRaises(ValueError):
            term.terminal_poll('nope')
        with self.assertRaises(ValueError):
            term.terminal_poll('0' * 32)
        self.assertEqual(term.close_terminal(session), '终端已关闭')
        with self.assertRaises(ValueError):
            term.terminal_poll(session)
        self.assertEqual(term.close_terminal(session), '终端已关闭')

    def test_session_limit(self):
        with patch.object(term, 'MAX_SESSIONS', 1):
            session = term.open_terminal('web', command=['/bin/sh'])
            try:
                with self.assertRaisesRegex(RuntimeError, '并发终端会话过多'):
                    term.open_terminal('web2', command=['/bin/sh'])
            finally:
                term.close_terminal(session)

    def test_prune_closes_idle_session(self):
        session = term.open_terminal('web', command=['/bin/sh'])
        term._sessions[session].last_used = time.time() - term.IDLE_SECONDS - 1
        term._prune()
        self.assertNotIn(session, term._sessions)


if __name__ == '__main__':
    unittest.main()
