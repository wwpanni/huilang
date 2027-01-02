"""Host shell sessions (PTY when available, pipes otherwise)."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import host_terminal as term


class HostTerminalTests(unittest.TestCase):
    def setUp(self):
        term._sessions.clear()

    def tearDown(self):
        for session in list(term._sessions.values()):
            session.close()
        term._sessions.clear()

    def test_shell_command_prefers_bash_and_interactive_flag(self):
        with patch.object(term.shutil, 'which', return_value='/bin/bash'):
            self.assertEqual(term.shell_command(False), ['/bin/bash'])
            self.assertEqual(term.shell_command(True), ['/bin/bash', '-i'])
        with patch.object(term.shutil, 'which', side_effect=[None, '/bin/sh']):
            self.assertEqual(term.shell_command(False), ['/bin/sh'])

    def test_shell_roundtrip_and_exit(self):
        session = term.open_terminal(command=['/bin/sh'])
        try:
            term.terminal_input(session, 'echo host-term-123')
            output, since = '', 0
            deadline = time.time() + 5
            while time.time() < deadline:
                data = term.terminal_poll(session, since)
                since = data['next']
                output += data['chunk']
                if 'host-term-123' in output:
                    break
                time.sleep(0.05)
            self.assertIn('host-term-123', output)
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

    def test_duplicate_command_within_short_window_runs_once(self):
        fd, path = tempfile.mkstemp(prefix='huilang-term-')
        os.close(fd)
        os.unlink(path)
        session = term.open_terminal(command=['/bin/sh'])
        try:
            command = 'echo dup >> ' + path
            term.terminal_input(session, command)
            term.terminal_input(session, command)
            deadline = time.time() + 5
            while time.time() < deadline:
                term.terminal_poll(session, 0)
                if os.path.exists(path):
                    break
                time.sleep(0.05)
            time.sleep(0.25)
            self.assertEqual(Path(path).read_text().count('dup'), 1)
        finally:
            term.close_terminal(session)
            try:
                os.unlink(path)
            except OSError:
                pass

    def test_input_validation_and_closed_session(self):
        session = term.open_terminal(command=['/bin/sh'])
        with self.assertRaises(ValueError):
            term.terminal_input(session, 'x' * 5000)
        with self.assertRaises(ValueError):
            term.terminal_input(session, 'a\x00b')
        self.assertFalse(term.terminal_input(session, '', enter=False))
        with self.assertRaises(ValueError):
            term.terminal_poll('nope')
        self.assertEqual(term.close_terminal(session), '终端已关闭')
        with self.assertRaises(ValueError):
            term.terminal_poll(session)
        self.assertEqual(term.close_terminal(session), '终端已关闭')

    def test_session_limit(self):
        with patch.object(term, 'MAX_SESSIONS', 1):
            session = term.open_terminal(command=['/bin/sh'])
            try:
                with self.assertRaisesRegex(RuntimeError, '并发终端会话过多'):
                    term.open_terminal(command=['/bin/sh'])
            finally:
                term.close_terminal(session)

    def test_prune_closes_idle_sessions(self):
        session = term.open_terminal(command=['/bin/sh'])
        term._sessions[session].last_used = time.time() - term.IDLE_SECONDS - 1
        term._prune()
        self.assertNotIn(session, term._sessions)


if __name__ == '__main__':
    unittest.main()
