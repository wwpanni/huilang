"""python3 -B tests/test_fail2ban_admin.py — no system commands or config writes."""

from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fail2ban_admin as f2b
sys.path.pop(0)


CLIENT = 'fail2ban-client'
UNIT = 'fail2ban.service'
SERVICE = ('systemctl', 'show', '-p', 'ActiveState', '-p', 'UnitFileState', UNIT)
STATE = 'ActiveState=active\nUnitFileState=enabled'
LIST = ('fail2ban-client', 'status')
JAILS = 'Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-auth'
DETAIL = '''Status for the jail: sshd
|- Filter
|  |- Currently failed:\t3
|  `- Total failed:\t72
`- Actions
   |- Currently banned:\t2
   |- Total banned:\t22
   `- Banned IP list:\t192.0.2.8 2001:0DB8::1
'''
IP = ('ip', '-j', 'address', 'show')
PEER = '198.51.100.1'
CONF = f2b._CONF / 'jail.d' / '00-huilang-sshd.conf'
MISSING_LOG = (255, 'Failed during configuration: Have not found any log file for sshd jail')
SYSTEMD_PKG = ('dpkg-query', '-W', '-f=${db:Status-Status}', 'python3-systemd')
APT = ('apt-get', '-y', '--no-remove', '-o', 'Dpkg::Options::=--force-confold', 'install')


class AdminTests(unittest.TestCase):
    def mock(self, module, attr, **kwargs):
        patcher = patch.object(module, attr, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def setUp(self):
        self.calls = []
        self.answers = {
            SERVICE: STATE, (CLIENT, '-V'): '1.0.2', LIST: JAILS,
            LIST + ('sshd',): DETAIL, LIST + ('nginx-auth',): DETAIL.split('192.0.2.8')[0],
            IP: '[{"addr_info":[{"local":"10.0.0.2"},{"local":"2001:db8::2"}]}]',
            (CLIENT, '-t'): 'OK', SYSTEMD_PKG: 'installed', ('apt-get', 'update'): '',
            **{('systemctl', action, UNIT): '' for action in ('start', 'restart', 'stop', 'enable', 'disable')},
        }
        self.mock(f2b.subprocess, 'run', side_effect=self.command)
        self.which = self.mock(f2b.shutil, 'which', return_value='/usr/bin/fail2ban-client')
        self.mock(f2b.time, 'sleep')
        self.files = {}
        self.mock(Path, 'is_file', autospec=True, side_effect=lambda p: p in self.files)
        self.mock(Path, 'read_text', autospec=True, side_effect=lambda p: self.files[p])
        self.mock(Path, 'glob', autospec=True, side_effect=lambda p, pat:
                  [file for file in self.files if file.parent == p and file.match(pat)])
        self.write = mock_open()
        self.mock(Path, 'open', autospec=True, side_effect=self.write)

    def command(self, argv, **opts):
        self.assertIsInstance(argv, list)
        self.assertFalse(opts.get('shell'))
        self.assertGreater(opts['timeout'], 0)
        self.assertEqual(opts['env']['LC_ALL'], 'C')
        key = tuple(argv)
        self.calls.append(key)
        self.assertIn(key, self.answers)
        ans = self.answers[key]
        if isinstance(ans, list):
            ans = ans.pop(0)
        if isinstance(ans, Exception):
            raise ans
        if isinstance(ans, tuple):
            return subprocess.CompletedProcess(argv, ans[0], '', ans[1])
        return subprocess.CompletedProcess(argv, 0, ans, '')

    def test_absent(self):
        self.which.return_value = None
        self.assertEqual(f2b.status(), dict(installed=False, running=False, enabled=False,
                                           version='', jails=[], warning=''))
        with self.assertRaisesRegex(RuntimeError, '安装'):
            f2b.manage('start')
        self.assertFalse(self.calls)

    def test_status(self):
        self.assertEqual(f2b.status(), dict(installed=True, running=True, enabled=True,
            version='1.0.2', jails=[
                dict(name='sshd', banned=['192.0.2.8', '2001:db8::1'], failed=3, total_banned=22),
                dict(name='nginx-auth', banned=[], failed=3, total_banned=22)], warning=''))
        self.answers[SERVICE] = STATE.replace('=active', '=inactive')
        self.calls.clear()
        self.assertFalse(f2b.status()['running'])
        self.assertNotIn(LIST, self.calls)

    def test_partial_status_and_timeout_budget(self):
        self.answers[SERVICE] = OSError('no systemd')
        self.answers[LIST + ('sshd',)] += '192.0.2.0/24'
        self.answers[LIST + ('nginx-auth',)] = subprocess.TimeoutExpired(CLIENT, 2)
        status = f2b.status()
        self.assertTrue(status['running'])
        self.assertIn('nginx-auth', status['warning'])
        self.assertEqual(status['jails'][0]['banned'], ['192.0.2.8', '2001:db8::1'])
        self.mock(f2b.time, 'monotonic', side_effect=[0, 0, 1, 2, 7])
        self.assertIn('超时', f2b.status()['warning'])

    def test_invalid_commands_and_jails(self):
        for action in ('reload', 'install', 'ban ip', 'start;stop', []):
            with self.assertRaises(ValueError):
                f2b.manage(action)
        self.answers[LIST] = JAILS + ', --all, bad;name'
        for jail in ('unknown', '--all', 'bad;name', 'sshd\n', 'ssh', None):
            with self.assertRaises(ValueError):
                f2b.manage('unban', jail, '192.0.2.8', PEER)
        self.assertEqual(self.calls, [LIST, LIST])

    def test_ban_and_unban_are_scoped(self):
        ban = (CLIENT, 'set', 'nginx-auth', 'banip', '192.0.2.8')
        unban = (CLIENT, 'set', 'sshd', 'unbanip', '2001:db8::1')
        self.answers.update({ban: '1', unban: '1'})
        f2b.manage('ban', 'nginx-auth', '::ffff:192.0.2.8', PEER)
        f2b.manage('unban', 'sshd', '2001:0DB8::1', '2001:db8::1')
        self.assertEqual(self.calls, [LIST, IP, ban, LIST, unban])
        self.answers[unban] = (1, 'socket unavailable')
        with self.assertRaisesRegex(RuntimeError, '失败.*socket unavailable'):
            f2b.manage('unban', 'sshd', '2001:db8::1')

    def test_ban_guards(self):
        self.files[Path('/opt/huilang/main/server_ip')] = '203.0.113.11\n'
        for ip in (PEER, '::ffff:c633:6401', '127.0.0.7', '::1', '::', '0.0.0.0', 'fe80::3',
                   '10.0.0.2', '::ffff:10.0.0.2', '2001:0DB8::2', '203.0.113.11', '255.255.255.255',
                   '10.0.0.1/8', '192.0.2.1 192.0.2.2', '1.2.3.4;x', 'example.com', '::1%lo',
                   '192.000.2.8', '-all', '', None, 0):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                f2b.manage('ban', 'sshd', ip, PEER)
        with self.assertRaisesRegex(ValueError, '当前'):
            f2b.validate_ban_ip('192.0.2.8', '')
        for output in ('[]', '{}', 'not-json', FileNotFoundError()):
            self.answers[IP] = output
            with self.assertRaisesRegex(RuntimeError, '核对本机'):
                f2b.validate_ban_ip('192.0.2.8', PEER)

    def test_service_control_and_readback(self):
        for action in ('start', 'restart', 'enable', 'disable', 'stop'):
            self.answers[SERVICE] = STATE.replace('active', 'inactive') if action == 'stop' else STATE
            if action == 'disable':
                self.answers[SERVICE] = STATE.replace('enabled', 'disabled')
            f2b.manage(action, '--ignored', 'bad', PEER)
            self.assertIn(('systemctl', action, UNIT), self.calls)
        with self.assertRaisesRegex(RuntimeError, '状态'):
            f2b.manage('disable')
        self.answers[SERVICE] = STATE
        self.answers[LIST] = (1, 'socket not ready')
        self.mock(f2b.time, 'monotonic', side_effect=[0, 10])
        with self.assertRaisesRegex(RuntimeError, '未就绪'):
            f2b.manage('restart')

    def test_install_stock_with_journal(self):
        self.which.return_value = None
        self.answers[SYSTEMD_PKG] = (1, 'missing')
        apt = APT + ('fail2ban', 'python3-systemd')
        self.answers[apt] = ''
        self.answers[(CLIENT, '-t')] = [MISSING_LOG, 'OK']
        self.answers[LIST] = [(1, 'not ready'), JAILS]
        self.files[f2b._CONF / 'jail.conf'] = ('[DEFAULT]\nbackend = auto\n[sshd]\n'
                                              'logpath = %(sshd_log)s\nbackend = %(sshd_backend)s')
        self.files[CONF.parent / 'defaults-debian.conf'] = '[sshd]\nenabled = true'
        self.assertIn('2 个 Jail', f2b.install())
        self.assertIn(apt, self.calls)
        self.assertIn(('systemctl', 'restart', UNIT), self.calls)
        self.write.assert_called_once_with(CONF, 'x')
        self.write().write.assert_called_once_with('[sshd]\nbackend = systemd\n')

    def test_install_existing_and_new_with_logs(self):
        f2b.install()
        self.assertEqual(self.calls, [SERVICE, SERVICE, LIST, SERVICE])
        self.which.return_value = None
        self.files[Path('/var/log/auth.log')] = ''
        self.answers[APT + ('fail2ban',)] = ''
        f2b.install()
        self.assertIn(('systemctl', 'enable', UNIT), self.calls)
        self.assertIn(('systemctl', 'start', UNIT), self.calls)
        self.write.assert_not_called()

    def test_preserve_user_jail(self):
        self.answers[SERVICE] = STATE.replace('=active', '=inactive')
        self.answers[(CLIENT, '-t')] = MISSING_LOG
        for path in (CONF.parent / 'custom.local', f2b._CONF / 'jail.conf', f2b._CONF / 'jail.local'):
            self.files = {path: '[sshd]\nlogpath = /var/log/custom.log'}
            with self.assertRaisesRegex(RuntimeError, '保留.*' + path.name):
                f2b.install()
        self.write.assert_not_called()
        self.assertNotIn(('systemctl', 'restart', UNIT), self.calls)

    def test_install_failures(self):
        self.answers[SERVICE] = STATE.replace('enabled', 'disabled')
        with self.assertRaisesRegex(RuntimeError, '自启'):
            f2b.install()
        self.which.return_value = None
        self.answers[('apt-get', 'update')] = (100, 'lock busy')
        with self.assertRaisesRegex(RuntimeError, '失败.*lock busy'):
            f2b.install()
        self.write.assert_not_called()


if __name__ == '__main__':
    unittest.main()
