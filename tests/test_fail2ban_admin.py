"""python3 -B tests/test_fail2ban_admin.py — no system commands, temp configs only."""

import copy
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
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
PKG = ('dpkg-query', '-W', '-f=${db:Status-Status}', 'fail2ban')
OWNER = ('dpkg-query', '-S', '/usr/bin/fail2ban-client')
SIMULATE = ('dpkg', '--no-act', '--remove', 'fail2ban')
REMOVE = ('dpkg', '--remove', 'fail2ban')
RELOAD = (CLIENT, 'reload')
RESTART_SSHD = (CLIENT, 'reload', '--restart', 'sshd')
TEST = (CLIENT, '-t')


class IsolatedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.mock(f2b, '_LOCK', new=str(self.root / 'lock'))

    def mock(self, module, attr, **kwargs):
        patcher = patch.object(module, attr, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()


class AdminTests(IsolatedTests):
    def setUp(self):
        super().setUp()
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

    def test_ban_times_parses_with_time_output(self):
        self.answers[(CLIENT, 'get', 'sshd', 'banip', '--with-time')] = (
            '192.0.2.8 \t2026-12-21 10:00:00 + 600 = 2026-12-21 10:10:00\n'
            '2001:db8::1 \t2026-12-21 10:05:00 + 600 = 2026-12-21 10:15:00\n'
            'not-a-ban-line\n')
        self.assertEqual(f2b.ban_times(['sshd']), {'sshd': {
            '192.0.2.8': '2026-12-21 10:00:00',
            '2001:db8::1': '2026-12-21 10:05:00',
        }})

    def test_ban_times_prefers_database(self):
        db = self.root / 'fail2ban.sqlite3'
        conn = sqlite3.connect(db)
        try:
            conn.execute('CREATE TABLE bips (ip TEXT, jail TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER)')
            stamp = 1766282400
            conn.execute('INSERT INTO bips VALUES (?, ?, ?, 600, 1)', ('192.0.2.8', 'sshd', stamp))
            conn.execute('INSERT INTO bips VALUES (?, ?, ?, 600, 1)', ('2001:0DB8::1', 'nginx-auth', stamp))
            conn.commit()
        finally:
            conn.close()
        self.files[db] = ''
        self.mock(f2b, '_DB', new=db)
        expected = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stamp))
        self.assertEqual(f2b.ban_times(['sshd', 'nginx-auth']), {
            'sshd': {'192.0.2.8': expected},
            'nginx-auth': {'2001:db8::1': expected},
        })
        self.assertNotIn((CLIENT, 'get', 'sshd', 'banip', '--with-time'), self.calls)

    def test_ban_times_handles_old_client_and_timeout(self):
        self.answers[(CLIENT, 'get', 'sshd', 'banip', '--with-time')] = '192.0.2.8 2001:db8::1\n'
        self.assertEqual(f2b.ban_times(['sshd']), {'sshd': {}})
        self.answers[(CLIENT, 'get', 'sshd', 'banip', '--with-time')] = subprocess.TimeoutExpired(CLIENT, 3)
        self.assertEqual(f2b.ban_times(['sshd']), {'sshd': {}})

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

    def test_uninstall_single_debian_package_without_purge(self):
        self.which.side_effect = ['/usr/bin/fail2ban-client', None]
        state = ('systemctl', 'is-active', UNIT)
        self.answers.update({PKG: ['installed', 'config-files'], OWNER: 'fail2ban: /usr/bin/fail2ban-client',
                             SIMULATE: '', REMOVE: '', state: 'inactive'})
        self.assertIn('保留配置', f2b.uninstall())
        self.assertEqual(self.calls, [PKG, OWNER, SIMULATE, REMOVE, PKG, state])
        self.write.assert_not_called()

    def test_uninstall_rejects_non_package_and_dependency_problems(self):
        for client in (None, '/usr/local/bin/fail2ban-client'):
            self.which.return_value = client
            with self.assertRaises(RuntimeError):
                f2b.uninstall()
        self.assertFalse(self.calls)
        self.which.return_value = '/usr/bin/fail2ban-client'
        self.answers.update({PKG: 'installed', OWNER: 'local: /usr/bin/fail2ban-client'})
        with self.assertRaisesRegex(RuntimeError, 'APT'):
            f2b.uninstall()
        self.assertNotIn(SIMULATE, self.calls)
        self.answers.update({OWNER: 'fail2ban: /usr/bin/fail2ban-client',
                             SIMULATE: (1, 'dependency problems')})
        with self.assertRaisesRegex(RuntimeError, 'dependency problems'):
            f2b.uninstall()
        self.assertNotIn(REMOVE, self.calls)
        self.write.assert_not_called()


class ConfigTests(IsolatedTests):
    MAIN = '''[DEFAULT]
enabled = false
bantime = 10m
findtime = 1h 30m
maxretry = 5
banaction = firewallcmd-ipset
action = %(action_mwl)s
action_mwl = %(action_)s
             %(mta)s-whois-lines[name=%(__name__)s]
[sshd]
port = ssh
logpath = %(sshd_log)s
backend = %(sshd_backend)s
'''

    def setUp(self):
        super().setUp()
        self.mock(f2b, '_CONF', new=self.root)
        self.mock(f2b, '_installed', return_value=True)
        self.mock(f2b.socket, 'getservbyname', return_value=22)
        self.service = self.mock(f2b, '_service', return_value=(True, True))
        self.mock(f2b.subprocess, 'run', side_effect=AssertionError('unexpected shell call'))
        self.jails = self.mock(f2b, '_jails', return_value=['sshd'])
        self.run = self.mock(f2b, '_run', return_value='OK')
        self.dir = self.root / 'jail.d'
        self.dir.mkdir()
        self.target = self.dir / f2b._MANAGED
        (self.root / 'jail.conf').write_text(self.MAIN)
        (self.dir / 'defaults-debian.conf').write_text('[sshd]\nenabled=true\n')

    def test_read_precedence_comments_and_round_trip(self):
        (self.root / 'jail.local').write_text('[DEFAULT]\nfindtime=300\n[sshd]\nmaxretry=4\n')
        custom = self.dir / 'custom.local'
        custom.write_text('[sshd]\nmaxretry=2   # 最大尝试次数\nport = 22, 2222\n'
                          'ignoreip = 127.0.0.1/8 ::1\nlogpath = /var/log/secure\n')
        current = f2b.read_config()
        self.assertEqual(current['defaults'], {'maxretry': 5, 'findtime': 300, 'bantime': 600})
        self.assertEqual(current['sshd'], {'enabled': True, 'port': '22,2222', 'maxretry': 2,
                                          'findtime': 300, 'bantime': 600, 'ignoreip': '127.0.0.0/8 ::1'})
        self.assertIn('未变化', f2b.save_config(current))
        self.assertFalse(self.target.exists())
        self.run.assert_not_called()
        current['sshd'].update(port='22, 2022,2022', maxretry='3', bantime=-1,
                               ignoreip='127.0.0.0/8, ::1, 2001:db8::/64')
        current['defaults']['findtime'] = 120
        self.assertIn('重载', f2b.save_config(current))
        self.assertEqual([c.args for c in self.run.call_args_list], [TEST, RESTART_SSHD, RELOAD])
        fresh = f2b.read_config()
        self.assertNotEqual(fresh['revision'], current['revision'])
        self.assertEqual(fresh['sshd'], {'enabled': True, 'port': '22,2022', 'maxretry': 3,
                         'findtime': 120, 'bantime': -1, 'ignoreip': '127.0.0.0/8 ::1 2001:db8::/64'})
        self.assertEqual((self.root / 'jail.conf').read_text(), self.MAIN)
        self.assertIn('/var/log/secure', custom.read_text())
        self.assertNotIn('logpath', self.target.read_text())
        self.assertNotIn('action', self.target.read_text())
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        fresh['defaults']['findtime'] = 121
        f2b.save_config(fresh)
        self.assertEqual(f2b.read_config()['sshd']['findtime'], 121)
        self.assertEqual(f2b.read_config()['sshd']['bantime'], -1)

    def test_day_and_year_discovery_periods_are_stored_as_seconds(self):
        config = f2b.read_config()
        config['defaults']['findtime'] = 2 * 86400
        config['sshd']['findtime'] = 365 * 86400
        f2b.save_config(config)
        fresh = f2b.read_config()
        self.assertEqual(fresh['defaults']['findtime'], 172800)
        self.assertEqual(fresh['sshd']['findtime'], 31536000)
        fresh['sshd']['findtime'] = 315360001
        with self.assertRaises(ValueError):
            f2b.save_config(fresh)

    def test_inactive_service_and_defaults_only_do_not_pin_ssh_values(self):
        self.service.return_value = False, True
        config = f2b.read_config()
        self.assertEqual(config['inherited'], ['maxretry', 'findtime', 'bantime'])
        self.assertEqual(config['defaults']['findtime'], 5400)
        self.assertEqual(config['sshd']['port'], '22')
        config['defaults'].update(maxretry=4, bantime=86400)
        self.assertIn('启动后', f2b.save_config(config))
        self.run.assert_called_once_with(*TEST, timeout=10)
        self.assertNotIn('[sshd]', self.target.read_text())
        config = f2b.read_config()
        self.assertEqual(config['sshd']['maxretry'], 4)
        self.assertEqual(config['sshd']['bantime'], 86400)
        config['sshd'].update(enabled=False)
        f2b.save_config(config)
        self.assertFalse(f2b.read_config()['sshd']['enabled'])
        self.jails.assert_not_called()

    def test_equal_but_explicit_ssh_value_is_not_inherited(self):
        (self.root / 'jail.local').write_text('[sshd]\nmaxretry=5\n')
        config = f2b.read_config()
        self.assertEqual(config['inherited'], ['findtime', 'bantime'])
        config['defaults']['maxretry'] = 3
        f2b.save_config(config)
        self.assertEqual(f2b.read_config()['sshd']['maxretry'], 5)

    def test_distribution_includes_before_after_and_revision(self):
        # Debian 风格：未在表单中显示的动作可能包含非插值的百分号，不能展开。
        (self.root / 'jail.conf').write_text('[INCLUDES]\nbefore=paths-debian.conf\n' + self.MAIN +
                                             '\n[custom]\nmessage = 100% for %Y-%m-%d\n')
        (self.root / 'paths-debian.conf').write_text('[INCLUDES]\nbefore=paths-common.conf\n'
                                                     'after=paths-overrides.local\n[DEFAULT]\nssh_port=22\n')
        common = self.root / 'paths-common.conf'
        common.write_text('[DEFAULT]\nsshd_log=/var/log/auth.log\nssh_port=2222\n'
                          'datepattern=^%Y-%m-%d %H:%M:%S\n')
        (self.root / 'jail.local').write_text('[sshd]\nport=%(ssh_port)s\n')
        old = f2b.read_config()
        self.assertEqual(old['sshd']['port'], '22')
        common.write_text('[DEFAULT]\nsshd_log=/var/log/custom.log\n')
        with self.assertRaisesRegex(ValueError, '刷新'):
            f2b.save_config(old)
        (self.root / 'paths-overrides.local').write_text('[DEFAULT]\nssh_port=2022\n')
        self.assertEqual(f2b.read_config()['sshd']['port'], '2022')
        common.write_text('[INCLUDES]\nbefore=paths-debian.conf\n')
        with self.assertRaisesRegex(RuntimeError, '循环'):
            f2b.read_config()

    def test_recheck_external_changes_before_write(self):
        config = f2b.read_config()
        config['sshd']['port'] = '2222'

        def service():
            (self.dir / 'administrator.local').write_text('[sshd]\nport=2200\n')
            return (True, True)

        self.service.side_effect = service
        with self.assertRaisesRegex(ValueError, '刷新'):
            f2b.save_config(config)
        self.assertFalse(self.target.exists())
        self.run.assert_not_called()

    def test_reject_unknown_fields_commands_and_bad_shapes(self):
        config = f2b.read_config()
        for field, value in [('enabled', 1), ('port', '0'), ('port', '22\naction=wrong'), ('port', '65536'),
                             ('port', 'ssh'), ('maxretry', False), ('maxretry', 0), ('maxretry', 10001),
                             ('findtime', -1), ('bantime', '-2'), ('bantime', '1\n[sshd]'),
                             ('ignoreip', '10.0.0.0/0'), ('ignoreip', '::/0'), ('ignoreip', 'localhost'),
                             ('ignoreip', '1.2.3.4\ncmd=1'), ('ignoreip', '::1%eth0'), ('action', 'bad')]:
            bad = copy.deepcopy(config)
            bad['sshd'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                f2b.save_config(bad)
        for data in (None, [], {}, dict(config, defaults=None), dict(config, logpath='test'),
                     dict(config, sshd={'enabled': False}), dict(config, revision='old')):
            with self.assertRaises(ValueError):
                f2b.save_config(data)
        self.assertFalse(self.target.exists())
        self.run.assert_not_called()

    def test_reject_stale_revision_and_unmanaged_file(self):
        config = f2b.read_config()
        config['sshd']['findtime'] = 60
        (self.root / 'jail.local').write_text('[sshd]\nbantime=1h\n')
        with self.assertRaisesRegex(ValueError, '刷新'):
            f2b.save_config(config)
        self.target.write_text('[DEFAULT]\nmaxretry=1\n')
        with self.assertRaisesRegex(RuntimeError, '手工'):
            f2b.read_config()
        self.assertEqual(self.target.read_text(), '[DEFAULT]\nmaxretry=1\n')
        self.run.assert_not_called()

    def test_reject_higher_priority_local_override(self):
        (self.dir / 'zzz.local').write_text('[sshd]\nport=2222\n')
        config = f2b.read_config()
        config['sshd']['port'] = '2022'
        with self.assertRaisesRegex(RuntimeError, '回滚.*覆盖'):
            f2b.save_config(config)
        self.assertFalse(self.target.exists())
        self.run.assert_not_called()

    def test_failed_test_removes_new_file_and_never_reloads(self):
        self.run.side_effect = RuntimeError('test error')
        config = f2b.read_config()
        config['sshd']['maxretry'] = 3
        with self.assertRaisesRegex(RuntimeError, '回滚.*test error'):
            f2b.save_config(config)
        self.run.assert_called_once_with(*TEST, timeout=10)
        self.assertFalse(self.target.exists())

    def test_port_change_rebuilds_only_ssh_jail_and_rolls_back_bindings(self):
        config = f2b.read_config()
        config['sshd']['port'] = '2222'
        f2b.save_config(config)
        self.assertEqual([c.args for c in self.run.call_args_list], [TEST, RESTART_SSHD])
        config = f2b.read_config()
        config['sshd']['port'] = '2200'
        self.run.reset_mock()
        self.run.side_effect = ['OK', RuntimeError('restart error'), 'OK']
        with self.assertRaisesRegex(RuntimeError, '回滚.*restart error'):
            f2b.save_config(config)
        self.assertEqual([c.args for c in self.run.call_args_list], [TEST, RESTART_SSHD, RESTART_SSHD])
        self.assertEqual(f2b.read_config()['sshd']['port'], '2222')

    def test_ssh_multiport_limit_and_disabled_jail(self):
        config = f2b.read_config()
        config['sshd']['port'] = ','.join(str(p) for p in range(1, 17))
        with self.assertRaisesRegex(ValueError, '15 个'):
            f2b.save_config(config)
        self.run.assert_not_called()
        config['sshd'].update(port='2222', enabled=False)
        self.jails.return_value = []
        f2b.save_config(config)
        self.assertEqual([c.args for c in self.run.call_args_list], [TEST, RELOAD])

    def test_failed_reload_restores_previous_file_and_reloads(self):
        config = f2b.read_config()
        config['sshd']['maxretry'] = 3
        f2b.save_config(config)
        old = self.target.read_bytes()
        config = f2b.read_config()
        config['sshd']['bantime'] = -1
        self.run.reset_mock()
        self.run.side_effect = ['OK', RuntimeError('reload error'), 'OK']
        with self.assertRaisesRegex(RuntimeError, '回滚.*reload error'):
            f2b.save_config(config)
        self.assertEqual([c.args for c in self.run.call_args_list], [TEST, RELOAD, RELOAD])
        self.assertEqual(self.target.read_bytes(), old)
        self.run.side_effect = ['OK', RuntimeError('err'), RuntimeError('rollback err')]
        with self.assertRaisesRegex(RuntimeError, '无法确认.*rollback err'):
            f2b.save_config(config)
        self.assertEqual(self.target.read_bytes(), old)

    def test_reload_must_match_intended_state(self):
        config = f2b.read_config()
        config['sshd']['enabled'] = False
        with self.assertRaisesRegex(RuntimeError, '回滚.*状态'):
            f2b.save_config(config)
        self.assertFalse(self.target.exists())

    def test_shared_lock_prevents_concurrent_operations(self):
        config = f2b.read_config()
        with open(f2b._LOCK, 'a') as lock:
            f2b.fcntl.flock(lock, f2b.fcntl.LOCK_EX | f2b.fcntl.LOCK_NB)
            for fn in (f2b.read_config, lambda: f2b.save_config(config), f2b.install, f2b.uninstall,
                       lambda: f2b.manage('stop')):
                with self.assertRaisesRegex(RuntimeError, '其他操作'):
                    fn()
        self.run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
