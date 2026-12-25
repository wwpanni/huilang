"""Exercise the SSH menu with local fixtures only, never the host's installer or services."""
import fcntl
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import call, patch

import panel_auth as auth
import panel_cli as cli
import panel_update as update

if __package__:
    from .test_tenant_access import ORIGIN, ROOT, load_panel
else:
    from test_tenant_access import ORIGIN, ROOT, load_panel


class MenuTests(unittest.TestCase):
    def mock(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.main = self.root / 'main'
        self.main.mkdir()
        self.path = self.main / 'url_prefix'
        self.path.write_text('/original\n')
        (self.main / 'VERSION').write_text('v1.1.17\n')
        (self.main / 'server_ip').write_text('203.0.113.17\n')
        self.auth = self.main / 'panel_auth.json'
        self.unit = self.root / 'huilang-main.service'
        self.unit.write_text('[Service]\nExecStart=/usr/local/bin/gunicorn -b 0.0.0.0:15432 app:app\n')
        self.tenants = self.root / 'limit/data/tenants.json'
        self.tenants.parent.mkdir(parents=True)
        self.tenants.write_text(json.dumps(dict(tenants=[dict(id='one', pass_hash='keep',
            admin_grants={'example': {'owner': 'one'}})])))
        self.mock(patch.multiple(cli, MAIN=self.main, INSTALL_LOCK=self.root / 'install.lock'))
        self.mock(patch.multiple(update, MAIN=self.main, UNITS=self.root, CURRENT='v1.1.17', _cache={}))
        self.mock(patch.object(sys.stdin, 'isatty', return_value=True))
        self.command = self.mock(patch.object(subprocess, 'run', side_effect=AssertionError('unexpected command')))
        self.execv = self.mock(patch.object(os, 'execv', side_effect=AssertionError('unexpected installer')))
        self.https = self.mock(patch.object(cli.http.client, 'HTTPSConnection'))

    def menu(self, *answers, passwords=(), args=(), code=0):
        output = io.StringIO()
        with redirect_stdout(output), patch('builtins.input', side_effect=answers), \
                patch.object(cli.getpass, 'getpass', side_effect=passwords):
            self.assertEqual(cli.main(list(args)), code)
        return output.getvalue()

    def panel(self):
        m = load_panel(ROOT / 'app.py', self.root)
        m.update(LOGIN_LOCK_PATH=str(self.main / 'login_lock.json'),
                 _panel_state=lambda msg, ok=True: dict(ok=ok, msg=msg))
        self.mock(patch.object(m['access_log'], 'record'))
        return m

    def test_menu_address_and_no_automatic_update(self):
        out = self.menu('?', '1', '0')
        for number in range(7):
            self.assertIn(f'{number}. ', out)
        self.assertIn('https://203.0.113.17:15432/original/login', out)
        self.assertFalse((self.main / 'update.lock').exists())
        self.assertFalse(self.auth.exists())
        (self.main / 'server_ip').write_text('invalid/host')
        self.assertIn('https://<服务器IP>:15432/original/login', self.menu('1', '0'))
        self.unit.write_text('ExecStart=invalid')
        self.assertIn('无法确认', self.menu('1', '0'))

    def test_cli_reset_invalidates_old_web_login_and_preserves_tenants(self):
        # A pre-menu installation has no revision in the account record.
        self.auth.write_text(json.dumps(dict(username='old', password_hash=auth.hash_password('previous'))))
        m = self.panel()
        client = m['app'].test_client()
        key = (self.main / 'secret_key').read_bytes()
        def login(user, password):
            return client.post('/original/login', base_url=ORIGIN, data=dict(username=user, password=password))
        def status():
            return client.post('/original/update/status', base_url=ORIGIN, headers={'X-HuiLang-Admin':'1'})
        self.assertEqual(login('old', 'previous').status_code, 302)
        self.assertTrue(status().json['ok'])
        password = 'private-new-password'
        out = self.menu('2', '新管理员', 'y', '0', passwords=[password, password])
        self.assertIn('账号已更新', out)
        self.assertNotIn(password, out + self.auth.read_text())
        self.assertEqual(self.auth.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.tenants.read_text())['tenants'],
                         [dict(id='one', pass_hash='keep', admin_grants={})])
        self.assertEqual((self.main / 'secret_key').read_bytes(), key)
        self.assertTrue(status().location.endswith('/original/login'))
        self.assertEqual(login('old', 'previous').status_code, 200)
        self.assertEqual(login('新管理员', password).status_code, 302)
        self.assertTrue(status().json['ok'])
        result = client.post('/original/password', base_url=ORIGIN, data=dict(old=password, username='renamed'))
        self.assertTrue(result.json['ok'])
        self.assertEqual(auth.read(self.auth)[0], 'renamed')
        self.assertTrue(status().json['ok'])
        self.menu('2', 'temp', 'y', '2', 'renamed', 'y', '0', passwords=['', ''])
        self.assertEqual(status().status_code, 302)
        self.assertEqual(login('renamed', password).status_code, 302)

    def test_account_validation_cancel_and_stale_prompt(self):
        out = self.menu('2', 'bad name', '2', 'alice', '2', 'alice', '2', 'alice', 'n', '0',
                        passwords=['short', 'longvalue', 'mismatch', 'longvalue', 'longvalue'])
        self.assertIn('两次密码不一致', out)
        self.assertIn('新密码至少 8 位', out)
        self.assertFalse(self.auth.exists())
        self.menu('2', 'alice', 'y', '0', passwords=['longvalue'] * 2)
        initial = auth.read(self.auth)
        self.menu('2', '', 'y', '0', passwords=['another-value'] * 2)
        with self.assertRaisesRegex(RuntimeError, '账号已变化'):
            auth.change(self.auth, initial, 'stale', '')
        user, stored, _ = auth.read(self.auth)
        self.assertEqual(user, 'alice')
        self.assertTrue(auth.verify_password('another-value', stored))
        self.assertFalse(auth.verify_password('longvalue', stored))

    def test_path_switch_only_restarts_main_and_checks_local_https(self):
        (self.main / 'tls.crt').write_text('-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n')
        conn = self.https.return_value
        conn.sock.getpeercert.return_value = b'wrong certificate'
        self.assertFalse(cli.login_ready(15432, '/demo'))
        conn.request.assert_not_called()
        conn.sock.getpeercert.return_value = b'abc'
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.read.return_value = b'<title>HuiLang</title>'
        self.command.side_effect = None
        out = self.menu('3', 'new-Panel_1.0/', 'yes', '1', '0')
        self.assertIn('https://203.0.113.17:15432/new-Panel_1.0/login', out)
        self.assertEqual(self.path.read_text(), '/new-Panel_1.0\n')
        self.command.assert_called_once_with(['systemctl', 'restart', 'huilang-main.service'], timeout=60, check=True)
        self.assertEqual(self.https.call_args.args, ('127.0.0.1', 15432))
        conn.request.assert_called_once_with('GET', '/new-Panel_1.0/login')
        client = self.panel()['app'].test_client()
        self.assertEqual(client.get('/original/login').status_code, 404)
        login = client.get('/new-Panel_1.0/login')
        self.assertEqual(login.status_code, 200)
        conn.getresponse.return_value.read.return_value = login.data[:4096]
        self.assertTrue(cli.login_ready(15432, '/new-Panel_1.0'))
        self.assertIn('管理员登录', login.get_data(as_text=True))
        self.assertIn(b'autocomplete="current-password"', login.data)
        self.assertNotIn(b'X-HuiLang-Admin', login.data)

    def test_path_validation_cancel_and_rollback(self):
        before = self.tenants.read_bytes()
        for invalid in ('.', '..', 'a/b', 'x?y', 'a'*65, 'sub', '/static/', '//demo'):
            self.assertIn('操作失败', self.menu('3', invalid, '0'))
        self.menu('3', '', '3', '/test', 'n', '0')
        self.assertEqual(self.path.read_bytes(), b'/original\n')
        with patch.object(cli, 'restart_panel', side_effect=[RuntimeError('not ready'), None]) as restart:
            self.assertIn('已恢复原入口', self.menu('3', '/changed', 'y', '0'))
            self.assertEqual(restart.call_args_list, [call(15432, '/changed'), call(15432, '/original')])
        self.assertEqual(self.path.read_bytes(), b'/original\n')
        self.assertEqual(self.tenants.read_bytes(), before)

    def test_busy_installer_or_update_blocks_edits(self):
        with cli.INSTALL_LOCK.open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn('正在进行', self.menu('3', 'test', 'y', '0'))
        with patch.object(update, 'status', return_value={'job': {'status': 'running'}}):
            self.assertIn('正在更新', self.menu('3', 'test', 'y', '0'))
        self.assertEqual(self.path.read_text(), '/original\n')

    def test_latest_release_requires_confirmation_and_queues_only_once(self):
        release = dict(latest='v1.1.18', revision='reviewed', notes='更新说明\x1b', digest='1'*64)
        with patch.object(update, '_release', return_value=release):
            out = self.menu('4', '', '0')
            self.assertIn('v1.1.18', out)
            self.assertNotIn('\x1b', out)
            self.assertEqual(update.status()['job']['status'], 'idle')
            self.command.side_effect = None
            self.assertIn('后台更新已提交', self.menu('y', args=['update']))
            self.assertIn('已有更新任务', self.menu('4', '0'))
            self.assertEqual(update.status()['job']['target'], 'v1.1.18')
        self.command.assert_called_once_with(['systemctl', 'start', '--no-block', 'huilang-update.service'],
                                             check=True, capture_output=True, timeout=5)

    def test_clear_firewall_blacklist_confirms_and_removes_deny_rules(self):
        rules = [
            {'num': 1, 'action': 'ALLOW', 'direction': 'IN',
             'from': 'Anywhere', 'to': '443/tcp'},
            {'num': 2, 'action': 'DENY', 'direction': 'IN',
             'from': '198.51.100.7', 'to': 'Anywhere'},
            {'num': 3, 'action': 'REJECT', 'direction': 'IN',
             'from': '203.0.113.9', 'to': 'Anywhere'},
            {'num': 4, 'action': 'DENY', 'direction': 'OUT',
             'from': 'Anywhere', 'to': '198.51.100.8'},
        ]
        state = [('active', rules)]
        calls = []

        def run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ['ufw', '--force']:
                state[0] = ('active', [
                    rule for rule in state[0][1] if rule['num'] != int(args[-1])
                ])
            return subprocess.CompletedProcess(args, 0, '', '')

        with patch.object(cli.node_firewall, 'lock') as lock, \
                patch.object(cli.node_firewall, 'state', side_effect=lambda: state[0]), \
                patch.object(cli.subprocess, 'run', side_effect=run):
            out = self.menu('6', 'n', '6', 'y', '0')
        self.assertIn('发现 2 条防火墙黑名单规则', out)
        self.assertIn('#2 DENY 198.51.100.7 → Anywhere', out)
        self.assertIn('已取消', out)
        self.assertIn('已清空 2 条防火墙黑名单规则', out)
        self.assertEqual(calls, [
            ['ufw', '--force', 'delete', '2'],
            ['ufw', '--force', 'delete', '3'],
            ['systemctl', 'start', '--no-block', 'huilang-firewall-save.service'],
        ])
        self.assertGreaterEqual(lock.call_count, 2)

    def test_clear_firewall_blacklist_handles_empty_and_inactive(self):
        with patch.object(cli.node_firewall, 'lock'), \
                patch.object(cli.node_firewall, 'state', return_value=('inactive', [])):
            self.assertIn('UFW 未启用', self.menu('6', '0'))
        with patch.object(cli.node_firewall, 'lock'), \
                patch.object(cli.node_firewall, 'state', return_value=('active', [
                    {'num': 1, 'action': 'ALLOW', 'direction': 'IN',
                     'from': 'Anywhere', 'to': '443/tcp'},
                ])):
            self.assertIn('当前没有防火墙黑名单规则', self.menu('6', '0'))

    def test_no_release_or_missing_package_does_not_install(self):
        release = dict(latest='v1.1.17', notes='', revision='', digest='')
        with patch.object(update, '_latest', return_value=release):
            self.assertIn('没有更新', self.menu('4', '0'))
            release['latest'] = 'v1.1.18'
            self.assertIn('缺少可校验', self.menu(args=['update'], code=1))
        self.assertEqual(update.status()['job']['status'], 'idle')

    def test_local_installer_dispatch_and_tty_required(self):
        self.execv.side_effect = SystemExit(0)
        for args, choice, action in [([], ('5',), 'uninstall'), (['uninstall'], (), 'uninstall'),
                                     (['v1.1.17'], (), 'v1.1.17')]:
            with self.assertRaises(SystemExit):
                self.menu(*choice, args=args)
            self.execv.assert_called_with('/bin/bash', ['/bin/bash', str(self.main / 'install.sh'), action])
        self.execv.reset_mock()
        with patch.object(sys.stdin, 'isatty', return_value=False):
            self.assertIn('交互式', self.menu(args=['uninstall'], code=1))
        self.assertIn('用法', self.menu(args=['uninstall', 'yes'], code=2))
        self.execv.assert_not_called()


class InstallFragments(unittest.TestCase):
    def test_uninstall_removes_command_node_stack_and_huilang_files(self):
        text = (ROOT / 'install.sh').read_text()
        start = text.index('if [ "$1" = "uninstall" ]; then\n    echo -e')
        section = text[start:text.index('\nfi\n\n# Optional version', start)]
        for needle in (
            'rm -f /usr/local/bin/huilang',
            'rm -rf /opt/huilang',
            'rm -rf /usr/local/etc/xray /etc/hysteria /usr/local/share/xray',
            'rm -f /usr/local/bin/xray /usr/local/bin/hysteria',
            'rm -f /etc/sysctl.d/99-huilang-performance.conf /etc/sysctl.d/99-huilang-ipv6.conf',
            '/etc/systemd/journald.conf.d/99-huilang-retention.conf',
            'rm -rf /var/lib/huilang-firewall /var/log/huilang',
            'rm -rf /var/lib/huilang-geo',
            'rm -rf /run/huilang-meter',
            'rm -f /run/huilang-*',
            'performance.apply_ipv6(True)',
            'performance.apply_bbr(False)',
        ):
            self.assertIn(needle, section)
        self.assertNotIn('binaries left in place', section)

    def test_uninstall_confirmation_only(self):
        # Extract only the prompt, ending before any locks, commands or removal.
        text = (ROOT / 'install.sh').read_text()
        prompt = text[text.index('if [ "$1" = uninstall ]; then'):text.index('# Serialize CLI')]
        self.assertNotRegex(prompt, r'\brm\b|systemctl|/opt/|/run/')
        args = ['bash', '-c', prompt, 'test', 'uninstall']
        self.assertNotEqual(subprocess.run(args, input=b'UNINSTALL\n', capture_output=True).returncode, 0)
        # The test runner may not provide pseudo-terminals. Simulate an interactive
        # stdin only for the isolated prompt, after checking real piped input above.
        self.assertEqual(prompt.count('[ ! -t 0 ]'), 1)
        args[2] = prompt.replace('[ ! -t 0 ]', 'false')
        for answer, expected in [(b'\n', 1), (b'y\n', 1), (b'UNINSTALL\n', 0)]:
            proc = subprocess.run(args, input=answer, capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, expected)

    def test_fresh_install_and_upgrade_keep_the_same_account(self):
        deploy = (ROOT / 'deploy.sh').read_text()
        self.assertIn('install -m 0755 "$SCRIPT_DIR/lib/panel_cli.py" /usr/local/bin/huilang', deploy)
        self.assertIn('"$SCRIPT_DIR/lib/panel_auth.py" "$SCRIPT_DIR/install.sh" "$DEST/"', deploy)
        seed = deploy.split('python3 -I -B - "$DEST" <<\'PYEOF\'\n', 1)[1].split('\nPYEOF', 1)[0]
        self.assertNotIn('/opt/', seed)
        with tempfile.TemporaryDirectory() as directory:
            shutil.copy(ROOT / 'lib' / 'panel_auth.py', directory)
            path = Path(directory) / 'panel_auth.json'
            for fresh, user in [('1', 'first'), ('0', 'replacement')]:
                subprocess.run([sys.executable, '-I', '-B', '-c', seed, directory], check=True, capture_output=True,
                               env=dict(os.environ, FRESH=fresh, PANEL_USER=user, PANEL_PASS=user + '-password'))
                account = auth.read(path)
                self.assertEqual(account[0], 'first')
                self.assertTrue(auth.verify_password('first-password', account[1]))
                if fresh == '1':
                    original = path.read_bytes()
                self.assertEqual(path.read_bytes(), original)
