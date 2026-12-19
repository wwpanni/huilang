"""Only temporary files and a simulated filter table; never call a host firewall."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import limit_firewall as fw


SAMPLE = b'''# custom tables above and below the standard UFW filter
*nat
:TEST - [0:0]
COMMIT
*filter
:ufw-after-input - [0:0]
-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input
COMMIT
# no final newline'''
TABLE = [
    '-A INPUT -j f2b-sshd',
    '-A INPUT -j ufw-before-input',
    '-A INPUT -j ufw-after-input',
    '-A ufw-before-input -i lo -j ACCEPT',
    '-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
    '-A ufw-before-input -j ufw-user-input',
    '-A ufw-user-input -s 192.0.2.58/32 -j DROP',
    '-A ufw-user-input -p tcp -m tcp --dport 59310 -j ACCEPT',
    '-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input',
]


class LimitFirewallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        paths = patch.multiple(fw, ROOT_UID=os.getuid(), UNIT=root/'limit.service',
                               GRANT=root/'limit-access', PAUSED=root/'.paused',
                               AFTER=root/'after.rules', LOCK=root/'lock')
        paths.start()
        self.addCleanup(paths.stop)
        unit = Path(__file__).resolve().parents[1]/'limit'/'huilang-limit.service'
        fw.UNIT.write_text(unit.read_text().replace('__PORT__', '59310'))
        fw.AFTER.write_bytes(SAMPLE)
        fw.AFTER.chmod(0o640)
        fw.UNIT.chmod(0o644)
        self.table = TABLE.copy()
        self.active = True
        self.sockets = ''
        self.fail = ''
        command = patch.object(subprocess, 'run', side_effect=self.simulate)
        self.run = command.start()
        self.addCleanup(command.stop)

    def simulate(self, args, **kwargs):
        self.assertFalse(kwargs.get('shell'))
        self.assertIn('timeout', kwargs)
        out = ''
        if args == ['ufw', 'status']:
            out = 'Status: ' + ('active' if self.active else 'inactive')
        elif args == ['ss', '-H', '-lntp']:
            out = self.sockets
        elif args == ['systemctl', 'show', '-p', 'MainPID', '--value', 'huilang-limit.service']:
            out = '307\n'
        elif args == ['iptables-save', '-t', 'filter']:
            out = '\n'.join(self.table)
        elif args[:4] == ['iptables', '-w', '5', '-C']:
            if '-A ' + ' '.join(args[4:]) not in self.table:
                return subprocess.CompletedProcess(args, 1, '', 'missing rule')
        else:
            self.assertEqual(args[:4], ['iptables-restore', '-w', '5', '--noflush'])
            test = '--test' in args
            edits = kwargs['input'].splitlines()
            self.assertEqual((edits[0], edits[-1]), ('*filter', 'COMMIT'))
            work = self.table.copy()
            for cmd in edits[1:-1]:
                self.assertIn(fw.TAG, cmd)
                op, chain, params = cmd.split(' ', 2)
                self.assertIn(chain, (fw.BEFORE, fw.LAST))
                rule = f'-A {chain} {params}'
                if op == '-D':
                    work.remove(rule)
                elif op == '-I':
                    work.insert(next(i for i, line in enumerate(work) if line.startswith('-A '+chain+' ')), rule)
                else:
                    self.assertEqual(op, '-A')
                    work.append(rule)
            if self.fail == 'test' and test:
                return subprocess.CompletedProcess(args, 1, '', 'test failed')
            if not test:
                self.table = work
                if self.fail == 'live':
                    self.fail = ''
                    raise subprocess.TimeoutExpired(args, 8)
        return subprocess.CompletedProcess(args, 0, out, '')

    def test_legacy_allow_is_guarded_but_user_rules_are_not_edited(self):
        self.assertFalse(fw.status()['enabled'])
        self.assertEqual(self.run.call_args.args[0], ['iptables-save', '-t', 'filter'])
        fw.change('enable', '192.0.2.0/24')
        self.assertEqual(fw.status(), dict(base=59310, source='192.0.2.0/24',
                                          enabled=True, active=True, warning=''))
        self.assertEqual(fw.AFTER.stat().st_mode & 0o777, 0o640)
        self.assertEqual([s for s in self.table if fw.TAG not in s], TABLE)
        before = [s for s in self.table if s.startswith('-A ufw-before-input ')]
        guards = before[:3]
        self.assertTrue(all('! -i lo' in s and '--dport 59310 ' in s and s.endswith('-j DROP') for s in guards))
        self.assertIn('! -s 192.0.2.0/24', guards[0])
        self.assertIn('--ctdir ORIGINAL ! --ctorigdstport 40000:49999', guards[1])
        self.assertIn('--ctstate INVALID,UNTRACKED', guards[2])
        self.assertIn('ESTABLISHED', before[4])
        self.assertTrue(before[5].endswith('-j ufw-user-input'))
        allow = self.table[-1]
        self.assertIn('-A ufw-after-input -s 192.0.2.0/24 -p tcp', allow)
        self.assertIn('--ctdir ORIGINAL --ctstate DNAT --ctorigdstport 40000:49999', allow)
        self.assertTrue(allow.endswith('-j ACCEPT'))
        self.assertIn(b'--dport 445', fw.AFTER.read_bytes())
        self.assertIn(b'-j ACCEPT\n# END HuiLang Limit v1\nCOMMIT\n# no final newline', fw.AFTER.read_bytes())
        fw.change('disable')
        self.assertEqual(self.table, TABLE)
        self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)

    def test_resume_does_not_filter_a_port_taken_over_by_another_service(self):
        fw.change('enable', '192.0.2.5', running=False)
        for socket in ('0.0.0.0:59310 0.0.0.0:* users:(("sshd",pid=201,fd=3))',
                       '*:59310 *:*', '127.0.0.1:59310 0.0.0.0:* users:(("other",pid=1307,fd=4))'):
            self.sockets = 'LISTEN 0 128 ' + socket
            self.assertRaisesRegex(RuntimeError, '已占用', fw.change, 'sync')
            self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)
            self.assertEqual(self.table, TABLE)
        self.sockets = 'LISTEN 0 2048 0.0.0.0:59310 0.0.0.0:* users:(("gunicorn",pid=307,fd=4))'
        fw.change('sync')
        self.assertTrue(fw.status()['active'])

    def test_reapply_and_restore_missing_live_rules(self):
        fw.change('enable', '192.0.2.5/32')
        original = fw.AFTER.read_bytes()
        for _ in range(2):
            fw.change('enable', '192.0.2.5')
            self.assertEqual(original, fw.AFTER.read_bytes())
            self.assertEqual(len(self.table), len(TABLE) + 4)
        self.table = TABLE.copy()
        self.assertFalse(fw.status()['active'])
        self.assertTrue(fw.status()['warning'])
        fw.change('enable', 'any', True)
        self.assertTrue(fw.status()['active'])
        self.assertEqual(len(self.table), len(TABLE) + 3)
        self.assertNotIn(b'192.0.2.5', fw.AFTER.read_bytes())
        self.assertEqual(fw.AFTER.read_bytes().count(fw.BEGIN.encode()), 1)

    def test_strict_address_and_confirmation(self):
        for value in ('', None, [], '0.0.0.0/0', '127.0.0.1', '2001:db8::1', '192.0.2.3/24',
                      '192.0.2.1\n-A INPUT -j ACCEPT', '1.2.3.4/255.255.255.255'):
            with self.assertRaises(ValueError):
                fw.change('enable', value, True)
        for value in (False, 'true', 1):
            with self.assertRaises(ValueError):
                fw.change('enable', 'any', value)
        self.run.assert_not_called()

    def test_ufw_inactive_remove_still_works(self):
        fw.change('enable', '192.0.2.8')
        self.active = False
        self.table = []
        fw.UNIT.unlink()
        self.assertFalse(fw.status()['active'])
        with self.assertRaisesRegex(RuntimeError, 'UFW 未启用'):
            fw.change('enable', '192.0.2.9')
        fw.change('disable')
        self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)
        self.assertEqual(fw.status()['base'], 0)
        self.assertTrue(fw.status()['warning'])

    def test_orphan_rules_after_ufw_reset_can_be_removed(self):
        fw.change('enable', '192.0.2.5')
        fw.AFTER.write_bytes(SAMPLE)
        self.assertTrue(fw.status()['enabled'])
        self.assertFalse(fw.status()['active'])
        self.assertIn('残留', fw.status()['warning'])
        fw.change('disable')
        self.assertEqual(self.table, TABLE)
        self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)

    def test_ufw_chain_conflict_or_unsafe_files_fail_before_changes(self):
        self.table.append('-A INPUT -j f2b-other')
        with self.assertRaisesRegex(RuntimeError, 'Fail2ban'):
            fw.change('enable', '192.0.2.5')
        self.table = TABLE.copy()
        self.table.remove('-A ufw-before-input -j ufw-user-input')
        with self.assertRaisesRegex(RuntimeError, '顺序异常'):
            fw.change('enable', '192.0.2.5')
        fw.UNIT.chmod(0o666)
        with self.assertRaisesRegex(RuntimeError, 'root'):
            fw.change('enable', '192.0.2.5')
        fw.UNIT.chmod(0o644)
        fw.UNIT.write_text(fw.UNIT.read_text().replace('59310', '22'))
        with self.assertRaisesRegex(RuntimeError, '共享端口'):
            fw.change('enable', '192.0.2.5')
        self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)

    def test_invalid_or_edited_block_is_not_overwritten(self):
        for data in (SAMPLE + b'\n*filter\nCOMMIT\n', b'*nat\nCOMMIT\n'):
            fw.AFTER.write_bytes(data)
            with self.assertRaisesRegex(RuntimeError, 'filter'):
                fw.change('enable', '192.0.2.5')
            self.assertEqual(fw.AFTER.read_bytes(), data)
        fw.AFTER.write_bytes(SAMPLE)
        fw.change('enable', '192.0.2.5')
        edited = fw.AFTER.read_bytes().replace(b'-j DROP', b'-j REJECT')
        fw.AFTER.write_bytes(edited)
        with self.assertRaisesRegex(RuntimeError, '托管段'):
            fw.change('disable')
        self.assertEqual(fw.AFTER.read_bytes(), edited)
        self.assertTrue(fw.status()['warning'])

    def test_preflight_and_live_timeout_roll_back(self):
        fw.change('enable', '192.0.2.5')
        previous = fw.AFTER.read_bytes()
        for phase in ('test', 'live'):
            self.fail = phase
            with self.assertRaises(RuntimeError):
                fw.change('enable', 'any', True)
            self.assertEqual(fw.AFTER.read_bytes(), previous)
            self.assertTrue(fw.status()['active'])
            self.assertEqual(fw.status()['source'], '192.0.2.5')
            self.assertEqual(fw._saved(), (59310, '192.0.2.5'))

    def test_pause_resume_revoke_and_confirmed_any_never_adopt_plain_rules(self):
        with self.assertRaisesRegex(ValueError, '确认'):
            fw.change('sync', require_grant=True)
        self.assertFalse(fw.GRANT.exists())
        fw.change('enable', 'any', True, running=False)
        self.assertEqual(fw.GRANT.stat().st_mode & 0o777, 0o600)
        self.assertEqual(fw._saved(), (59310, 'any'))
        for _ in range(2):
            self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)
            self.assertEqual(self.table, TABLE)
            self.assertFalse(fw.status()['enabled'])
            self.assertEqual(fw.status()['source'], 'any')
            fw.change('sync', require_grant=True)
            self.assertTrue(fw.status()['active'])
            self.assertEqual(len(self.table), len(TABLE) + 3)
            self.assertIn('--ctstate DNAT', self.table[-1])
            fw.change('sync', running=False)
        fw.change('disable')
        self.assertFalse(fw.GRANT.exists())
        fw.change('sync')
        self.assertEqual(self.table, TABLE)

    def test_legacy_migration_and_refusal_of_stale_or_untrusted_grants(self):
        fw.AFTER.write_bytes(fw._insert(SAMPLE, (59310, '192.0.2.1')))
        fw.change('sync', running=False)
        self.assertEqual(fw._saved(), (59310, '192.0.2.1'))
        self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)
        fw.GRANT.chmod(0o666)
        self.assertRaisesRegex(RuntimeError, 'root', fw.change, 'sync')
        fw.GRANT.chmod(0o600)
        fw.UNIT.write_text(fw.UNIT.read_text().replace('59310', '57414'))
        self.assertRaisesRegex(RuntimeError, '授权不一致', fw.change, 'sync')
        self.assertRaisesRegex(ValueError, '变化', fw.change, 'enable', 'any', True, expected_base=59310)
        self.assertEqual(self.table, TABLE)
        fw.change('enable', '192.0.2.5', expected_base=57414)
        self.assertEqual(fw._saved(), (57414, '192.0.2.5'))
        self.assertIn('--dport 57414', self.table[-1])

    def test_boot_replaces_stale_snapshot_only_with_current_approval(self):
        import node_firewall
        fw.change('enable', 'any', True)
        stale = self.table.copy()
        fw.change('enable', '192.0.2.9')
        self.table = stale.copy()
        fw.AFTER.write_bytes(SAMPLE)
        with patch.object(node_firewall, '_LOCK', fw.GRANT.with_name('node.lock')), \
                patch.object(node_firewall, 'state', return_value=('active', [])):
            fw.restore()
            self.assertTrue(fw.status()['active'])
            self.assertIn('-s 192.0.2.9 ', self.table[-1])
            fw.change('disable')
            self.table = stale
            fw.restore()
            self.assertEqual(self.table, TABLE)
            self.assertIsNone(fw._saved())

    def test_boot_paused_and_ufw_inactive_do_not_enable_or_open(self):
        import node_firewall
        self.active = False
        fw.change('enable', '192.0.2.7', ufw_active=False)
        self.assertFalse(fw.status()['active'])
        self.assertTrue(fw.status()['enabled'])
        self.assertEqual(self.table, TABLE)
        with patch.object(node_firewall, '_LOCK', fw.GRANT.with_name('node.lock')), \
                patch.object(node_firewall, 'state', return_value=('inactive', [])):
            fw.restore()
            self.assertFalse(self.active)
            fw.PAUSED.touch()
            run = fw._run
            for state in ('active', 'inactive'):
                with patch.object(fw, '_run', side_effect=lambda cmd,*args: state if cmd[0]=='systemctl' else run(cmd,*args)):
                    if state == 'active':
                        self.assertRaisesRegex(RuntimeError, '未确认租户', fw.restore)
                    else:
                        fw.restore()
        self.assertEqual(fw.AFTER.read_bytes(), SAMPLE)
        self.assertEqual(fw._saved(), (59310, '192.0.2.7'))
        self.assertEqual(self.table, TABLE)

    def test_authorization_write_failure_restores_previous_policy(self):
        fw.change('enable', '192.0.2.8')
        with patch.object(fw, '_save', side_effect=OSError('disk full')):
            self.assertRaisesRegex(OSError, 'disk full', fw.change, 'enable', 'any', True)
        self.assertTrue(fw.status()['active'])
        self.assertEqual(fw.status()['source'], '192.0.2.8')


if __name__ == '__main__':
    unittest.main()
