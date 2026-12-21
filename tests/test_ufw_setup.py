"""Exercise installer and panel UFW activation with temporary files and no host commands."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cert_admin
import ufw_setup as setup


# UFW 0.36.2 writes these on the first rule change, even while inactive.
LOW_LOG = ('-I ufw-logging-deny -m conntrack --ctstate INVALID -j RETURN '
           '-m limit --limit 3/min --limit-burst 10')
AUDIT_LOG = '-I ufw-before-logging-input -j LOG --log-prefix "[UFW AUDIT] "'
RATE = ' -m limit --limit 3/min --limit-burst 10'


class FirewallSetup(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stock = root / 'stock'
        stock.mkdir()
        stack.enter_context(patch.multiple(setup, UFW=root, STOCK=stock, DEFAULTS=root / 'defaults',
                                           PAUSED=root / '.paused', NOTICE=root / 'warning'))
        stack.enter_context(patch.multiple(setup.limit, ROOT_UID=os.getuid(), AFTER=root / 'after.rules',
                                           GRANT=root / 'limit-access', UNIT=root / 'limit.service',
                                           LOCK=root / 'limit.lock', PAUSED=setup.PAUSED))
        stack.enter_context(patch.object(setup.fw, '_LOCK', root / 'lock'))
        stack.enter_context(patch.dict(os.environ, SSH_CONNECTION='198.51.100.11 59999 192.0.2.1 2222'))
        stack.enter_context(patch('shutil.which', return_value='/usr/sbin/ufw'))
        stack.enter_context(patch('subprocess.run', side_effect=self.command))
        stack.enter_context(patch.object(cert_admin, 'MAIN', root))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.units = {'ssh.service': 'MainPID=123'}
        self.listeners = ('LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=123,fd=3))\n'
                          'LISTEN 0 128 [::]:2222 [::]:* users:(("sshd",pid=123,fd=4))\n'
                          'LISTEN 0 8 127.0.0.1:2225 0.0.0.0:* users:(("sshd",pid=123,fd=5))\n'
                          'LISTEN 0 8 *:40999 *:* users:(("sshd",pid=987,fd=3))\n'
                          'LISTEN 0 8 *:22 *:* users:(("other",pid=222,fd=4))\n')
        self.active = False
        self.actions = []
        self.rules = set()
        self.comments = {}
        self.targets = {}
        self.checked = []
        self.failure = ''
        for file in ('before.rules', 'before6.rules', 'after.rules', 'after6.rules'):
            for directory in (root, stock):
                (directory / file).write_text('*filter\n:ufw-after-input - [0:0]\nCOMMIT\n')
        setup.limit.AFTER.chmod(0o640)
        setup.DEFAULTS.write_text('IPV6=yes\nMANAGE_BUILTINS=no\nDEFAULT_INPUT_POLICY="DROP"\n'
                                  'DEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        (root / 'ufw.conf').write_text('ENABLED=no\n')
        self.persist()

    def persist(self):
        for family, suffix in [(4, ''), (6, '6')]:
            chain = 'ufw' + suffix + '-user-input'
            text = f'*filter\n:{chain} - [0:0]\n### RULES ###\n'
            for port, version in sorted(self.rules):
                if version == family:
                    any_ip = setup.ANY[family]
                    text += (f'### tuple ### allow tcp {port} {any_ip} any {any_ip} in\n'
                             f'-A {chain} -p tcp --dport {port} -j ACCEPT\n')
            if self.rules:
                text += ('\n### END RULES ###\n\n### LOGGING ###\n' + LOW_LOG.replace('ufw-', f'ufw{suffix}-') +
                         '\n### END LOGGING ###\n')
            (setup.UFW / f'user{suffix}.rules').write_text(text + 'COMMIT\n')

    def command(self, argv, **kwargs):
        exe, *args = argv
        out = ''
        if exe == 'systemctl':
            self.assertEqual(args[0], 'show')
            if args[-1] not in self.units:
                raise subprocess.CalledProcessError(4, argv, output='LoadState=not-found\n')
            out = 'LoadState=loaded\nActiveState=active\n' + self.units[args[-1]] + '\n'
        elif exe == 'ss':
            self.assertEqual(args, ['-H', '-lntp'])
            out = self.listeners
        elif exe == 'iptables-save':
            self.assertEqual(args, ['-t', 'filter'])
            out = '*filter\nCOMMIT\n'
        elif exe in ('iptables', 'ip6tables'):
            self.assertEqual(args[2], '-C')
            key = int(args[args.index('--dport') + 1]), 4 if exe == 'iptables' else 6
            self.assertIn(key, self.rules)
            self.assertEqual('dapp_OpenSSH' in args, self.targets.get(key) == 'OpenSSH')
            self.checked.append(key)
            if self.failure == 'kernel':
                raise subprocess.CalledProcessError(1, argv)
        elif exe == 'ufw' and args == ['status', 'numbered']:
            out = 'Status: inactive\n'
            if self.active:
                out = 'Status: active\n'
                for n, (port, family) in enumerate(sorted(self.rules), 1):
                    suffix = ' (v6)' if family == 6 else ''
                    target = self.targets.get((port, family), f'{port}/tcp')
                    label = self.comments.get((port, family))
                    out += f'[{n:2}] {target}{suffix}   ALLOW IN    Anywhere{suffix}' + (f'   # {label}' if label else '') + '\n'
        elif exe == 'ufw':
            self.actions.append(tuple(args))
            if args == ['--force', 'enable']:
                self.active = True
                if self.failure == 'enable':
                    raise subprocess.TimeoutExpired(argv, 12)
            elif args == ['--force', 'disable']:
                self.active = False
            elif args[:2] == ['--force', 'delete'] and len(args) == 3:
                key = sorted(self.rules)[int(args[2]) - 1]
                self.rules.remove(key)
                self.comments.pop(key, None)
                self.persist()
            else:
                remove = args[:2] == ['--force', 'delete']
                if remove:
                    args = args[2:]
                port = int(args[8])
                family = {'0.0.0.0/0': 4, '::/0': 6}[args[4]]
                self.assertEqual(tuple(args[:9]), setup._allow(port, family))
                if args[9:]:
                    self.assertEqual(args[9:], ['comment', 'HuiLang Limit TCP'])
                    self.assertEqual(family, 4)
                if remove:
                    self.rules.remove((port, family))
                    self.comments.pop((port, family), None)
                elif self.failure == 'write' and port == 15432:
                    return subprocess.CompletedProcess(argv, 1, '', 'failed to write')
                else:
                    self.rules.add((port, family))
                    if args[9:]:
                        self.comments[port, family] = args[10]
                self.persist()
        else:
            self.fail(f'Unexpected command: {argv}')
        return subprocess.CompletedProcess(argv, 0, out, '')

    def test_fresh_prepares_only_real_ssh_and_ipv4_panel_before_enabling(self):
        self.assertIn('自动开启', setup.configure(15432, True))
        self.assertTrue(self.active)
        self.assertEqual(self.rules, {(2222, 4), (2222, 6), (15432, 4)})
        self.assertEqual(self.actions[-1], ('--force', 'enable'))
        self.actions.clear()
        setup.configure(15432, False)
        self.assertEqual(self.actions, [])

    def test_socket_activation_with_another_systemd_socket(self):
        self.units = {'ssh.socket': 'Listen=[::]:2222 (Stream)\nListen=0.0.0.0:2323 (Stream)'}
        self.listeners = ('LISTEN 0 4096 *:2222 *:* users:(("systemd",pid=1,fd=1))\n'
                          'LISTEN 0 4096 0.0.0.0:2323 0.0.0.0:* users:(("systemd",pid=1,fd=3))\n'
                          'LISTEN 0 4096 *:4400 *:* users:(("systemd",pid=1,fd=2))\n')
        self.assertEqual(setup._ssh_listeners(), {(2222, 4), (2222, 6), (2323, 4)})

    def test_panel_port_only_from_confirmed_main_pid_and_local_socket(self):
        self.units['huilang-main.service'] = 'MainPID=531'
        self.assertRaisesRegex(RuntimeError, '主面板', setup.live_panel_port, '15432')
        self.listeners += 'LISTEN 0 2048 0.0.0.0:15432 0.0.0.0:* users:(("gunicorn",pid=532,fd=5),("gunicorn",pid=531,fd=5))\n'
        self.assertEqual(setup.live_panel_port('15432'), 15432)
        for value in (None, '14325', '2222', '40999'):
            self.assertRaisesRegex(RuntimeError, '主面板', setup.live_panel_port, value)
        self.units['huilang-main.service'] = 'MainPID=53'
        self.assertRaisesRegex(RuntimeError, '主面板', setup.live_panel_port, '15432')
        self.assertEqual(self.actions, [])

    def test_preview_is_read_only_and_apply_rechecks_before_writing(self):
        plan = setup.configure(15432, False, preview=True)
        self.assertIn('2222/tcp (IPv6)', plan)
        self.assertIn('15432/tcp (IPv4)', plan)
        self.assertNotIn('15432/tcp (IPv6)', plan)
        self.assertNotIn('40999', plan)
        self.assertRaises(ValueError, setup.configure, 15432, False, True, preview=True)
        self.assertRaises(ValueError, setup.configure, 15432, False, True, expected=plan)
        self.assertRaisesRegex(RuntimeError, '变化', setup.configure, 15433, False, expected=plan)
        self.rules.add((2222, 4))
        self.persist()
        self.assertRaisesRegex(RuntimeError, '变化', setup.configure, 15432, False, expected=plan)
        self.assertEqual(self.actions, [])
        updated = setup.configure(15432, False, preview=True)
        self.assertIn('已启用', setup.configure(15432, False, expected=updated))
        self.assertEqual(self.actions, [setup._allow(2222, 6), setup._allow(15432, 4), ('--force', 'enable')])
        self.assertRaisesRegex(RuntimeError, '已启用', setup.configure, 15432, False, preview=True)

    def test_reinstall_with_saved_openssh_and_combined_allow_checks_real_tcp(self):
        self.targets = {(2222, 4): 'OpenSSH', (2222, 6): 'OpenSSH', (15432, 4): '15432'}
        self.rules = set(self.targets)
        self.persist()
        for suffix in ('', '6'):
            path = setup.UFW / f'user{suffix}.rules'
            row = '--dport 2222 -j ACCEPT'
            path.write_text(path.read_text().replace(row, row + " -m comment --comment 'dapp_OpenSSH'"))
        plan = setup.configure(15432, False, preview=True)
        self.assertTrue(plan.endswith('：无'))
        setup.configure(15432, False, expected=plan)
        self.assertEqual(self.checked, sorted(self.rules))
        self.assertEqual(self.actions, [('--force', 'enable')])

    def test_ufw_standard_logging_levels_in_both_families_are_read_only(self):
        self.rules = {(2222, 4), (2222, 6)}
        levels = {'off': '-I ufw-user-logging-input -j RETURN', 'low': LOW_LOG,
                  'medium': AUDIT_LOG + ' -m conntrack --ctstate NEW' + RATE,
                  'high': AUDIT_LOG + RATE, 'full': AUDIT_LOG}
        for level, insert in levels.items():
            with self.subTest(level=level):
                self.persist()
                saved = {}
                for suffix in ('', '6'):
                    path = setup.UFW / f'user{suffix}.rules'
                    log = insert if level == 'low' else '\n'.join(
                        insert.replace('-input', '-' + d) for d in ('input', 'output', 'forward'))
                    saved[path] = path.read_text().replace(LOW_LOG.replace('ufw-', f'ufw{suffix}-'),
                                                           log.replace('ufw-', f'ufw{suffix}-'))
                    path.write_text(saved[path])
                plan = setup.configure(15432, False, preview=True)
                self.assertTrue(plan.endswith('：15432/tcp (IPv4)'))
                self.assertEqual(self.actions, [])
                for path, text in saved.items():
                    self.assertEqual(path.read_text(), text)

    def test_only_exact_family_specific_inserts_inside_logging_are_accepted(self):
        self.rules = {(2222, 4), (2222, 6)}
        path = setup.UFW / 'user6.rules'
        low6 = LOW_LOG.replace('ufw-', 'ufw6-')
        for custom in (LOW_LOG, low6 + ' -s 2001:db8::1', low6.replace('RETURN', 'ACCEPT'),
                       '-I ufw6-user-input -j RETURN', '-I ufw6-before-logging-input -j DROP',
                       '-R ufw6-user-logging-input 1 -j RETURN', '-D ufw6-user-logging-output -j RETURN',
                       '--insert ufw6-user-input -j ACCEPT'):
            with self.subTest(custom=custom):
                self.persist()
                text = path.read_text().replace(low6, custom)
                path.write_text(text)
                line = text.splitlines().index(custom) + 1
                with self.assertRaisesRegex(RuntimeError, rf'user6\.rules 第 {line} 行有自定义指令'):
                    setup.configure(15432, False, preview=True)
                self.assertEqual(path.read_text(), text)
        self.assertEqual(self.actions, [])

    def test_misplaced_or_ambiguous_logging_stops_installer_before_writing(self):
        self.rules = {(2222, 4)}
        path = setup.UFW / 'user.rules'
        for marker, replacement in [('### END LOGGING ###', ''), ('### LOGGING ###', '### LOGGING ###\n### LOGGING ###'),
                                    ('### END RULES ###', LOW_LOG + '\n### END RULES ###')]:
            with self.subTest(marker=marker):
                self.persist()
                text = path.read_text().replace(marker, replacement)
                path.write_text(text)
                self.assertEqual(setup.main('15432', True, False), 0)
                self.assertIn('user.rules 第', setup.NOTICE.read_text())
                self.assertEqual(path.read_text(), text)
        self.assertEqual(self.actions, [])

    def test_explicit_activation_preserves_existing_acl_and_aborts_on_kernel_error(self):
        self.rules = {(2222, 4)}
        self.persist()
        plan = setup.configure(15432, False, preview=True)
        self.failure = 'kernel'
        with self.assertRaises(subprocess.CalledProcessError):
            setup.configure(15432, False, expected=plan)
        self.assertFalse(self.active)
        self.assertEqual(self.rules, {(2222, 4)})
        self.assertNotIn(('--force', 'reset'), self.actions)

    def test_upgrade_preserves_switch_even_if_ssh_or_saved_rules_cannot_be_read(self):
        for active in (False, True):
            self.active = active
            with patch.object(setup.fw, 'state', side_effect=AssertionError('unneeded UFW command')):
                self.assertIn('保留', setup.configure(15432, False))
                self.assertEqual(setup.main('15432', False, False), 0)
            self.assertEqual(self.active, active)
            self.assertEqual(self.actions, [])
            self.assertFalse(self.rules)

    def test_fresh_ipv4_only_and_no_implicit_22(self):
        del os.environ['SSH_CONNECTION']
        self.listeners = self.listeners.splitlines()[0]
        setup.configure(15432, True)
        self.assertEqual(self.rules, {(2222, 4), (15432, 4)})

    def test_unverified_ssh_or_wrong_session_keeps_firewall_unchanged(self):
        for session in ('192.0.2.2 5000 192.0.2.3 22', 'malformed'):
            os.environ['SSH_CONNECTION'] = session
            self.assertEqual(setup.main('15432', True, False), 0)
            self.assertIn('SSH', setup.NOTICE.read_text())
        del os.environ['SSH_CONNECTION']
        self.units.clear()
        self.assertRaises(RuntimeError, setup.configure, 15432, True)
        self.assertEqual(self.actions, [])
        self.units['ssh.service'] = 'MainPID=123'
        setup.main('15432', True, False)
        self.assertFalse(setup.NOTICE.exists())

    def test_existing_firewall_upgrade_untouched_fresh_only_adds_panel(self):
        self.active = True
        self.listeners = ''
        setup.configure(15432, False)
        self.assertEqual(self.actions, [])
        setup.configure(15432, True)
        self.assertEqual(self.actions, [setup._allow(15432, 4)])

    def fresh_tenant(self):
        unit = Path(__file__).resolve().parents[1] / 'limit' / 'huilang-limit.service'
        setup.limit.UNIT.write_text(unit.read_text().replace('__PORT__', '59310'))
        setup.limit.UNIT.chmod(0o644)
        setup.PAUSED.touch()

    def test_fresh_install_adds_one_ipv4_rule_and_switch_does_not_recreate_it(self):
        setup.configure(15432, True)
        self.fresh_tenant()
        original = setup.limit.AFTER.read_bytes()
        self.actions.clear()
        self.assertIn('所有 IPv4 来源', setup.install_tenant())
        self.assertEqual(self.actions, [('allow', 'proto', 'tcp', 'from', '0.0.0.0/0', 'to', 'any',
                                         'port', '59310', 'comment', 'HuiLang Limit TCP')])
        self.assertEqual(self.checked[-1], (59310, 4))
        self.assertTrue(setup.limit.status()['public'])
        self.assertEqual(setup.limit._saved(), (59310, 'public'))
        self.actions.clear()
        self.rules.remove((59310, 4))  # Deleted by the administrator.
        self.persist()
        setup.install_tenant()
        setup.limit.change('sync', require_grant=True)
        setup.limit.change('sync', running=False)
        setup.PAUSED.unlink()
        setup.limit.restore()
        self.assertRaises(ValueError, setup.limit.change, 'enable', 'public')
        self.assertRaises(ValueError, setup.limit.change, 'enable', 'any', True)
        self.assertRaises(ValueError, setup.limit.change, 'disable')
        self.assertEqual(setup.limit.AFTER.read_bytes(), original)
        self.assertEqual(self.actions, [])

    def test_public_install_when_inactive_defers_until_explicit_activation(self):
        self.fresh_tenant()
        self.assertIn('未启用', setup.install_tenant())
        original = setup.limit.AFTER.read_bytes()
        plan = setup.configure(15432, False, preview=True)
        self.assertIn('租户端口：59310/tcp，所有 IPv4 来源', plan)
        self.assertFalse(self.active)
        self.assertEqual(self.actions, [])
        setup.configure(15432, False, expected=plan)
        self.assertEqual(self.rules, {(2222, 4), (2222, 6), (15432, 4), (59310, 4)})
        self.assertEqual(setup.limit.AFTER.read_bytes(), original)
        self.assertEqual(self.comments, {(59310, 4): 'HuiLang Limit TCP'})
        setup.limit.remove()
        self.assertEqual(self.rules, {(2222, 4), (2222, 6), (15432, 4)})

    def test_public_install_respects_manual_rules_and_restricted_grants(self):
        self.fresh_tenant()
        self.active = True
        setup.limit._save((59310, '192.0.2.0/24'))
        setup.install_tenant()
        self.assertEqual(setup.limit._saved(), (59310, '192.0.2.0/24'))
        setup.limit._save(None)
        self.rules = {(59310, 4)}
        self.comments[59310, 4] = 'user rule'
        self.persist()
        setup.install_tenant()
        setup.limit.remove()
        self.assertEqual(self.rules, {(59310, 4)})
        self.assertEqual(self.actions, [])

    def test_public_install_rejects_acl_conflict_and_rolls_back_failed_verification(self):
        self.fresh_tenant()
        self.active = True
        path = setup.UFW / 'user.rules'
        restriction = '-A ufw-user-input -s 192.0.2.7 -p tcp --dport 59310 -j ACCEPT'
        path.write_text(path.read_text().replace('COMMIT', restriction + '\nCOMMIT'))
        self.assertRaisesRegex(RuntimeError, '来源限制', setup.install_tenant)
        self.assertEqual(self.actions, [])
        self.assertIn(restriction, path.read_text())
        self.persist()
        setup.limit._save(None)
        self.failure = 'kernel'
        self.assertRaises(subprocess.CalledProcessError, setup.install_tenant)
        self.assertTrue(self.active)
        self.assertFalse(self.rules)
        self.assertEqual(self.actions[1], ('--force', 'delete', *self.actions[0]))

    def test_restrictions_and_ranges_are_never_replaced_by_a_broad_allow(self):
        for suffix, rule in [('', '-p tcp --dport 2222 -s 192.0.2.1 -j ACCEPT'),
                             ('6', '-p tcp -m multiport --dports 20,2200:2250 -j DROP'),
                             ('', '-p tcp --dport 15432 -j REJECT'), ('', '-s 192.0.2.0/24 -j DROP')]:
            self.persist()
            file = setup.UFW / f'user{suffix}.rules'
            file.write_text(file.read_text().replace('COMMIT', f'-A ufw{suffix}-user-input {rule}\nCOMMIT'))
            with self.assertRaisesRegex(RuntimeError, '来源限制'):
                setup.configure(15432, False, preview=True)
        self.active = True
        self.assertRaises(RuntimeError, setup.configure, 15432, True)
        self.assertEqual(self.actions, [])

    def test_custom_filters_or_other_firewall_owners_prevent_activation(self):
        for other in ('firewalld.service', 'nftables.service'):
            self.units[other] = ''
            self.assertRaisesRegex(RuntimeError, other.split('.')[0], setup.configure, 15432, False, preview=True)
            del self.units[other]
        (setup.UFW / 'before.rules').write_text('custom')
        self.assertRaisesRegex(RuntimeError, 'before.rules', setup.configure, 15432, False, preview=True)
        self.assertEqual(self.actions, [])

    def test_preserves_tenant_source_policy_and_never_opens_shared_port(self):
        setup.limit.UNIT.write_text('ExecStart=/usr/local/bin/gunicorn --chdir /opt/huilang/limit '
                                    '-w 1 -b 0.0.0.0:55555 app:app\n')
        setup.limit.UNIT.chmod(0o644)
        self.assertRaisesRegex(RuntimeError, '租户', setup.configure, 15432, False, preview=True)
        self.assertEqual(self.actions, [])
        file = setup.limit.AFTER
        managed = setup.limit._insert(file.read_bytes(), (55555, '192.0.2.0/24'))
        file.write_bytes(managed)
        with patch.object(setup.limit, 'status', return_value={'active': True}) as status:
            plan = setup.configure(15432, False, preview=True)
            setup.configure(15432, False, expected=plan)
            status.assert_called_once()
        self.assertEqual(file.read_bytes(), managed)
        self.assertNotIn((55555, 4), self.rules)

    def test_saved_grant_is_staged_before_activation_and_rolled_back_on_failure(self):
        setup.limit.UNIT.write_text('ExecStart=/usr/local/bin/gunicorn --chdir /opt/huilang/limit '
                                    '-w 1 -b 0.0.0.0:57414 app:app\n')
        setup.limit.UNIT.chmod(0o644)
        original = setup.limit.AFTER.read_bytes()
        grant = (57414, '192.0.2.0/24')
        setup.limit._save(grant)
        plan = setup.configure(15432, False, preview=True)
        self.assertIn('仅租户入口转发：57414/tcp，允许 192.0.2.0/24', plan)
        self.assertEqual(setup.limit.AFTER.read_bytes(), original)
        setup.limit._save((57414, 'any'))
        self.assertRaisesRegex(RuntimeError, '变化', setup.configure, 15432, False, expected=plan)
        self.assertEqual(self.actions, [])
        setup.limit._save(grant)
        execute = setup.fw._ufw

        def check_stage(*args):
            if args == ('--force', 'enable'):
                self.assertEqual(setup.limit._parse(setup.limit.AFTER.read_bytes()), (original, grant))
            return execute(*args)

        with patch.object(setup.fw, '_ufw', side_effect=check_stage), \
                patch.object(setup.limit, 'status', return_value={'active': False}) as status:
            self.assertRaisesRegex(RuntimeError, '未确认租户', setup.configure, 15432, False, expected=plan)
            self.assertFalse(self.active)
            self.assertFalse(self.rules)
            self.assertEqual(setup.limit.AFTER.read_bytes(), original)
            self.assertEqual(setup.limit._saved(), grant)
            status.return_value = {'active': True}
            setup.configure(15432, False, expected=plan)
        self.assertTrue(self.active)
        self.assertEqual(setup.limit._parse(setup.limit.AFTER.read_bytes()), (original, grant))
        self.assertNotIn((57414, 4), self.rules)

    def test_paused_tenant_allows_explicit_activation_without_shared_access(self):
        setup.limit.UNIT.touch()
        setup.PAUSED.touch()
        plan = setup.configure(15432, False, preview=True)
        setup.configure(15432, False, expected=plan)
        self.assertTrue(self.active)
        self.assertEqual(self.rules, {(2222, 4), (2222, 6), (15432, 4)})

    def test_manual_activation_preserves_active_ip_renewal_only_if_validation_is_safe(self):
        self.units['huilang-cert-renew.timer'] = 'UnitFileState=enabled'
        with patch.object(cert_admin, '_certificate', return_value={'type': 'letsencrypt', 'installed': True}), \
                patch.object(cert_admin, '_port80', side_effect=['busy', 'free', 'free']):
            self.assertRaisesRegex(RuntimeError, '续期', setup.configure, 15432, False, preview=True)
            self.assertEqual(self.actions, [])
            plan = setup.configure(15432, False, preview=True)
            setup.configure(15432, False, expected=plan)
        self.assertIn((80, 4), self.rules)
        self.assertNotIn((80, 6), self.rules)

    def test_write_timeout_and_kernel_failures_roll_back_only_new_rules(self):
        self.rules = {(2222, 4), (8080, 4)}
        self.persist()
        for self.failure in ('write', 'enable', 'kernel'):
            self.actions.clear()
            with self.assertRaises((RuntimeError, subprocess.SubprocessError)):
                setup.configure(15432, True)
            self.assertFalse(self.active)
            self.assertEqual(self.rules, {(2222, 4), (8080, 4)})
            self.assertEqual(('--force', 'disable') in self.actions, self.failure != 'write')
            self.assertNotIn(('--force', 'reset'), self.actions)

    def test_deployment_runs_safe_setup_for_both_install_paths(self):
        root = Path(__file__).resolve().parents[1]
        deploy = (root / 'deploy.sh').read_text()
        self.assertIn('python3 -I -B "$SCRIPT_DIR/lib/ufw_setup.py" "$PANEL_PORT" "$FRESH" "$RESET_FW"', deploy)
        self.assertIn('"$SCRIPT_DIR/lib/node_firewall.py" "$SCRIPT_DIR/lib/ufw_setup.py"', deploy)
        self.assertNotIn('ufw --force enable', deploy)
        self.assertIn('Incomplete release: ufw_setup.py', (root / 'install.sh').read_text())
