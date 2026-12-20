"""Offline nft command simulation: no root, network, or host state required."""

import json
import subprocess
import unittest
from unittest.mock import patch

import nft_meter


TCP, UDP = ('tcp', 443), ('udp', 443)
A, B, C = 'a' * 32, 'b' * 32, 'c' * 32
GEN = '9f' * 16
READ = ['nft', '-j', '-n', '-a', 'list', 'table', 'inet', 'huilang_meter']
WRITE = ['nft', '-f', '-']


def table():
    objects = [{'metainfo': {'json_schema_version': 1, 'version': '1.0.9'}},
               {'table': dict(family='inet', name='huilang_meter', handle=27)}]
    base = dict(family='inet', table='huilang_meter')
    objects.append({'chain': dict(base, name='huilang_meter_owner_v1', handle=1)})
    for i, hook in enumerate(('input', 'output'), 2):
        objects.append({'chain': dict(base, name='hl_' + hook, handle=i, type='filter',
                                     hook=hook, prio=10, policy='accept')})
    for proto, owner, count in [('tcp', A, 1000), ('udp', B, 2000)]:
        for hook, interface, field, size in [('input', 'iifname', 'dport', count),
                                              ('output', 'oifname', 'sport', count + 10)]:
            expr = [{'match': {'op': '!=', 'left': {'meta': {'key': interface}}, 'right': 'lo'}},
                    {'match': {'op': '==', 'left': {'payload': {'protocol': proto, 'field': field}},
                               'right': 443}},
                    {'counter': {'packets': 9, 'bytes': size}}]
            objects.append({'rule': dict(base, chain='hl_' + hook, handle=len(objects), expr=expr,
                                         comment='huilang:v1:' + owner + ':' + GEN)})
    return objects


def reply(rows=None, error=''):
    output = json.dumps({'nftables': rows}) if rows is not None else ''
    return subprocess.CompletedProcess([], int(bool(error)), output, error)


ABSENT = reply(error='Error: No such file or directory\nlist table inet huilang_meter\n                ^^^^^^^^^^^^^^\n')


class MeterTests(unittest.TestCase):
    def setUp(self):
        mock = patch('nft_meter.subprocess.run')
        self.command = mock.start()
        self.addCleanup(mock.stop)

    def batch(self):
        self.assertEqual([call.args[0] for call in self.command.call_args_list], [READ, WRITE])
        self.assertEqual(self.command.call_args_list[0].kwargs['env']['LC_ALL'], 'C')
        return self.command.call_args.kwargs['input'].splitlines()

    def test_initial_creation_is_single_count_only_transaction(self):
        self.command.side_effect = [ABSENT, reply()]
        with patch('nft_meter.secrets.token_hex', side_effect=[GEN, C]) as token:
            self.assertEqual(nft_meter.snapshot({TCP: A, UDP: B}),
                             {TCP: (A, GEN, 0, 0), UDP: (B, C, 0, 0)})
            self.assertEqual(token.call_count, 2)
            token.assert_called_with(16)
        commands = self.batch()
        self.assertEqual(commands[:4], [
            'create table inet huilang_meter',
            'create chain inet huilang_meter huilang_meter_owner_v1',
            'create chain inet huilang_meter hl_input { type filter hook input priority 10; policy accept; }',
            'create chain inet huilang_meter hl_output { type filter hook output priority 10; policy accept; }'])
        self.assertEqual(len(commands), 8)
        for start, proto, owner, generation in [(4, 'tcp', A, GEN), (6, 'udp', B, C)]:
            comment = f'counter comment "huilang:v1:{owner}:{generation}"'
            self.assertEqual(commands[start], f'add rule inet huilang_meter hl_input iifname != "lo" '
                                              f'{proto} dport 443 {comment}')
            self.assertEqual(commands[start + 1], f'add rule inet huilang_meter hl_output oifname != "lo" '
                                                  f'{proto} sport 443 {comment}')

    def test_restarted_collector_needs_one_read_and_no_state_file(self):
        self.command.return_value = reply(table())
        expected = {TCP: (A, GEN, 1000, 1010), UDP: (B, GEN, 2000, 2010)}
        with patch('nft_meter.secrets.token_hex', side_effect=AssertionError):
            self.assertEqual(nft_meter.snapshot({UDP: B, TCP: A}), expected)
            self.assertEqual(nft_meter.read_only(), expected)
        self.assertEqual([c.args[0] for c in self.command.call_args_list], [READ, READ])

    def test_replace_owner_and_add_port_preserves_unchanged_protocol(self):
        self.command.side_effect = [reply(table()), reply()]
        with patch('nft_meter.secrets.token_hex', side_effect=[A, B]):
            new = nft_meter.snapshot({TCP: C, UDP: B, ('tcp', 65535): A})
        self.assertEqual(new, {TCP: (C, A, 0, 0), UDP: (B, GEN, 2000, 2010),
                               ('tcp', 65535): (A, B, 0, 0)})
        commands = self.batch()
        self.assertEqual(len(commands), 6)
        self.assertEqual(commands[:2], ['delete rule inet huilang_meter hl_input handle 5',
                                        'delete rule inet huilang_meter hl_output handle 6'])
        self.assertNotIn('udp', ' '.join(commands))
        self.assertTrue(all(c.startswith('add rule inet huilang_meter ') for c in commands[2:]))

    def test_owner_removal_only_deletes_two_affected_rules(self):
        self.command.side_effect = [reply(table()), reply()]
        self.assertEqual(nft_meter.snapshot({TCP: A}), {TCP: (A, GEN, 1000, 1010)})
        self.assertEqual(self.batch(), ['delete rule inet huilang_meter hl_input handle 7',
                                        'delete rule inet huilang_meter hl_output handle 8'])

    def test_remove_only_an_owned_table_by_handle(self):
        self.command.side_effect = [reply(table()[:5]), reply()]
        nft_meter.remove()
        self.assertEqual(self.batch(), ['delete table inet handle 27'])

    def test_no_creation_for_empty_owner_set_or_read_only(self):
        missing = reply(error='Error: Could not process rule: No such file or directory\n')
        hint = reply(error='Error: No such file or directory; did you mean table ‘other’ in family inet?\n')
        self.command.side_effect = [missing, hint, ABSENT]
        self.assertEqual(nft_meter.read_only(), {})
        self.assertEqual(nft_meter.snapshot({}), {})
        nft_meter.remove()
        self.assertEqual([call.args[0] for call in self.command.call_args_list], [READ] * 3)

    def test_unowned_incomplete_ambiguous_or_modified_table_is_never_changed(self):
        for mutate in [lambda o: o.pop(2), lambda o: o.pop(), lambda o: o.append(o[-1]),
                       lambda o: o.append({'set': {}}), lambda o: o.append({'rule': {}}),
                       lambda o: o[1]['table'].update(name='other'),
                       lambda o: o[1]['table'].update(flags=['dormant']),
                       lambda o: o[1]['table'].update(handle=True),
                       lambda o: o[2]['chain'].update(name='foreign'),
                       lambda o: o[3]['chain'].update(prio=0),
                       lambda o: o[4]['chain'].update(policy='drop'),
                       lambda o: o[5]['rule'].update(table='unmanaged'),
                       lambda o: o[5]['rule'].update(handle='5\ninvalid'),
                       lambda o: o[5]['rule'].pop('comment'),
                       lambda o: o[5]['rule'].update(comment=f'huilang:v1:{B}:{GEN}'),
                       lambda o: o[5]['rule'].update(comment=f'huilang:v1:{A}:{A}'),
                       lambda o: o[5]['rule']['expr'].append({'accept': None}),
                       lambda o: o[6]['rule']['expr'][0]['match'].update(op='=='),
                       lambda o: o[6]['rule']['expr'][1]['match'].update(right=444),
                       lambda o: o[6]['rule']['expr'][2]['counter'].update(bytes=-1)]:
            rows = table()
            mutate(rows)
            self.command.return_value = reply(rows)
            for fn in (nft_meter.read_only, nft_meter.remove, lambda: nft_meter.snapshot({TCP: A})):
                with self.subTest(line=mutate.__code__.co_firstlineno, op=fn.__name__):
                    self.command.reset_mock()
                    with self.assertRaises(RuntimeError):
                        fn()
                    self.command.assert_called_once()
                    self.assertEqual(self.command.call_args.args[0], READ)

    def test_read_failure_is_not_treated_as_missing_or_zero(self):
        for failed in (FileNotFoundError(), subprocess.TimeoutExpired('nft', 3),
                       reply(error='Operation not permitted'), reply(), reply([]),
                       reply(error='Operation not permitted\nError: No such file or directory\n'),
                       subprocess.CompletedProcess([], 0, '{bad json', '')):
            self.command.reset_mock()
            self.command.side_effect = [failed]
            with self.assertRaises(RuntimeError):
                nft_meter.snapshot({TCP: A})
            self.command.assert_called_once()

    def test_transaction_failure_never_returns_new_counters(self):
        self.command.side_effect = [reply(table()), reply(error='Error: No such file or directory')]
        with self.assertRaises(RuntimeError):
            nft_meter.snapshot({TCP: B})
        self.batch()

    def test_bad_owners_fail_before_involving_nft(self):
        for owners in (None, {TCP: 'a' * 31}, {UDP: 'B' * 32}, {TCP: A + '\n'}, {UDP: 23},
                       {('sctp', 1): A}, {('udp', True): A}, {('tcp', 0): A}, {('tcp', 65536): A},
                       {('tcp', '443'): A}, {('udp',): A}, {'tcp:443': A}):
            with self.assertRaises(RuntimeError):
                nft_meter.snapshot(owners)
        self.command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
