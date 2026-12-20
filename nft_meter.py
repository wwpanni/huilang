"""Managed, count-only nft table for local service ports (standalone, Python 3.8+).

No ruleset flush, firewall verdicts or service changes. All updates go to
one private inet table in one nft batch. The empty, unhooked marker chain
also identifies an idle table on versions without table comments. Do not
use a best-effort parser to authorize writes or deletion of an existing table.
"""

import json
import re
import secrets
import subprocess
import sys
import threading


_TABLE = 'huilang_meter'
_MARKER = 'huilang_meter_owner_v1'
_HOOKS = {'hl_input': ('input', 'iifname', 'dport'),
          'hl_output': ('output', 'oifname', 'sport')}
_ID = re.compile('[0-9a-f]{32}')
_LABEL = re.compile(r'huilang:v1:([0-9a-f]{32}):([0-9a-f]{32})')
_LOCK = threading.Lock()


def _run(batch=None):
    read = batch is None
    args = ['-j', '-n', '-a', 'list', 'table', 'inet', _TABLE] if read else ['-f', '-']
    try:
        p = subprocess.run(['nft'] + args, input=batch, text=True, capture_output=True,
                           timeout=3, env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise RuntimeError('nft 端口计数器命令不可用或超时') from exc
    if p.returncode:
        # Never infer absence from an empty response or a permissions failure.
        if read and re.match(r'Error: (?:Could not process rule: )?No such file or directory'
                             r'(?:; did you mean [^\n]+)?(?:\n|$)', p.stderr):
            return None
        raise RuntimeError('读取 nft 端口计数器失败' if read else '更新 nft 端口计数器失败')
    return p.stdout


def _check(condition):
    if not condition:
        raise RuntimeError('端口计数表不属于 HuiLang 或规则不完整，未做修改')


def _number(value, maximum=(1 << 64) - 1):
    return type(value) is int and 0 <= value <= maximum


def _key(proto, port):
    return type(proto) is str and proto in ('tcp', 'udp') and _number(port, 65535) and port > 0


def _expressions(chain, proto, port, packets, size):
    _, interface, field = _HOOKS[chain]
    return [{'match': {'op': '!=', 'left': {'meta': {'key': interface}}, 'right': 'lo'}},
            {'match': {'op': '==', 'left': {'payload': {'protocol': proto, 'field': field}},
                       'right': port}},
            {'counter': {'packets': packets, 'bytes': size}}]


def _rule(row):
    chain = row['chain']
    label = _LABEL.fullmatch(row['comment'])
    _check(chain in _HOOKS and label and set(row) == {'family', 'table', 'chain', 'expr', 'handle', 'comment'})
    expr = row['expr']
    proto = expr[1]['match']['left']['payload']['protocol']
    port = expr[1]['match']['right']
    counter = expr[2]['counter']
    packets, size = counter['packets'], counter['bytes']
    _check(_key(proto, port) and _number(packets) and _number(size))
    _check(expr == _expressions(chain, proto, port, packets, size))
    return (proto, port), label.groups(), size


def _decode(raw):
    data = json.loads(raw)
    _check(set(data) == {'nftables'} and isinstance(data['nftables'], list))
    table = None
    chains, unique = set(), set()
    pairs, handles = {}, {}
    for obj in data['nftables']:
        _check(isinstance(obj, dict) and len(obj) == 1)
        kind, row = next(iter(obj.items()))
        _check(isinstance(row, dict))
        if kind == 'metainfo':
            continue
        handle = row['handle']
        _check(row['family'] == 'inet' and _number(handle) and handle > 0)
        if kind == 'table':
            _check(table is None and row['name'] == _TABLE and set(row) == {'family', 'name', 'handle'})
            table = handle
            continue
        _check(row['table'] == _TABLE and kind in ('chain', 'rule'))
        if kind == 'chain':
            name = row['name']
            _check(name not in chains and (name == _MARKER or name in _HOOKS))
            expected = dict(family='inet', table=_TABLE, name=name, handle=handle)
            if name != _MARKER:
                expected.update(type='filter', hook=_HOOKS[name][0], prio=10, policy='accept')
            _check(row == expected)
            chains.add(name)
            continue
        key, identity, size = _rule(row)
        chain = row['chain']
        _check((chain, handle) not in unique)
        unique.add((chain, handle))
        pair = pairs.setdefault(key, {})
        _check(chain not in pair)
        pair[chain] = (identity, size)
        handles[key, chain] = handle
    _check(table is not None and chains == {_MARKER, *_HOOKS})
    rows = {}
    for key, pair in pairs.items():
        incoming, outgoing = pair['hl_input'], pair['hl_output']
        _check(incoming[0] == outgoing[0])
        rows[key] = (*incoming[0], incoming[1], outgoing[1])
    return table, rows, handles


def _read():
    output = _run()
    if output is None:
        return None, {}, {}
    try:
        return _decode(output)
    except (ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
        raise RuntimeError('nft 端口计数表格式异常，未做修改') from exc


def read_only():
    """Read the final counters before replacing a listener, without syncing."""
    with _LOCK:
        return _read()[1]


def snapshot(owners):
    """Map (protocol, port) to (owner, generation, client_up, client_down).

    Call from a single collector. Rule comments keep epochs across worker
    restarts. Unchanged rules, including counters, are never rewritten.
    """
    if not isinstance(owners, dict):
        raise RuntimeError('端口计数归属无效')
    owners = dict(owners)
    for key, owner in owners.items():
        if (type(key) is not tuple or len(key) != 2 or not _key(*key)
                or type(owner) is not str or not _ID.fullmatch(owner)):
            raise RuntimeError('端口计数归属无效')
    with _LOCK:
        table, rows, handles = _read()
        commands = []
        if table is None and owners:
            commands = ['create table inet ' + _TABLE, f'create chain inet {_TABLE} {_MARKER}']
            for name, (hook, _, _) in _HOOKS.items():
                commands.append(f'create chain inet {_TABLE} {name} '
                                f'{{ type filter hook {hook} priority 10; policy accept; }}')
        for key, record in list(rows.items()):
            if record[0] == owners.get(key):
                continue
            for chain in _HOOKS:
                commands.append(f'delete rule inet {_TABLE} {chain} handle {handles[key, chain]}')
            del rows[key]
        for key, owner in owners.items():
            if key in rows:
                continue
            generation = secrets.token_hex(16)
            proto, port = key
            for chain, (_, interface, field) in _HOOKS.items():
                commands.append(f'add rule inet {_TABLE} {chain} {interface} != "lo" '
                                f'{proto} {field} {port} counter comment "huilang:v1:{owner}:{generation}"')
            rows[key] = (owner, generation, 0, 0)
        if commands:
            _run('\n'.join(commands) + '\n')
        return rows


def remove():
    """Remove only a fully validated table, by its observed kernel handle."""
    with _LOCK:
        handle, _, _ = _read()
        if handle is not None:
            _run(f'delete table inet handle {handle}\n')


if __name__ == '__main__':
    if sys.argv[1:] != ['remove']:
        raise SystemExit('usage: nft_meter.py remove')
    try:
        remove()
    except RuntimeError as error:
        raise SystemExit(str(error))
