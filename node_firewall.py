"""HuiLang node UFW rules. Only the main app and isolated helper call UFW."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


_LABELS = {'vless': 'VLESS-REALITY', 'hy2': 'Hysteria2'}
_TRANSPORT = {'vless': 'tcp', 'hy2': 'udp'}
TENANT_PORTS = {'vless': (21000, 21999), 'hy2': (30000, 30999)}
_LOCK = '/run/huilang-node-ufw.lock'


def _text(value, size):
    # Keep each label on one line; exclude quotes, controls and markup delimiters.
    value = re.sub(r'[^\w .@+-]', ' ', str(value or ''))
    return ' '.join(value.split())[:size].strip() or '未命名'


def add_node(desired, kind, node, *, tenant=False):
    if kind not in _TRANSPORT:
        raise ValueError('无效的节点协议')
    port = int(node['port'])
    name = node.get('ui_remark') or node.get('remark') or node.get('name') or str(port)
    creator = node.get('ui_creator')
    # Never widen the ACL of an existing installation on upgrade. Legacy records
    # have no creator, and may have intentionally restricted or missing rules.
    comment = None
    if creator:
        comment = 'HL %s %s · %s:%s' % (_LABELS[kind], _text(name, 16),
                                       '租户' if tenant else '管理员', _text(creator, 18))
    desired[port, _TRANSPORT[kind]] = comment


def _save(path, tracked):
    rows = [[p, proto, comment] for (p, proto), comment in sorted(tracked.items())]
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False, encoding='utf-8') as tmp:
        json.dump(rows, tmp, ensure_ascii=False)
    os.replace(tmp.name, path)


def _tracked(path):
    tracked = {}
    if path.exists():
        for port, proto, *extra in json.loads(path.read_text(encoding='utf-8')):
            tracked[int(port), proto] = extra[0] if extra else None
    return tracked


def retire_forwards(path):
    """Upgrade under lock: never create rules or reconcile unrelated nodes."""
    tracked = _tracked(path)
    for key, comment in list(tracked.items()):
        if comment and comment.startswith('HL 端口转发 ') and ' · 管理员:' in comment:
            change('delete', *key, comment)
            del tracked[key]
            _save(path, tracked)


def reconcile(path, desired, apply):
    """Persist each confirmed change, so a failed second rule can be rolled back."""
    path = Path(path)
    tracked = _tracked(path)
    for key, comment in list(tracked.items()):
        if desired.get(key) == comment and key in desired:
            continue
        # Older releases opened both protocols for VLESS. Neither the old
        # two-column tracker nor an unlabelled UFW rule proves ownership.
        if comment:
            apply('delete', *key, comment)
        del tracked[key]
        _save(path, tracked)
    problems = []
    for key, comment in desired.items():
        if comment and key not in tracked:
            try:
                apply('allow', *key, comment)
            except RuleConflict as exc:
                # A pre-existing ACL on one admin node must not prevent future
                # independent nodes from being installed. Never adopt that ACL.
                problems.append(str(exc))
                continue
            tracked[key] = comment
            _save(path, tracked)
    if problems:
        raise RuleConflict('；'.join(problems[:3]))


@contextlib.contextmanager
def lock():
    # Serialize the two root processes, including numbered rule edits in the UI.
    fd = os.open(_LOCK, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _ufw(*args):
    result = subprocess.run(['ufw', *args], capture_output=True, text=True, timeout=12,
                            env=dict(os.environ, LC_ALL='C.UTF-8'))
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or 'UFW 命令失败').strip()[:200])
    return result.stdout


def state():
    if not shutil.which('ufw'):
        return 'missing', []
    output = _ufw('status', 'numbered')
    if re.search(r'^Status:\s+inactive\s*$', output, re.M):
        return 'inactive', []
    if not re.search(r'^Status:\s+active\s*$', output, re.M):
        raise RuntimeError('无法确认 UFW 运行状态')
    rules = []
    for line in output.splitlines():
        m = re.match(r'^\s*\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\s+(.+?)\s*$', line)
        if not m:
            continue
        num, to, action, direction, source = m.groups()
        src, _, comment = source.partition(' #')
        rules.append({'num': int(num), 'to': to.strip(), 'action': action, 'direction': direction,
                      'from': src.strip(), 'comment': comment.strip(),
                      'identity': hashlib.sha256(line.encode()).hexdigest()})
    return 'active', rules


class RuleConflict(RuntimeError):
    pass


def covers_port(destination, port, proto):
    # UFW can list ranges, comma-separated ports, interface qualifiers, and
    # destinations such as "192.0.2.1 443/tcp". These aren't ours to edit.
    for token in destination.split(' on ', 1)[0].split():
        ports, _, transport = token.partition('/')
        if transport and transport != proto:
            continue
        for part in ports.split(','):
            lo, _, hi = part.partition(':')
            if lo.isdecimal() and (hi or lo).isdecimal() and int(lo) <= port <= int(hi or lo):
                return True
    return False


def _matches(port, proto):
    status, rules = state()
    if status != 'active':
        raise RuntimeError('UFW 未安装或未启用')
    return [r for r in rules if r['direction'] == 'IN' and covers_port(r['to'], port, proto)]


def change(action, port, proto, comment, *, tenant=False):
    """Called under lock. Never adopt, rewrite or remove unrelated manual rules."""
    if action not in ('allow', 'delete') or type(port) is not int or not 1 <= port <= 65535 or proto not in ('tcp', 'udp'):
        raise ValueError('无效的节点规则')
    if not isinstance(comment, str) or len(comment) > 60 or not re.fullmatch(r'HL [\w .@+·:-]+', comment):
        raise ValueError('无效的节点备注')
    if tenant:
        kind = next((k for k, (lo, hi) in TENANT_PORTS.items() if lo <= port <= hi), None)
        # Old tenant rules may only be withdrawn, never created again.
        legacy = action == 'delete' and 22000 <= port <= 29999 and comment.startswith('HL 端口转发 ')
        valid = kind and proto == _TRANSPORT[kind] and comment.startswith('HL ' + _LABELS[kind] + ' ')
        if not (legacy or valid) or ' · 租户:' not in comment:
            raise ValueError('租户端口、协议或备注不匹配')
    spec = '%d/%s' % (port, proto)

    def ours(r):
        return (r['to'] in (spec, spec + ' (v6)') and r['action'] == 'ALLOW'
                and r['from'] in ('Anywhere', 'Anywhere (v6)') and r['comment'] == comment)

    existing = _matches(port, proto)
    if action == 'allow':
        if existing:
            if all(ours(r) for r in existing):
                return
            raise RuleConflict('%s 已有手动规则，未覆盖原有访问范围或备注' % spec)
        _ufw('allow', spec, 'comment', comment)
        if not any(ours(r) for r in _matches(port, proto)):
            raise RuntimeError('%s 放行结果未确认' % spec)
    else:
        # Numbered deletes cannot remove a different, manually edited v6 twin.
        for rule in sorted(filter(ours, existing), key=lambda r: -r['num']):
            _ufw('--force', 'delete', str(rule['num']))
    subprocess.run(['systemctl', 'start', '--no-block', 'huilang-firewall-save.service'],
                   capture_output=True, timeout=5)
