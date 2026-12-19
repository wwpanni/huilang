"""Plain UFW access on new installations, plus legacy tenant ingress policies."""
import contextlib
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


UNIT = Path('/etc/systemd/system/huilang-limit.service')
AFTER = Path('/etc/ufw/after.rules')
GRANT = Path('/opt/huilang/main/limit-access')
# Installer-only mode, never a source accepted by the administrator API.
PUBLIC = 'public'
PUBLIC_COMMENT = 'HuiLang Limit TCP'
PAUSED = Path('/opt/huilang/limit/.paused')
LOCK = Path('/run/huilang-limit-firewall.lock')
ROOT_UID = 0
BEGIN = '# BEGIN HuiLang Limit v1 '
END = '# END HuiLang Limit v1'
TAG = 'huilang-limit-v1:'
BEFORE, LAST = 'ufw-before-input', 'ufw-after-input'


def _root_file(path):
    # Never use the tenant-writable panel_port file to authorize firewall changes.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != ROOT_UID or info.st_mode & 0o022:
            raise RuntimeError(f'{path.name} 必须由 root 持有且不可由其他用户写入')
        return f.read(), info


def _base():
    data, _ = _root_file(UNIT)
    ports = re.findall(rb'(?m)^ExecStart=/usr/local/bin/gunicorn --chdir /opt/huilang/limit [^\n]*? -b 0\.0\.0\.0:(\d+)\s', data)
    if len(ports) != 1 or not 50000 <= int(ports[0]) <= 60000:
        raise RuntimeError('无法确认租户服务的标准共享端口（50000–60000）')
    return int(ports[0])


def _source(value):
    if value == 'any':
        return value
    try:
        if not isinstance(value, str) or not re.fullmatch(r'[0-9.]{7,15}(?:/[0-9]{1,2})?', value):
            raise ValueError
        net = ipaddress.IPv4Network(value, strict=True)
        if (not net.prefixlen or net.is_loopback or net.is_multicast or net.is_reserved
                or net.network_address.is_unspecified):
            raise ValueError
    except ValueError:
        raise ValueError('请输入有效的来源 IPv4 地址或 CIDR 网段；全部来源需单独确认') from None
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def _rules(base, source):
    # UFW restores before.rules then after.rules, then joins before-input to
    # user-input. Only DROP guards precede regular UFW checks. Even if there is
    # a legacy ALLOW for the base, external clients cannot connect directly:
    # the original port must differ from the base (50000–60000) and fall in
    # the range reserved by huilang-limit-helper. Leave loopback/replies alone.
    dest = f'-p tcp -m tcp --dport {base} -m conntrack'
    original = '--ctdir ORIGINAL'
    ports = '--ctorigdstport 40000:49999'
    mark = f'-m comment --comment {TAG}{base}:{source}:'
    drop = f'-I {BEFORE} ! -i lo'
    src = '' if source == 'any' else f'-s {source} '
    rules = [f'{drop} {dest} --ctstate INVALID,UNTRACKED {mark}state -j DROP',
             f'{drop} {dest} {original} ! {ports} {mark}port -j DROP']
    if src:
        rules.append(f'{drop} ! {src}{dest} {original} {mark}source -j DROP')
    rules.append(f'-A {LAST} {src}{dest} {original} --ctstate DNAT {ports} {mark}allow -j ACCEPT')
    return rules


def _block(base, source):
    return '\n'.join([f'{BEGIN}{base} {source}', *_rules(base, source), END, '']).encode('ascii')


def _parse(data):
    """Recognize only exact generated blocks. Never remove user-edited lines."""
    if BEGIN.encode() not in data and END.encode() not in data and TAG.encode() not in data:
        return data, None
    match = re.search(rb'(?m)^' + re.escape(BEGIN.encode()) + rb'(\d{5}) ([a-z0-9./]+)\n', data)
    if match and data.count(BEGIN.encode()) == data.count(END.encode()) == 1:
        base, source = int(match[1]), _source(match[2].decode())
        block = _block(base, source)
        if 50000 <= base <= 60000 and block in data:
            clean = data.replace(block, b'', 1)
            if TAG.encode() not in clean:
                return clean, (base, source)
    raise RuntimeError('UFW after.rules 中的租户托管段已被修改或重复，请人工核对')


def _insert(data, policy):
    if not policy:
        return data
    filters = list(re.finditer(rb'(?m)^\*filter[ \t]*\r?$', data))
    if len(filters) == 1:
        start = filters[0].end()
        end = re.compile(rb'(?m)^(?:COMMIT[ \t]*\r?$|\*)').search(data, start)
        if (end and end[0].startswith(b'COMMIT')
                and re.search(rb'(?m)^:ufw-after-input\s', data[start:end.start()])):
            return data[:end.start()] + _block(*policy) + data[end.start():]
    raise RuntimeError('无法识别 UFW after.rules 的 filter 配置，未修改')


def _write(old, new, info):
    if old == new:
        return
    with tempfile.NamedTemporaryFile(dir=AFTER.parent, delete=False) as tmp:
        path = Path(tmp.name)
        try:
            tmp.write(new)
            tmp.flush()
            os.fchown(tmp.fileno(), info.st_uid, info.st_gid)
            os.fchmod(tmp.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(tmp.fileno())
            if _root_file(AFTER)[0] != old:
                raise RuntimeError('UFW after.rules 已同时变更，请刷新后重试')
            os.replace(path, AFTER)
        finally:
            path.unlink(missing_ok=True)


def _saved():
    try:
        data, _ = _root_file(GRANT)
    except FileNotFoundError:
        return None
    match = re.fullmatch(rb'(\d{5}) ([a-z0-9./]+)\n', data)
    if not match or not 50000 <= int(match[1]) <= 60000:
        raise RuntimeError('租户来源授权记录异常，请核对 limit-access')
    value = match[2].decode('ascii')
    return int(match[1]), PUBLIC if value == PUBLIC else _source(value)


def _save(grant):
    if not grant:
        GRANT.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(dir=GRANT.parent, delete=False) as tmp:
        try:
            tmp.write(f'{grant[0]} {grant[1]}\n'.encode('ascii'))
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, GRANT)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _configuration():
    try:
        data, info = _root_file(AFTER)
    except FileNotFoundError:
        data, info = b'', None
    clean, policy = _parse(data)
    if policy and data != _insert(clean, policy):
        raise RuntimeError('租户托管段位置已变更，请人工核对')
    return data, info, clean, policy


def authorization(policy):
    # A canonical pre-v1.1.14 block is itself an explicit approval. Never
    # adopt a numbered UFW rule, an old live snapshot or tenant-owned data.
    saved = _saved()
    grant = saved or policy
    if grant and (grant[0] != _base() or (policy and grant != policy)):
        raise RuntimeError('共享端口或托管策略与授权不一致，请重新确认来源')
    return grant


def is_public(grant):
    return bool(grant and grant[1] == PUBLIC)


@contextlib.contextmanager
def stage_for_activation(policy):
    """Caller holds the UFW lock. Install guards before enable, not afterwards."""
    data, info, clean, current = _configuration()
    if policy and authorization(current) != policy:
        raise RuntimeError('租户入口授权已变化，请重试')
    if current and not policy and not _saved():
        _save(authorization(current))  # Preserve an approved legacy block while paused.
    # Public access uses an ordinary numbered ALLOW, not an after.rules block.
    updated = _insert(clean, None if is_public(policy) else policy)
    _write(data, updated, info)
    try:
        yield
    except Exception:
        _write(updated, data, info)
        raise


def _run(args, data=None):
    try:
        proc = subprocess.run(args, input=data, capture_output=True, timeout=8, text=True,
                              errors='replace', env=dict(os.environ, LC_ALL='C'))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f'{args[0]} 不可用或超时') from exc
    if proc.returncode or 'incompatible' in proc.stderr.lower():
        raise RuntimeError(f'{args[0]} 执行失败：{proc.stderr.strip()[:180]}')
    return proc.stdout


def _live(check_ufw, check_position=True):
    lines = _run(['iptables-save', '-t', 'filter']).splitlines()
    if check_ufw:
        head = [s for s in lines if s.startswith('-A INPUT ')]
        if (head.count(f'-A INPUT -j {BEFORE}') != 1 or head.count(f'-A INPUT -j {LAST}') != 1
                or f'-A {BEFORE} -j ufw-user-input' not in lines
                or head.index(f'-A INPUT -j {BEFORE}') >= head.index(f'-A INPUT -j {LAST}')):
            raise RuntimeError('UFW 入站链顺序异常，无法安全启用租户托管规则')
        pos = head.index(f'-A INPUT -j {LAST}')
        if (any(' -j ACCEPT' in s for s in head[:pos])
                or any(' -j f2b-' in s for s in head[pos:])):
            raise RuntimeError('存在顺序冲突的入站放行或 Fail2ban 规则，请先核对防火墙')
    # Only ever construct deletion commands from validated data. Never replay
    # arbitrary firewall text, flush a chain or rely on mutable rule numbers.
    owned = []
    for line in lines:
        if TAG not in line or not line.startswith((f'-A {BEFORE} ', f'-A {LAST} ')):
            continue
        match = re.search(r'--comment "?(' + TAG + r'(\d{5}):([a-z0-9./]+):[a-z]+)"? ', line)
        if match and 50000 <= int(match[2]) <= 60000:
            candidates = _rules(int(match[2]), _source(match[3]))
            rule = next((r for r in candidates if f' {match[1]} ' in r), None)
            if rule:
                _run(['iptables', '-w', '5', '-C', *rule.split()[1:]])
                owned.append(rule)
                continue
        raise RuntimeError('发现无法识别的租户运行规则，未覆盖')
    if check_ufw and check_position and owned:
        before = [s for s in lines if s.startswith(f'-A {BEFORE} ')]
        after = [s for s in lines if s.startswith(f'-A {LAST} ')]
        count = sum(TAG in s for s in before)
        if any(TAG not in s for s in before[:count]) or any(TAG in s for s in after[:-1]):
            raise RuntimeError('租户规则顺序异常，请重新应用托管策略')
    return owned


def _sync(current, desired, test=False, reapply=False):
    if not reapply and sorted(current) == sorted(desired):
        return
    deletes = ['-D' + s[2:] for s in current]
    data = '\n'.join(['*filter', *deletes, *desired, 'COMMIT', ''])
    _run(['iptables-restore', '-w', '5', '--noflush'] + (['--test'] if test else []), data)


def _require_active():
    if not re.search(r'(?m)^Status:\s+active\s*$', _run(['ufw', 'status'])):
        raise RuntimeError('UFW 未启用，租户托管策略未生效')


def check_listener(base):
    """The shared port may have been repurposed while tenants were stopped."""
    owner = None
    for row in _run(['ss', '-H', '-lntp']).splitlines():
        fields = row.split(None, 5)
        if len(fields) < 4 or fields[3].rpartition(':')[2] != str(base):
            continue
        if owner is None:
            owner = _run(['systemctl', 'show', '-p', 'MainPID', '--value', 'huilang-limit.service']).strip()
        if (not owner.isdecimal() or int(owner) <= 1 or fields[3] != f'0.0.0.0:{base}'
                or len(fields) < 6 or owner not in re.findall(r'\bpid=(\d+)', fields[5])):
            raise RuntimeError(f'共享端口 {base}/TCP 已占用，无法确认由租户服务监听，请核对端口')


def status():
    result = dict(base=0, enabled=False, active=False, source='', warning='')
    try:
        if UNIT.exists():
            result['base'] = _base()
        _, _, _, policy = _configuration()
        result['enabled'] = bool(policy)
        grant = authorization(policy)
        if is_public(grant):
            result['public'] = True
            return result
        result['source'] = grant[1] if grant else ''
        if policy:
            _require_active()
            if sorted(_live(True)) != sorted(_rules(*policy)):
                raise RuntimeError('租户运行规则与持久配置不一致，请重新应用策略')
            result['active'] = True
        elif not result['base']:
            result['warning'] = '未检测到租户服务'
        elif _live(False):
            # A static recovery snapshot may outlive a manual reset of UFW files.
            result.update(enabled=True, warning='仅检测到残留运行规则，请移除或重新应用策略')
    except (OSError, ValueError, RuntimeError) as exc:
        result['warning'] = str(exc)
    return result


def change(action, source='', confirm_all=False, *, running=True, ufw_active=True,
           expected_base=None, require_grant=False):
    """Enable/disable edit authorization; sync only consumes existing approval.

    Callers serialize against other UFW writers. Never hold the UFW lock
    while starting/stopping a systemd unit (its worker may need that lock).
    """
    if action not in ('enable', 'disable', 'sync'):
        raise ValueError('不支持的租户防火墙操作')
    if action == 'enable':
        source = _source(source)
        if source == 'any' and confirm_all is not True:
            raise ValueError('允许所有 IPv4 来源需要明确确认')
    with LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data, info, clean, previous = _configuration()
        saved = _saved()
        if is_public(saved):
            base, _ = authorization(previous)
            if action != 'sync':
                raise ValueError('租户端口使用普通 UFW 规则，请在「安全 → 防火墙」管理')
            if running:
                check_listener(base)
            # Respect subsequent administrator edits, including deleted rules.
            return f'租户端口 {base}/TCP 使用普通 UFW 规则。'
        if expected_base is not None and expected_base != _base():
            raise ValueError('共享端口已变化，请刷新后再试')
        if action == 'enable':
            if running and ufw_active:
                _require_active()
            grant = (_base(), source)
        elif action == 'sync':
            grant = authorization(previous)
            if require_grant and not grant:
                raise ValueError('请先确认租户入口的允许来源')
        else:
            grant = None
        # Staging the block while UFW is off also covers a later CLI enable.
        # A paused tenant keeps only the root-owned approval, never the block.
        target = grant if running else None
        enable = bool(target and ufw_active)
        if enable and action != 'enable':
            _require_active()
        if target and info is None:
            raise RuntimeError('找不到 UFW after.rules，请先安装并检查 UFW')
        if target:
            check_listener(target[0])
        updated = _insert(clean, target)
        desired = _rules(*target) if enable else []
        current = _live(enable, check_position=False)
        reapply = enable and action == 'enable'
        _sync(current, desired, test=True, reapply=reapply)
        _write(data, updated, info)
        try:
            _sync(current, desired, reapply=reapply)
            if sorted(_live(enable)) != sorted(desired):
                raise RuntimeError('租户热更新校验失败')
            if grant != saved:
                _save(grant)
        except Exception as exc:
            errors = []
            try:
                _write(updated, data, info)
            except Exception as rollback:
                errors.append(str(rollback))
            try:
                _sync(_live(False), current)
            except Exception as rollback:
                errors.append(str(rollback))
            if errors:
                raise RuntimeError('租户规则回滚未确认，请立即检查：' + '；'.join(errors)) from exc
            raise
    if not grant:
        return '已撤销租户授权和专用规则，保留普通 UFW 规则'
    if not running:
        return '已保存来源授权，租户暂停期间不启用专用规则'
    return '已启用租户入口保护' if enable else '已保存来源授权，UFW 未启用，来源限制尚未生效'


def restore():
    """After static recovery, before Limit starts. Never switch UFW on here."""
    import node_firewall
    with node_firewall.lock():
        running = not PAUSED.exists()
        if not running:
            state = _run(['systemctl', 'show', '-p', 'ActiveState', '--value', 'huilang-limit.service']).strip()
            if state not in ('inactive', 'failed'):
                raise RuntimeError('未确认租户已停止，未撤销入口保护')
        active = running and node_firewall.state()[0] == 'active'
        return change('sync', running=running, ufw_active=active)


def remove():
    """Uninstall only: never delete an administrator's pre-existing or edited rule."""
    import node_firewall as fw
    with fw.lock():
        grant = _saved()
        if not is_public(grant):
            return change('disable')
        base, _ = authorization(_configuration()[3])
        state, rules = fw.state()
        if state != 'active':
            return f'UFW 未启用，请手动核对已保存的租户规则 {base}/tcp。'
        for rule in reversed(rules):
            if (rule['direction'] == 'IN' and rule['action'] == 'ALLOW' and
                    rule['to'] == f'{base}/tcp' and rule['from'] == 'Anywhere' and
                    rule['comment'] == PUBLIC_COMMENT):
                fw._ufw('--force', 'delete', str(rule['num']))
        return '已清理安装器添加的租户端口规则。'


if __name__ == '__main__':
    if sys.argv[1:] not in (['remove'], ['restore']):
        sys.exit('usage: limit_firewall.py remove|restore')
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        print(restore() if sys.argv[1] == 'restore' else remove())
    except (RuntimeError, ValueError, OSError) as exc:
        sys.exit(str(exc))
