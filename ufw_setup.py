"""UFW activation for the installer and explicit administrator confirmations only."""
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import limit_firewall as limit
import node_firewall as fw


UFW = Path('/etc/ufw')
DEFAULTS = Path('/etc/default/ufw')
STOCK = Path('/usr/share/ufw/iptables')
PAUSED = Path('/opt/huilang/limit/.paused')
NOTICE = Path('/opt/huilang/main/ufw-setup-warning')
ANY = {4: '0.0.0.0/0', 6: '::/0'}
ERRORS = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)


def _output(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=8,
                          env=dict(os.environ, LC_ALL='C.UTF-8')).stdout


def _active_property(unit, name):
    # Most systems have only one of these optional units. A missing alias or
    # Dropbear must not block the system's actual SSH service.
    try:
        fields = 'LoadState,ActiveState' + (',' + name if name != 'ActiveState' else '')
        text = _output('systemctl', 'show', '-p', fields, unit)
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 4 or 'LoadState=not-found' in (exc.stdout or '').splitlines():
            return ''
        raise
    # Socket units can have more than one Listen= entry (e.g. two SSH ports).
    lines = text.splitlines()
    if 'ActiveState=active' not in lines:
        return ''
    return '\n'.join(line.partition('=')[2] for line in lines if line.startswith(name + '='))


def _ssh_listeners():
    # A session process can own remote forwards. Only select the service's
    # listening process or a socket explicitly owned by ssh.socket, not every
    # process named sshd, nor an assumed TCP 22.
    pids = set()
    for unit in ('ssh.service', 'sshd.service', 'dropbear.service'):
        pid = _active_property(unit, 'MainPID')
        if pid.isdecimal() and int(pid) > 1:
            pids.add(pid)
    sockets = _active_property('ssh.socket', 'Listen')
    socket_ports = set(re.findall(r'(?:^|:|\s)([0-9]+) \(Stream\)', sockets, re.M))
    listeners = set()
    for row in _output('ss', '-H', '-lntp').splitlines():
        parts = row.split(None, 5)
        if len(parts) != 6 or parts[0] != 'LISTEN':
            continue
        addr, _, port = parts[3].rpartition(':')
        owners = set(re.findall(r'\bpid=(\d+)', parts[5]))
        if not (owners & pids or ('1' in owners and port in socket_ports)):
            continue
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            continue
        if addr == '*':  # ss renders a dual-stack wildcard as *
            listeners.update(((int(port), 4), (int(port), 6)))
        else:
            ip = ipaddress.ip_address(addr.strip('[]').split('%')[0])
            if not ip.is_loopback:
                listeners.add((int(port), ip.version))
    session = os.environ.get('SSH_CONNECTION', '').split()
    if not listeners or (session and (len(session) != 4 or
            (int(session[3]), ipaddress.ip_address(session[2].split('%')[0]).version) not in listeners)):
        raise RuntimeError('无法确认 SSH 监听端口或当前连接与监听不一致')
    return listeners


def live_panel_port(server_port):
    """Never open a browser-supplied port or the development fallback."""
    pid = _active_property('huilang-main.service', 'MainPID')
    ports = set()
    if pid.isdecimal() and int(pid) > 1:
        for row in _output('ss', '-H', '-lntp').splitlines():
            fields = row.split(None, 5)
            if len(fields) != 6 or fields[0] != 'LISTEN' or pid not in re.findall(r'\bpid=(\d+)', fields[5]):
                continue
            match = re.fullmatch(r'0\.0\.0\.0:(\d+)', fields[3])
            if match:
                ports.add(match[1])
    if ports != {str(server_port)}:
        raise RuntimeError('无法确认主面板实际监听端口，请直接访问主面板并检查 huilang-main 服务')
    return int(server_port)


def _tenant_policy():
    # Never infer the permitted source from a connection or a tenant-owned file.
    _, _, clean, policy = limit._configuration()
    grant = limit.authorization(policy)
    running = limit.UNIT.exists() and (not PAUSED.exists() or
               bool(_active_property('huilang-limit.service', 'ActiveState')))
    if running and not grant:
        raise RuntimeError('未确认租户入口来源。请先在「租户 → 设置放行策略」保存授权，再启用 UFW')
    if running or limit.is_public(grant):
        limit.check_listener(grant[0])
        return clean, grant
    return clean, None


def _preflight():
    # UFW reports no numbered rules when inactive. Reject nonstandard early
    # filters before writing an ALLOW that could widen an existing policy.
    clean, policy = _tenant_policy()
    if _active_property('firewalld.service', 'ActiveState'):
        raise RuntimeError('firewalld 正在管理防火墙，未同时启用 UFW')
    if _active_property('nftables.service', 'ActiveState'):
        raise RuntimeError('nftables.service 正在管理防火墙，未同时启用 UFW')
    if re.findall(r'^ENABLED=(\w+)\s*$', (UFW / 'ufw.conf').read_text(), re.M) != ['no']:
        raise RuntimeError('UFW 启动配置和运行状态不一致')
    for hook in ('before.init', 'after.init'):
        if os.access(UFW / hook, os.X_OK):
            raise RuntimeError(f'检测到自定义 UFW 脚本 {hook}，请人工核对')
    for name in ('before.rules', 'after.rules', 'before6.rules', 'after6.rules'):
        data = clean if name == 'after.rules' else (UFW / name).read_bytes()
        if data != (STOCK / name).read_bytes():
            raise RuntimeError(f'{name} 有自定义规则，请先核对访问范围')
    defaults = DEFAULTS.read_text()
    for key, value in [('IPV6', 'yes'), ('MANAGE_BUILTINS', 'no'),
                       ('DEFAULT_INPUT_POLICY', 'DROP'), ('DEFAULT_OUTPUT_POLICY', 'ACCEPT')]:
        if re.findall(rf'^{key}=[\'\"]?(\w+)[\'\"]?\s*$', defaults, re.M) != [value]:
            raise RuntimeError(f'UFW 的 {key} 非默认设置，请人工核对')
    return policy


def _logging_inserts(prefix):
    """Exact -I rows written by UFW's log levels, never packet-filter actions."""
    rate = ' -m limit --limit 3/min --limit-burst 10'
    inserts = {f'-I {prefix}-logging-deny -m conntrack --ctstate INVALID -j RETURN' + rate}
    for direction in ('input', 'output', 'forward'):
        inserts.add(f'-I {prefix}-user-logging-{direction} -j RETURN')
        audit = f'-I {prefix}-before-logging-{direction} -j LOG --log-prefix "[UFW AUDIT] "'
        inserts.update((audit, audit + rate, audit + ' -m conntrack --ctstate NEW' + rate))
    return inserts


def _logging_lines(rows):
    # Bare package templates have no logging section. UFW adds one when it
    # rewrites the file, including when the installer adds its first ALLOW.
    markers = ('### RULES ###', '### END RULES ###', '### LOGGING ###', '### END LOGGING ###', 'COMMIT')
    if any(rows.count(marker) != 1 for marker in markers):
        return range(0)
    rules, rules_end, start, end, commit = (rows.index(marker) for marker in markers)
    return range(start + 1, end) if rules < rules_end < start < end < commit else range(0)


def _pending(required, policy):
    """Check each IP family separately; `ufw show added` merges v4 and v6."""
    missing = set(required)
    for family, suffix in ((4, ''), (6, '6')):
        check = {p for p, version in required if version == family}
        if policy and family == 4:
            check.add(policy[0])
        if not check:
            continue
        path = UFW / f'user{suffix}.rules'
        rows = [' '.join(line.split()) for line in path.read_text().splitlines()]
        prefix = f'ufw{suffix}'
        chain = f'{prefix}-user-input'
        if ('### RULES ###' not in rows or 'COMMIT' not in rows or
                not any(row.startswith(f':{chain} ') for row in rows)):
            raise RuntimeError(f'无法确认 {path.name} 中已保存的 UFW 规则')
        logging_lines = _logging_lines(rows)
        inserts = _logging_inserts(prefix)
        for index, row in enumerate(rows):
            if row.startswith(('-I ', '-R ', '-D ', '--')):
                if index in logging_lines and row in inserts:
                    continue
                raise RuntimeError(f'{path.name} 第 {index + 1} 行有自定义指令，请人工核对')
            if not row.startswith(f'-A {chain} '):
                continue
            if ' -p udp ' in row:
                continue
            dest = re.search(r' --dports? ([0-9,:]+) ', row)
            for port in check:
                if dest and not fw.covers_port(dest[1], port, 'tcp'):
                    continue
                # `ufw allow OpenSSH` adds only a profile marker to the TCP rule.
                # Still require the actual port and an unrestricted, exact ACCEPT.
                plain = f'-A {chain} -p tcp --dport {port} -j ACCEPT'
                if row not in (plain, plain + " -m comment --comment 'dapp_OpenSSH'"):
                    raise RuntimeError(f'{path.name} 第 {index + 1} 行：{port}/tcp 存在来源限制或其他规则，未扩大放行范围')
                missing.discard((port, family))
    return missing


def _allow(port, family, policy=None):
    # Explicit source family avoids creating an IPv6 twin for the IPv4 panel.
    args = ('allow', 'proto', 'tcp', 'from', ANY[family], 'to', 'any', 'port', str(port))
    if limit.is_public(policy) and (port, family) == (policy[0], 4):
        return (*args, 'comment', limit.PUBLIC_COMMENT)
    return args


def _renewal_port():
    # An upgrade from an unfiltered host must not silently break an existing
    # HTTP-01 renewal. Never start a timer or open a port for a different site.
    if _active_property('huilang-cert-renew.timer', 'UnitFileState') != 'enabled':
        return False
    import cert_admin
    info = cert_admin._certificate(cert_admin.MAIN / 'tls.crt', cert_admin._server_ip())
    if info['type'] != 'letsencrypt':
        return False
    if not info['installed'] or cert_admin._port80() != 'free':
        raise RuntimeError('现有 IP 证书的续期条件不明确，请核对 IPv4 和 TCP 80')
    return True


def _verify(required, policy):
    state, rules = fw.state()
    if state != 'active':
        raise RuntimeError('启用后未检测到 UFW 运行')
    for port, family in sorted(required):
        suffix = ' (v6)' if family == 6 else ''
        targets = {r['to'] for r in rules if r['direction'] == 'IN' and r['action'] == 'ALLOW'
                   and r['from'] == 'Anywhere' + suffix}
        # A combined TCP/UDP allow displays just the number. A profile displays
        # only its name. Neither is proof the live TCP rule covers this port.
        cmd, chain = ('iptables', 'ufw') if family == 4 else ('ip6tables', 'ufw6')
        check = (cmd, '-w', '3', '-C', chain + '-user-input', '-p', 'tcp', '--dport', str(port))
        if {f'{port}/tcp{suffix}', f'{port}{suffix}'} & targets:
            _output(*check, '-j', 'ACCEPT')
        elif 'OpenSSH' + suffix in targets:
            _output(*check, '-m', 'comment', '--comment', 'dapp_OpenSSH', '-j', 'ACCEPT')
        else:
            raise RuntimeError(f'未确认 IPv{family} 的 {port}/tcp 放行结果')
    if policy and not limit.is_public(policy) and not limit.status()['active']:
        raise RuntimeError('未确认租户入口策略生效')


def install_tenant():
    """Fresh Limit deployment only, after systemd has its own final port."""
    with fw.lock():
        base = limit._base()
        if limit.authorization(limit._configuration()[3]) or limit._live(False):
            return '检测到原有租户配置，保留原规则。'
        limit.check_listener(base)
        policy = (base, limit.PUBLIC)
        # Record the install mode even if UFW activation was deferred. Neither
        # tenant starts nor ordinary upgrades should recreate deleted rules.
        limit._save(policy)
        if fw.state()[0] != 'active':
            return f'UFW 未启用，请在面板启用时核对租户端口 {base}/tcp。'
        required = {(base, 4)}
        if _pending(required, policy):
            args = _allow(base, 4, policy)
            fw._ufw(*args)
            try:
                _verify(required, policy)
            except ERRORS:
                fw._ufw('--force', 'delete', *args)
                raise
        else:
            _verify(required, policy)
        return f'租户端口 {base}/tcp 已放行所有 IPv4 来源。'


def _plan(panel, ssh, renewal):
    """Read-only preflight. The browser never chooses which ports to allow."""
    policy = _preflight()
    required = ssh | {(panel, 4)}
    if renewal:
        required.add((80, 4))
    if policy and (policy[0], 4) in required:
        raise RuntimeError('租户共享端口与 SSH 或主面板冲突')
    if limit.is_public(policy):
        required.add((policy[0], 4))
    missing = _pending(required, policy)

    def ports(items):
        return '、'.join(f'{p}/tcp (IPv{v})' for p, v in sorted(items)) or '无'

    lines = [f'SSH：{ports(ssh)}', f'主面板：{panel}/tcp (IPv4)']
    if renewal:
        lines.append('证书续期：80/tcp (IPv4)')
    if limit.is_public(policy):
        lines.append(f'租户端口：{policy[0]}/tcp，所有 IPv4 来源（普通 UFW 规则）')
    elif policy:
        source = '所有 IPv4 来源' if policy[1] == 'any' else policy[1]
        lines.append(f'仅租户入口转发：{policy[0]}/tcp，允许 {source}，禁止外部直连')
    lines.append('新增放行（对应地址族的所有来源）：' + ports(missing))
    return policy, required, missing, '\n'.join(lines)


def configure(panel, fresh, reset=False, *, preview=False, expected=None):
    if not 1024 <= panel <= 65535:
        raise ValueError('主面板端口无效')
    if reset and (preview or expected is not None):
        raise ValueError('不允许在面板重置 UFW')
    if not fresh and not reset and not preview and expected is None:
        return '普通升级保留 UFW 开关状态，不自动启用或关闭。'
    state, _ = fw.state()
    if state == 'missing':
        raise RuntimeError('UFW 未安装，请先在服务器安装 ufw')
    if state == 'active' and not reset:
        if preview:
            raise RuntimeError('UFW 已启用，请刷新页面')
        if fresh:
            # Only the new panel needs a rule. Do not touch existing SSH ACLs.
            if (panel, 4) in _pending({(panel, 4)}, None):
                fw._ufw(*_allow(panel, 4))
                _verify({(panel, 4)}, None)
        return 'UFW 已启用，保留原有规则。'

    ssh = _ssh_listeners()
    if (panel, 4) in ssh:
        raise RuntimeError('SSH 和主面板端口冲突')
    renewal = not fresh and _renewal_port()
    if reset:
        if limit.UNIT.exists() and (not PAUSED.exists() or _active_property('huilang-limit.service', 'ActiveState')):
            raise RuntimeError('请先暂停租户服务再手动重置 UFW')
        fw._ufw('--force', 'reset')
    policy, required, missing, plan = _plan(panel, ssh, renewal)
    if preview:
        return plan
    if expected is not None and expected != plan:
        raise RuntimeError('管理端口或放行策略已变化，请重新检查并确认')
    added = []
    activating = False
    try:
        for port, family in sorted(missing):
            args = _allow(port, family, policy)
            fw._ufw(*args)
            added.append(args)
        if (_pending(required, policy) or fw.state()[0] != 'inactive'
                or _ssh_listeners() != ssh or _preflight() != policy):
            raise RuntimeError('放行规则未写入或 SSH、UFW、租户状态已变化')
        with limit.stage_for_activation(policy):
            activating = True
            fw._ufw('--force', 'enable')
            _verify(required, policy)
    except ERRORS as error:
        # Never disable a firewall that was active when normal setup started.
        try:
            if activating:
                fw._ufw('--force', 'disable')
            if fw.state()[0] != 'inactive':
                raise RuntimeError('UFW 状态变化')
            for args in reversed(added):
                fw._ufw('--force', 'delete', *args)
        except ERRORS:
            raise RuntimeError('UFW 回退未确认，请保留 SSH 会话并立即检查防火墙') from error
        raise
    ports = ', '.join(str(p) for p in sorted({p for p, _ in ssh}))
    extra = ' 已保留证书续期所需的 IPv4 80/tcp。' if renewal else ''
    action = '已启用' if expected is not None else '已自动开启'
    return f'UFW {action}，已核对 SSH {ports} 和主面板 {panel}/tcp。' + extra


def failure_reason(exc):
    if isinstance(exc, RuntimeError):
        return str(exc)
    if isinstance(exc, subprocess.SubprocessError):
        command = getattr(exc, 'cmd', None)
        if isinstance(command, (list, tuple)) and command:
            reason = '超时' if isinstance(exc, subprocess.TimeoutExpired) else '失败'
            return f'{command[0]} 检查或执行{reason}，请核对该服务及防火墙日志'
    if isinstance(exc, OSError) and exc.filename:
        return f'无法访问 {Path(exc.filename).name}，请检查安装和权限'
    return '未能核对系统服务、SSH 或 UFW 配置'


def main(panel, fresh, reset):
    try:
        with fw.lock():
            message = configure(int(panel), fresh, reset)
    except ERRORS as exc:
        reason = failure_reason(exc)
        warning = f'UFW 自动配置未完成：{reason}。请保留 SSH 会话并手动核对。'
        print('[!] ' + warning, file=sys.stderr)
        NOTICE.write_text(warning, encoding='utf-8')
        return 1 if reset else 0
    if fresh or reset:
        NOTICE.unlink(missing_ok=True)
    print('[*] ' + message)
    return 0


if __name__ == '__main__':
    if sys.argv[1:] == ['--install-tenant']:
        try:
            print('[*] ' + install_tenant())
        except ERRORS as exc:
            print('[!] 未确认租户端口放行：' + failure_reason(exc) + '。请在「安全 → 防火墙」核对。', file=sys.stderr)
        sys.exit(0)
    sys.exit(main(sys.argv[1], sys.argv[2] == '1', sys.argv[3] == '1'))
