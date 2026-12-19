"""Install-time UFW activation. Never run from a node or tenant request."""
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
    props = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
    return props.get(name, '') if props.get('ActiveState') == 'active' else ''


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


def _tenant_policy():
    # Never infer the permitted source from a connection or a tenant-owned file.
    after = limit._root_file(limit.AFTER)[0]
    clean, policy = limit._parse(after)
    if policy and (not limit.UNIT.exists() or policy[0] != limit._base()
                   or limit._insert(clean, policy) != after):
        raise RuntimeError('租户共享端口与原放行策略不一致')
    if limit.UNIT.exists() and not policy and (not PAUSED.exists() or
            _active_property('huilang-limit.service', 'ActiveState')):
        raise RuntimeError('租户服务已开启，尚未确认租户入口放行策略，不能直接开放共享端口')
    return clean, policy


def _preflight():
    # UFW reports no numbered rules when inactive. Reject nonstandard early
    # filters before writing an ALLOW that could widen an existing policy.
    clean, policy = _tenant_policy()
    if _active_property('firewalld.service', 'ActiveState'):
        raise RuntimeError('firewalld 正在管理防火墙，未同时启用 UFW')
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


def _pending(required, policy):
    """Check each IP family separately; `ufw show added` merges v4 and v6."""
    missing = set(required)
    for family, suffix in ((4, ''), (6, '6')):
        check = {p for p, version in required if version == family}
        if policy and family == 4:
            check.add(policy[0])
        if not check:
            continue
        text = (UFW / f'user{suffix}.rules').read_text()
        chain = f'ufw{suffix}-user-input'
        if f':{chain} ' not in text or '### RULES ###' not in text or 'COMMIT' not in text:
            raise RuntimeError('无法确认 UFW 已保存的规则')
        for line in text.splitlines():
            row = ' '.join(line.split())
            if row.startswith(('-I ', '-R ', '-D ', '--')):
                raise RuntimeError('UFW 规则文件中有自定义指令，请人工核对')
            if not row.startswith(f'-A {chain} '):
                continue
            if ' -p udp ' in row:
                continue
            dest = re.search(r' --dports? ([0-9,:]+) ', row)
            for port in check:
                if dest and not fw.covers_port(dest[1], port, 'tcp'):
                    continue
                if not re.fullmatch(rf'-A {chain} -p tcp --dport {port} -j ACCEPT', row):
                    raise RuntimeError(f'{port}/tcp 存在来源限制或其他规则，未扩大放行范围')
                missing.discard((port, family))
    return missing


def _allow(port, family):
    # Explicit source family avoids creating an IPv6 twin for the IPv4 panel.
    return ('allow', 'proto', 'tcp', 'from', ANY[family], 'to', 'any', 'port', str(port))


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
        if not any(r['direction'] == 'IN' and r['action'] == 'ALLOW' and
                   r['to'] == f'{port}/tcp{suffix}' and r['from'] == 'Anywhere' + suffix
                   for r in rules):
            raise RuntimeError(f'未确认 IPv{family} 的 {port}/tcp 放行结果')
        # `ufw status` reads rule descriptions from disk, not the live targets.
        cmd, chain = ('iptables', 'ufw') if family == 4 else ('ip6tables', 'ufw6')
        _output(cmd, '-w', '3', '-C', chain + '-user-input', '-p', 'tcp',
                '--dport', str(port), '-j', 'ACCEPT')
    if policy and not limit.status()['active']:
        raise RuntimeError('未确认租户入口策略生效')


def configure(panel, fresh, reset=False):
    if not 1024 <= panel <= 65535:
        raise ValueError('主面板端口无效')
    state, _ = fw.state()
    if state == 'missing':
        raise RuntimeError('UFW 未安装')
    if state == 'active' and not reset:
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
    policy = _preflight()
    required = ssh | {(panel, 4)}
    if renewal:
        required.add((80, 4))
    if policy and (policy[0], 4) in required:
        raise RuntimeError('租户共享端口与 SSH 或主面板冲突')
    missing = _pending(required, policy)
    added = []
    activating = False
    try:
        for port, family in sorted(missing):
            args = _allow(port, family)
            fw._ufw(*args)
            added.append(args)
        if (_pending(required, policy) or fw.state()[0] != 'inactive'
                or _ssh_listeners() != ssh or _preflight() != policy):
            raise RuntimeError('放行规则未写入或 SSH、UFW、租户状态已变化')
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
    return f'UFW 已自动开启，已核对 SSH {ports} 和主面板 {panel}/tcp。' + extra


def main(panel, fresh, reset):
    try:
        with fw.lock():
            message = configure(int(panel), fresh, reset)
    except ERRORS as exc:
        reason = str(exc) if isinstance(exc, RuntimeError) else '未能核对系统服务、SSH 或 UFW 配置'
        warning = f'UFW 自动配置未完成：{reason}。请保留 SSH 会话并手动核对。'
        print('[!] ' + warning, file=sys.stderr)
        NOTICE.write_text(warning, encoding='utf-8')
        return 1 if reset else 0
    NOTICE.unlink(missing_ok=True)
    print('[*] ' + message)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], sys.argv[2] == '1', sys.argv[3] == '1'))
