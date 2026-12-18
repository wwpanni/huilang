"""本机 Fail2ban 管理。install 仅供独立的 root 安装任务调用。"""

import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time


_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
_CLIENT = 'fail2ban-client'
_UNIT = 'fail2ban.service'
_JAIL = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}')
_SERVICE = {'start': '启动', 'stop': '停止', 'restart': '重启',
            'enable': '启用开机自启', 'disable': '关闭开机自启'}
_CONF = Path('/etc/fail2ban')


def _run(*args, timeout=3, ok=(0,)):
    try:
        p = subprocess.run(list(args), stdin=subprocess.DEVNULL, capture_output=True,
                           encoding='utf-8', errors='replace', timeout=timeout,
                           env=dict(os.environ, PATH=_PATH, LC_ALL='C', DEBIAN_FRONTEND='noninteractive'))
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'{args[0]} 执行超时，请稍后刷新检查状态') from None
    except OSError as e:
        raise RuntimeError(f'无法运行 {args[0]}：{e}') from e
    if p.returncode not in ok:
        detail = (p.stderr.strip() or p.stdout.strip())[-400:]
        raise RuntimeError(f'{args[0]} {args[1]} 失败（{p.returncode}）：{detail}')
    return p.stdout.strip()


def _installed():
    return bool(shutil.which(_CLIENT, path=_PATH))


def _service(timeout=3):
    out = _run('systemctl', 'show', '-p', 'ActiveState', '-p', 'UnitFileState', _UNIT, timeout=timeout)
    info = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    if not info.get('ActiveState') or not info.get('UnitFileState'):
        raise RuntimeError('无法读取 Fail2ban 的 systemd 服务状态')
    return info['ActiveState'] == 'active', info['UnitFileState'] == 'enabled'


def _fields(*args, timeout=3):
    out = _run(_CLIENT, 'status', *args, timeout=timeout)
    return {key.strip(' \t|`-'): value.strip() for key, sep, value in
            (line.partition(':') for line in out.splitlines()) if sep}


def _jails(timeout=3):
    value = _fields(timeout=timeout).get('Jail list')
    if value is None:
        raise RuntimeError('无法解析 Fail2ban 的 Jail 列表')
    return [name.strip() for name in value.split(',') if name.strip()]


def _address(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9A-Fa-f.:]{2,45}', value.strip()):
        value = value.strip()
        try:
            # 部分 Python 3.8 版本接受有歧义的前导零 IPv4。
            if '.' in value and re.search(r'(^|[.:])0[0-9]', value.rsplit(':', 1)[-1]):
                raise ValueError
            ip = ipaddress.ip_address(value)
            return getattr(ip, 'ipv4_mapped', None) or ip
        except ValueError:
            pass
    raise ValueError('请输入单个有效的 IPv4 或 IPv6 地址')


def status() -> dict:
    result = dict(installed=_installed(), running=False, enabled=False, version='', jails=[], warning='')
    if not result['installed']:
        return result
    warnings = []
    deadline = time.monotonic() + 6

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise RuntimeError('查询超时，部分状态未显示')
        return min(2, left)

    try:
        result['running'], result['enabled'] = _service(remaining())
    except RuntimeError as e:
        warnings.append(str(e))
    check_client = result['running'] or bool(warnings)
    try:
        result['version'] = _run(_CLIENT, '-V', timeout=remaining()).split()[-1].lstrip('vV')
    except (RuntimeError, IndexError):
        warnings.append('无法获取 Fail2ban 版本')
    try:
        if check_client:
            names = _jails(remaining())
            result['running'] = True
            if not names:
                warnings.append('服务正在运行，但尚未加载任何 Jail')
            for name in names:
                timeout = remaining()
                if not _JAIL.fullmatch(name):
                    warnings.append('已跳过不支持的 Jail 名称')
                    continue
                try:
                    fields = _fields(name, timeout=timeout)
                    banned = []
                    for ip in fields['Banned IP list'].split():
                        try:
                            banned.append(str(_address(ip)))
                        except ValueError:
                            warnings.append(f'{name} 中的非单个 IP 记录已略过')
                    result['jails'].append(dict(name=name, banned=banned,
                                                failed=int(fields['Currently failed']),
                                                total_banned=int(fields['Total banned'])))
                except (RuntimeError, KeyError, ValueError):
                    warnings.append(f'无法读取 {name} 的完整状态')
    except RuntimeError as e:
        warnings.append(str(e))
    result['warning'] = '；'.join(warnings)[:500]
    return result


def validate_ban_ip(ip, current_ip) -> str:
    """拒绝当前连接和本机地址；无法验证时禁止封禁，但不妨碍解封。"""
    target = _address(ip)
    try:
        peer = _address(current_ip)
    except ValueError:
        raise ValueError('无法确认当前访问 IP，已拒绝封禁') from None
    if target == peer:
        raise ValueError('不能封禁当前访问 IP')
    if (target.is_unspecified or target.is_loopback or target.is_link_local
            or target.is_multicast or str(target) == '255.255.255.255'):
        raise ValueError('不能封禁本机或特殊地址')
    try:
        interfaces = json.loads(_run('ip', '-j', 'address', 'show'))
        local = {_address(a['local']) for iface in interfaces for a in iface['addr_info']}
        if not local:
            raise ValueError
        # 云主机的公网地址可能经过 NAT，不在网卡地址里。
        server_ip = Path('/opt/huilang/main/server_ip')
        if server_ip.is_file():
            public = server_ip.read_text().strip()
            if public and public != 'YOUR_SERVER_IP':
                local.add(_address(public))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as e:
        raise RuntimeError('无法核对本机地址，请检查 iproute2 和面板服务器 IP，已拒绝封禁') from e
    if target in local:
        raise ValueError('不能封禁本机地址')
    return str(target)


def _wait_ready():
    # Type=simple 可能先进入 active，稍后才创建 socket 或因配置错误退出。
    deadline = time.monotonic() + 8
    while True:
        try:
            if not _service(timeout=2)[0]:
                raise RuntimeError('服务未运行')
            return _jails(timeout=2)
        except RuntimeError as e:
            if time.monotonic() >= deadline:
                raise RuntimeError(f'Fail2ban 未就绪，请检查配置和服务日志：{e}') from e
            time.sleep(0.3)


def manage(action, jail='', ip='', current_ip='') -> str:
    if not isinstance(action, str) or (action not in _SERVICE and action not in ('ban', 'unban')):
        raise ValueError('不支持的 Fail2ban 操作')
    if not _installed():
        raise RuntimeError('请先安装 Fail2ban')
    if action in _SERVICE:
        _run('systemctl', action, _UNIT, timeout=20)
        if action in ('start', 'restart'):
            _wait_ready()
        else:
            active, enabled = _service()
            if (action == 'stop' and active) or (action != 'stop' and enabled != (action == 'enable')):
                raise RuntimeError(f'Fail2ban {_SERVICE[action]}后状态与预期不符')
        return f'Fail2ban 已{_SERVICE[action]}'

    if not isinstance(jail, str) or not _JAIL.fullmatch(jail) or jail not in _jails():
        raise ValueError('请选择已加载的有效 Jail')
    address = validate_ban_ip(ip, current_ip) if action == 'ban' else str(_address(ip))
    out = _run(_CLIENT, 'set', jail, action + 'ip', address, timeout=8)
    label = '封禁' if action == 'ban' else '解封'
    if out == '0':
        reason = '已被封禁' if action == 'ban' else '未被封禁'
        return f'{address} 在 {jail} 中{reason}，未变更'
    return f'已向 {jail} 提交{label} {address} 的请求'


def _check_config(journal):
    try:
        _run(_CLIENT, '-t', timeout=10)
        return False
    except RuntimeError as e:
        if not journal or 'not found any log file for sshd jail' not in str(e).lower():
            raise RuntimeError(f'Fail2ban 配置检查失败：{e}') from e

    # 仅处理发行版默认 sshd 找不到 auth.log 的情况。保留用户的日志源和开关。
    directory = _CONF / 'jail.d'
    main = _CONF / 'jail.conf'
    try:
        for path in [main, _CONF / 'jail.local', *directory.glob('*.conf'), *directory.glob('*.local')]:
            if not path.is_file():
                continue
            section = ''
            for line in path.read_text().splitlines():
                line = line.strip().lower()
                if line.startswith('['):
                    section = line.partition(']')[0][1:].strip()
                elif section in ('default', 'sshd'):
                    setting = re.match(r'(backend|logpath)\s*[:=]\s*(.*)', line)
                    if not setting:
                        continue
                    if path == main and setting[2] in ('auto', '%(sshd_backend)s', '%(sshd_log)s'):
                        continue
                    raise RuntimeError(f'sshd 找不到日志，已保留 {path.name} 中的自定义设置，请手动检查')
        with (directory / '00-huilang-sshd.conf').open('x') as f:
            f.write('[sshd]\nbackend = systemd\n')
    except (OSError, UnicodeError) as e:
        raise RuntimeError(f'无法安全设置 sshd 的 systemd 日志源：{e}') from e
    _run(_CLIENT, '-t', timeout=10)
    return True


def install() -> str:
    installed = _installed()
    active, enabled = _service() if installed else (False, False)
    journal = not Path('/var/log/auth.log').is_file()
    packages = [] if installed else ['fail2ban']
    if journal and not active:
        state = _run('dpkg-query', '-W', '-f=${db:Status-Status}', 'python3-systemd', ok=(0, 1))
        if state != 'installed':
            packages.append('python3-systemd')
    if packages:
        _run('apt-get', 'update', timeout=120)
        _run('apt-get', '-y', '--no-remove', '-o', 'Dpkg::Options::=--force-confold',
             'install', *packages, timeout=600)
    changed = not active and _check_config(journal)
    if not enabled:
        _run('systemctl', 'enable', _UNIT, timeout=20)
    if not active:
        _run('systemctl', 'restart' if changed else 'start', _UNIT, timeout=20)
    names = _wait_ready()
    if not all(_service()):
        raise RuntimeError('Fail2ban 未持续运行或开机自启未生效，请检查 systemd 服务配置')
    if not names:
        return 'Fail2ban 已启动并设为开机自启，当前未加载任何 Jail，请检查配置'
    return f'Fail2ban 已启动并设为开机自启，已加载 {len(names)} 个 Jail'
