"""本机 Fail2ban 管理。安装和卸载仅供独立的 root 计划任务调用。"""

import configparser
import fcntl
from functools import wraps
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import component_jobs
import tempfile
import time


_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
_CLIENT = 'fail2ban-client'
_UNIT = 'fail2ban.service'
_JAIL = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}')
_SERVICE = {'start': '启动', 'stop': '停止', 'restart': '重启',
            'enable': '启用开机自启', 'disable': '关闭开机自启'}
_CONF = Path('/etc/fail2ban')
_DB = Path('/var/lib/fail2ban/fail2ban.sqlite3')
_LOCK = '/run/huilang-fail2ban.lock'
_MANAGED = 'zz-huilang.local'
_HEADER = '# Managed by HuiLang. Edit through the panel.\n'


def _exclusive(fn):
    """短时非阻塞锁，Web 线程与独立的安装/卸载进程共用。"""
    @wraps(fn)
    def guarded(*args, **kwargs):
        with open(_LOCK, 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('Fail2ban 正在执行其他操作，请稍后重试') from None
            return fn(*args, **kwargs)
    return guarded


def _run(*args, timeout=3, ok=(0,)):
    import component_jobs
    env = dict(os.environ, PATH=_PATH, LC_ALL='C', DEBIAN_FRONTEND='noninteractive')
    try:
        if component_jobs.current_job_id():
            p = component_jobs.run_logged(list(args), timeout=timeout,
                                          env={'PATH': _PATH, 'DEBIAN_FRONTEND': 'noninteractive'})
        else:
            p = subprocess.run(list(args), stdin=subprocess.DEVNULL, capture_output=True,
                               encoding='utf-8', errors='replace', timeout=timeout, env=env)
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


def _ban_times_db(jails):
    """Read current ban start times from Fail2ban's SQLite database."""
    try:
        if not _DB.is_file():
            return {}
        conn = sqlite3.connect(_DB.as_uri() + '?mode=ro', uri=True, timeout=1)
        try:
            rows = conn.execute('SELECT jail, ip, timeofban FROM bips').fetchall()
        finally:
            conn.close()
    except (sqlite3.Error, OSError, ValueError):
        return {}
    wanted = set(jails)
    result = {}
    for jail, ip, stamp in rows:
        if jail not in wanted:
            continue
        try:
            when = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(int(stamp)))
            result.setdefault(jail, {})[str(_address(ip))] = when
        except (ValueError, TypeError, OverflowError, OSError):
            continue
    return result


def ban_times(jails) -> dict:
    """Return {jail: {ip: ban_start_time}}.

    Prefer Fail2ban's SQLite database because older clients do not support
    ``banip --with-time`` and slow hosts can exceed a short CLI timeout.
    """
    names = [name for name in (jails or ())
             if isinstance(name, str) and _JAIL.fullmatch(name)]
    result = _ban_times_db(names)
    for name in names:
        if result.get(name):
            continue
        try:
            output = _run(_CLIENT, 'get', name, 'banip', '--with-time', timeout=3)
        except RuntimeError:
            result.setdefault(name, {})
            continue
        times = {}
        for line in output.replace('--with-time', '\n').splitlines():
            match = re.match(r'^(\S+)\s+(.+?)\s+\+\s+\d+\s+=\s+.+$', line.strip())
            if not match:
                continue
            try:
                ip = str(_address(match.group(1)))
            except ValueError:
                continue
            times[ip] = match.group(2).strip()
        result[name] = times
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


@_exclusive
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


@_exclusive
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
        component_jobs.report('正在更新软件源并安装 Fail2ban…', 25)
        _run('apt-get', 'update', timeout=120)
        _run('apt-get', '-y', '--no-remove', '-o', 'Dpkg::Options::=--force-confold',
             'install', *packages, timeout=600)
    component_jobs.report('正在检查配置并启动 Fail2ban…', 75)
    changed = not active and _check_config(journal)
    if not enabled:
        _run('systemctl', 'enable', _UNIT, timeout=20)
    if not active:
        _run('systemctl', 'restart' if changed else 'start', _UNIT, timeout=20)
    component_jobs.report('正在等待 Fail2ban 服务就绪…', 90)
    names = _wait_ready()
    if not all(_service()):
        raise RuntimeError('Fail2ban 未持续运行或开机自启未生效，请检查 systemd 服务配置')
    if not names:
        return 'Fail2ban 已启动并设为开机自启，当前未加载任何 Jail，请检查配置'
    return f'Fail2ban 已启动并设为开机自启，已加载 {len(names)} 个 Jail'


@_exclusive
def uninstall() -> str:
    """只移除 Debian 的 fail2ban 包。dpkg 不会为满足依赖而移除其他包。"""
    client = shutil.which(_CLIENT, path=_PATH)
    if not client:
        raise RuntimeError('未检测到 Fail2ban，未执行卸载')
    query = ('dpkg-query', '-W', '-f=${db:Status-Status}', 'fail2ban')
    if (client != '/usr/bin/fail2ban-client' or _run(*query, ok=(0, 1)) != 'installed'
            or _run('dpkg-query', '-S', client, ok=(0, 1)) != 'fail2ban: ' + client):
        raise RuntimeError('仅支持卸载由 APT/dpkg 管理的 fail2ban 软件包')
    component_jobs.report('正在卸载 Fail2ban 软件包…', 30)
    _run('dpkg', '--no-act', '--remove', 'fail2ban', timeout=30)
    _run('dpkg', '--remove', 'fail2ban', timeout=600)
    component_jobs.report('正在检查卸载结果…', 90)
    if (_installed() or _run(*query, ok=(0, 1)) not in ('', 'config-files', 'not-installed')
            or _run('systemctl', 'is-active', _UNIT, ok=(0, 3, 4)) not in ('inactive', 'failed', 'unknown')):
        raise RuntimeError('Fail2ban 卸载状态异常，请检查软件包和服务状态')
    return '已卸载 Fail2ban，已保留配置和依赖。自动封禁防护已停止'


_LIMITS = ('maxretry', 'findtime', 'bantime')
_FIELDS = {'defaults': _LIMITS, 'sshd': ('enabled', 'port', *_LIMITS, 'ignoreip')}


def _number(key, value):
    if type(value) in (int, str) and re.fullmatch(r'-?[0-9]{1,9}', str(value)):
        value = int(value)
        if key == 'bantime' and value == -1:
            return value
        if 1 <= value <= (10000 if key == 'maxretry' else 315360000):
            return value
    if key == 'maxretry':
        raise ValueError('最大尝试次数须为 1–10000 的整数')
    if key == 'findtime':
        raise ValueError('发现周期须为 1–315360000 秒')
    raise ValueError('封禁时间须为 1–315360000 秒，或 -1 表示永久封禁')


def _seconds(value):
    # 仅转换能精确表示为秒的常用配置，如发行版默认的 10m、1h 30m。
    if re.fullmatch(r'-?[0-9]+', value):
        return value
    scales = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}
    if not re.fullmatch(r'(?:[0-9]{1,9}\s*[smhdw]\s*)+', value):
        raise ValueError('不支持的时间格式')
    return sum(int(n) * scales[u] for n, u in re.findall(r'([0-9]+)\s*([smhdw])', value))


def _ports(value):
    if isinstance(value, str) and len(value) <= 512:
        parts = [p.strip() for p in value.split(',')]
        if len(parts) <= 64 and all(re.fullmatch('[0-9]{1,5}', p) and 1 <= int(p) <= 65535 for p in parts):
            return ','.join(dict.fromkeys(str(int(p)) for p in parts))
    raise ValueError('SSH 端口须为 1–65535 的数字，多端口用逗号分隔，最多 64 个')


def _ignoreip(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError('SSH 白名单长度不能超过 4096 个字符')
    addresses = []
    for item in re.split(r'[\s,]+', value.strip()):
        if not item:
            continue
        try:
            if not re.fullmatch(r'[a-fA-F0-9:.]+(?:/[0-9]{1,3})?', item):
                raise ValueError
            if '/' in item:
                ip = ipaddress.ip_network(item, strict=False)
                if ip.prefixlen == 0:
                    raise ValueError
            else:
                ip = ipaddress.ip_address(item)
            addresses.append(str(ip))
        except ValueError:
            raise ValueError('SSH 白名单仅允许 IP 或 CIDR 网段，不允许 /0，请用空格或逗号分隔') from None
    result = ' '.join(dict.fromkeys(addresses))
    if len(result) > 4096:
        raise ValueError('SSH 白名单过长')
    return result


def _validate(data):
    if not isinstance(data, dict) or data.keys() - {'revision', 'defaults', 'sshd', 'warning', 'inherited'}:
        raise ValueError('无效的配置参数')
    result = {}
    for section, fields in _FIELDS.items():
        values = data.get(section)
        if not isinstance(values, dict) or set(values) != set(fields):
            raise ValueError('只允许编辑面板列出的配置项，请刷新后重试')
        result[section] = {key: _number(key, values[key]) for key in _LIMITS}
    sshd = data['sshd']
    if type(sshd['enabled']) is not bool:
        raise ValueError('无效的 SSH 防护开关')
    result['sshd'].update(enabled=sshd['enabled'], port=_ports(sshd['port']),
                          ignoreip=_ignoreip(sshd['ignoreip']))
    return result


def _render(overrides):
    lines = [_HEADER]
    for key, fields in _FIELDS.items():
        if overrides[key]:
            lines.append('[DEFAULT]\n' if key == 'defaults' else '[sshd]\n')
            for field in fields:
                if field in overrides[key]:
                    lines.append(f'{field} = {str(overrides[key][field]).lower()}\n')
    return ''.join(lines).encode('utf-8')


def _parser():
    # Fail2ban 的 action、logpath 等大量使用扩展插值；仅解析表单对应的键。
    return configparser.ConfigParser(strict=False, inline_comment_prefixes=('#', ';'))


def _read_jail_file(path, parser, digest, parents=()):
    """尊重 [INCLUDES] 的前后顺序，将被引用的文件也纳入版本校验。"""
    if not path.is_file():  # 发行版常引用尚未创建的 paths-overrides.local。
        return None
    resolved = path.resolve()
    resolved.relative_to(_CONF.resolve())
    if resolved in parents or len(parents) >= 16:
        raise RuntimeError('Fail2ban 配置存在循环或过深的文件引用')
    raw = path.read_bytes()
    digest.update(os.fsencode(path) + b'\0' + hashlib.sha256(raw).digest())
    text = raw.decode('utf-8')
    local = _parser()
    local.read_string(text)
    for where in ('before', 'after'):
        if where == 'after':
            parser.read_string(text)
        for name in local.get('INCLUDES', where, raw=True, fallback='').splitlines():
            if name.strip():
                if any(ch in name for ch in '*?[%'):
                    raise RuntimeError('无法安全解析 Fail2ban 动态文件引用，未修改配置')
                _read_jail_file(path.parent / name.strip(), parser, digest, (*parents, resolved))
    return raw


def _load_config():
    """读取磁盘而非运行时的临时参数；其余 jail 和动作原样交给 Fail2ban。"""
    if not _installed():
        raise RuntimeError('请先安装 Fail2ban')
    directory = _CONF / 'jail.d'
    target = directory / _MANAGED
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise RuntimeError(f'{_MANAGED} 不是普通文件，已拒绝修改')
    parser = _parser()
    digest = hashlib.sha256()
    previous = None
    overrides = {key: {} for key in _FIELDS}
    try:
        # Fail2ban 加载次序：jail.conf → jail.d/*.conf → jail.local → jail.d/*.local。
        files = [_CONF / 'jail.conf', *sorted(directory.glob('*.conf')),
                 _CONF / 'jail.local', *sorted(directory.glob('*.local'))]
        for path in files:
            raw = _read_jail_file(path, parser, digest)
            if path == target and raw is not None:
                # 比对托管格式，拒绝覆盖同名文件或额外设置。
                own = _parser()
                own.read_string(raw.decode('utf-8'))
                overrides['defaults'] = dict(own.defaults())
                if own.has_section('sshd'):
                    own.defaults().clear()  # 防止把继承的默认值变成 SSH 的显式覆盖。
                    overrides['sshd'] = dict(own.items('sshd', raw=True))
                if _render(overrides) != raw:
                    raise RuntimeError(f'{_MANAGED} 内容不属于面板或已被手工修改，请先检查文件')
                previous = raw
        if not parser.has_section('sshd'):
            raise RuntimeError('未找到 [sshd] 配置，请检查 Fail2ban 安装')
        values = {}
        for name, key in (('DEFAULT', 'defaults'), ('sshd', 'sshd')):
            section = parser[name]
            values[key] = {field: (section[field] if field == 'maxretry' else _seconds(section[field]))
                           for field in _LIMITS}
        ports = [p.strip() for p in parser.get('sshd', 'port').split(',')]
        ports = [str(socket.getservbyname('ssh', 'tcp')) if p == 'ssh' else p for p in ports]
        values['sshd'].update(port=','.join(ports), enabled=parser.getboolean('sshd', 'enabled', fallback=False),
                              ignoreip=parser.get('sshd', 'ignoreip', fallback=''))
        config = _validate(values)
        # All effective values have been resolved. Remove inherited options from
        # this temporary parser to distinguish an explicit, equal SSH value.
        parser.defaults().clear()
        config['inherited'] = [key for key in _LIMITS if not parser.has_option('sshd', key)]
    except (configparser.Error, KeyError, OSError, ValueError) as exc:
        raise RuntimeError('无法安全解析 Fail2ban 配置，请检查端口、时长、白名单及自定义表达式') from exc
    config.update(revision=digest.hexdigest(), warning='')
    return config, overrides, target, previous


@_exclusive
def read_config() -> dict:
    return _load_config()[0]


def _write_config(target, content, expected):
    if target.is_symlink() or (target.read_bytes() if target.exists() else None) != expected:
        raise RuntimeError('配置文件已被其他程序修改')
    if content is None:
        target.unlink()
        return
    # 同目录临时文件不匹配 *.local；只有完整写入后才会被 Fail2ban 读取。
    tmp = tempfile.NamedTemporaryFile(dir=target.parent, prefix='.huilang-', delete=False)
    try:
        with tmp:
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        if expected is None:
            os.link(tmp.name, target)  # 排他创建，不覆盖外部程序刚写入的文件。
        else:
            os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def _apply_config(config, changed):
    # iptables-multiport 等动作仅在启动时绑定端口。先用旧动作移除旧规则，
    # 再用新端口启动 sshd Jail；不要重启 SSH 服务或其他 Jail。
    enabled = config['sshd']['enabled']
    rebuild = enabled and ('sshd', 'port') in changed and 'sshd' in _jails()
    if rebuild:
        _run(_CLIENT, 'reload', '--restart', 'sshd', timeout=10)
    if not rebuild or any(section == 'defaults' for section, _ in changed):
        _run(_CLIENT, 'reload', timeout=10)
    if ('sshd' in _jails()) != enabled:
        raise RuntimeError('SSH 防护状态与配置不一致')


@_exclusive
def save_config(data) -> str:
    wanted = _validate(data)
    before, overrides, target, previous = _load_config()
    if data.get('revision') != before['revision']:
        raise ValueError('配置已发生变化，请刷新后重试')
    # 只写用户实际改动的字段。未指定的 SSH 参数继续随 DEFAULT 变化。
    changed = [(section, key) for section, keys in _FIELDS.items() for key in keys
               if wanted[section][key] != before[section][key]]
    if not changed:
        return '配置未变化'
    if ('sshd', 'port') in changed and len(wanted['sshd']['port'].split(',')) > 15:
        raise ValueError('为兼容多端口封禁规则，SSH 最多可设置 15 个不同端口')
    for section, key in changed:
        overrides[section][key] = wanted[section][key]
    active, _ = _service()
    content = _render(overrides)
    reloading = False
    # systemd 查询可能需要数秒，再确认管理员没有通过其他方式更改配置。
    if _load_config()[0]['revision'] != before['revision']:
        raise ValueError('配置已发生变化，请刷新后重试')
    _write_config(target, content, previous)
    try:
        after = _load_config()[0]
        if any(after[s][k] != wanted[s][k] for s, k in changed):
            raise RuntimeError('配置项被其他配置文件覆盖')
        _run(_CLIENT, '-t', timeout=10)
        if active:
            reloading = True
            _apply_config(after, changed)
    except (RuntimeError, OSError) as exc:
        try:
            _write_config(target, previous, content)
            if reloading:
                _apply_config(before, changed)
        except (RuntimeError, OSError) as rollback:
            raise RuntimeError(f'保存失败，无法确认已完全回滚，请检查配置和服务：{rollback}') from exc
        raise RuntimeError(f'保存失败，已回滚：{exc}') from exc
    return '配置已保存并重载' if active else '配置已保存，服务启动后生效'
