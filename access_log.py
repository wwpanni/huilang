"""限定来源的本机访问记录。只输出结构化字段，不保存请求路径、账号或认证信息。"""

from contextlib import ExitStack
from datetime import datetime
from functools import lru_cache
import gettext
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import subprocess


# journald 的下划线字段由系统设置，不能用客户端自报的 SYSLOG_IDENTIFIER 分流。
_SOURCES = {
    'panel': ('主面板', '_SYSTEMD_UNIT=huilang-main.service'),
    'tenant': ('租户面板', '_SYSTEMD_UNIT=huilang-limit.service'),
    'ssh': ('SSH', '_UID=0', '_COMM=sshd', '_COMM=sshd-session', '_COMM=sshd-auth'),
    'firewall': ('UFW', '_TRANSPORT=kernel'),
}
_EVENTS = {'visit': '访问面板', 'login_ok': '登录成功', 'login_fail': '登录失败',
           'logout': '退出登录', 'not_found': '访问不存在的地址'}
_GROUP_SOURCES = {'all': tuple(_SOURCES), 'ssh': ('ssh',), 'login': ('panel', 'tenant'),
                  'other': ('panel', 'tenant', 'firewall')}
_PANEL_EVENTS = {'all': _EVENTS, 'login': ('login_ok', 'login_fail', 'logout'), 'other': ('visit', 'not_found')}
_UFW = {'BLOCK': '拦截', 'ALLOW': '放行', 'AUDIT': '审计', 'LIMIT BLOCK': '限速拦截', 'REJECT': '拒绝'}
_WINDOW = 500
_GEO_DIR = Path('/usr/share/GeoIP')
_ISO_DIR = Path('/usr/share/iso-codes/json')


def _address(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F.:]{2,45}', value):
        try:
            addr = ipaddress.ip_address(value)
            return getattr(addr, 'ipv4_mapped', None) or addr
        except ValueError:
            pass
    raise ValueError('请输入单个有效的 IPv4 或 IPv6 地址')


def _port(value):
    text = str(value)
    return text if re.fullmatch(r'[1-9][0-9]{0,4}', text) and int(text) <= 65535 else ''


def record(source, ip, event, port=''):
    """由两个面板写到各自的 systemd 日志；丢弃不合法或输出拥堵时的记录。"""
    if source not in ('panel', 'tenant') or not isinstance(event, str) or event not in _EVENTS:
        return
    try:
        line = f'HUILANG-ACCESS {source} {event} {_address(ip)} {_port(port) or "-"}\n'
        if select.select([], [2], [], 0)[1]:
            os.write(2, line.encode('ascii'))
    except (OSError, ValueError):
        pass  # 日志异常不应中断登录


def record_request(source, request, response, port):
    """只记录页面访问、认证和 404，不记录轮询、路径、表单或转发头。"""
    prefix = 'panel.' if source == 'panel' else ''
    status = response.status_code
    endpoint = request.endpoint
    if status == 404:
        event = 'not_found'
        if source == 'tenant':
            port = ''  # 入口还未与租户路径匹配，不信任 Host 中的端口
    elif endpoint == prefix + 'login' and request.method == 'POST' and status in (200, 302):
        event = 'login_ok' if status == 302 else 'login_fail'
    elif endpoint == prefix + 'logout' and status == 302:
        event = 'logout'
    elif endpoint in (prefix + 'index', prefix + 'login') and status == 200:
        event = 'visit'
    else:
        return
    record(source, request.remote_addr, event, port() if callable(port) else port)


def _event(source, message, group='all'):
    if source in ('panel', 'tenant'):
        fields = message.split(' ')
        if len(fields) == 5 and fields[:2] == ['HUILANG-ACCESS', source] and fields[2] in _PANEL_EVENTS[group]:
            return fields[3], _EVENTS[fields[2]], _port(fields[4])
    elif source == 'ssh':
        # 从末尾识别可信的连接字段；用户名可能带空格，port 是客户端临时端口。
        m = re.fullmatch(r'(Accepted|Failed) \S+ for .+ from (\S+) port [0-9]{1,5}'
                         r'(?: ssh[12](?:: .*)?)?(?: \[preauth\])?', message)
        if m:
            return m[2], '登录成功' if m[1] == 'Accepted' else '登录失败', ''
    elif source == 'firewall':
        # 只取入站（IN 非空、OUT 为空），不把出站/转发的地址当作访问者。
        m = re.match(r'\[UFW ([A-Z ]+)\] IN=\S+ OUT= (.*)', message)
        if m and m[1] in _UFW:
            fields = dict(field.split('=', 1) for field in m[2].split('[', 1)[0].split() if '=' in field)
            return fields.get('SRC'), _UFW[m[1]], _port(fields.get('DPT'))
    return None


def _recent(source, group='all'):
    # 不使用 --all：journalctl JSON 默认会将过长的消息替换为 null，限制返回体积。
    result = subprocess.run(['journalctl', '--quiet', '--no-pager', '--output=json',
                             '--output-fields=MESSAGE', f'--lines={_WINDOW}', *_SOURCES[source][1:]],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            encoding='utf-8', errors='replace', check=True, timeout=1.5)
    for line in result.stdout.splitlines():
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict) or not isinstance(entry.get('MESSAGE'), str):
                continue
            parsed = _event(source, entry['MESSAGE'], group)
            if not parsed:
                continue
            ip, event, port = parsed
            stamp = int(entry['__REALTIME_TIMESTAMP'])
            local = datetime.fromtimestamp(stamp // 1_000_000).strftime('%Y-%m-%d %H:%M:%S')
            yield stamp, dict(time=local, source=source, ip=str(_address(ip)), event=event, port=port)
        except (KeyError, TypeError, ValueError, OverflowError, OSError, RecursionError):
            continue


@lru_cache(maxsize=2)
def _region_names(standard):
    """按 ISO 码取本机中文译名，避免依赖不同数据库的英文拼写。"""
    if standard == '3166-1':
        try:
            from babel import Locale
            return Locale.parse('zh_CN').territories
        except Exception:  # Babel 或语言包未安装，尝试发行版 iso-codes
            pass
    try:
        domain = f'iso_{standard}'
        translate = gettext.translation(domain, languages=['zh_CN']).gettext
        key = 'alpha_2' if standard == '3166-1' else 'code'
        with (_ISO_DIR / f'{domain}.json').open(encoding='utf-8') as file:
            return {row[key]: translate(row['name']) for row in json.load(file)[standard]}
    except Exception:  # 无译名时仍可使用 MMDB 自带的中文字段
        return {}


def _chinese(value):
    # gettext 缺少某条译文时会原样返回外文，不能将其当成中文地名。
    return value if isinstance(value, str) and re.search(r'[\u3400-\u9fff]', value) else ''


def _country_name(code):
    return _chinese(_region_names('3166-1').get(code)) if code else ''


def _mmdb_name(data):
    def name(item):
        names = item.get('names') or {}
        return _chinese(names.get('zh-CN') or names.get('zh-Hans') or names.get('zh'))

    if not data:
        return ''
    country = data.get('country') or {}
    code = country.get('iso_code')
    country_name = name(country) or _country_name(code)
    if not country_name:
        return ''  # 交给下一级国家库，不显示缺少国家信息的孤立地名。
    parts = [country_name]
    # MaxMind 的 subdivisions 从大到小排列，只取首个有中文名的省/州级区域。
    for subdivision in data.get('subdivisions') or ():
        province = name(subdivision)
        if not province and code and subdivision.get('iso_code'):
            key = f"{code}-{subdivision['iso_code']}"
            province = _chinese(_region_names('3166-2').get(key))
        if province:
            parts.extend((province, name(data.get('city') or {})))
            break
    return ' · '.join(dict.fromkeys(filter(None, parts)))


def _database(stack):
    """优先读取管理员提供的 MMDB，再尝试发行版的离线 GeoIP 国家库。"""
    databases = []
    for kind in ('City', 'Country'):
        path = _GEO_DIR / f'GeoLite2-{kind}.mmdb'
        if path.is_file():
            try:
                import maxminddb
                reader = maxminddb.open_database(str(path))
                stack.callback(reader.close)
                databases.append((f'GeoLite2 {kind}', lambda ip, db=reader: _mmdb_name(db.get(str(ip)))))
            except Exception:  # 可选依赖或数据库损坏不影响读取日志
                continue

    readers = {}
    for version, filename in ((4, 'GeoIP.dat'), (6, 'GeoIPv6.dat')):
        path = _GEO_DIR / filename
        if path.is_file():
            try:
                import GeoIP
                db = GeoIP.open(str(path), GeoIP.GEOIP_STANDARD)
                readers[version] = db.country_code_by_addr if version == 4 else db.country_code_by_addr_v6
            except Exception:
                continue
    if readers:
        def country(ip):
            reader = readers.get(ip.version)
            return _country_name(reader(str(ip))) if reader else ''

        versions = ' / '.join(f'IPv{v}' for v in readers)
        databases.append((f'GeoIP 国家/地区库（{versions}）', country))
    if not databases:
        return '无可用的离线 IP 库，公网归属地显示为未知', lambda ip: ''

    def lookup(ip):
        # 城市库可能缺少当前地址，按 IP 逐级回退，不把不同库的结果拼在一起。
        error = None
        for _, read in databases:
            try:
                value = read(ip)
                if value:
                    return value
            except Exception as exc:
                error = exc
        if error:
            raise error
        return ''

    return '离线 ' + ' → '.join(name for name, _ in databases), lookup


def _location(ip, lookup):
    if ip.is_loopback:
        return '本机'
    if ip.is_link_local:
        return '链路本地'
    if ip.is_multicast:
        return '组播地址'
    if not ip.is_global or ip.is_reserved or ip.is_unspecified:
        return '内网或保留地址'
    return lookup(ip) or '未知'


def query(data):
    """仅供主面板管理员：每来源限定最近的日志窗口，按服务器本地时间显示。"""
    if not isinstance(data, dict):
        raise ValueError('无效的日志筛选条件')
    group = data.get('group', 'all')
    source = data.get('source', 'all')
    limit = str(data.get('limit', 100))
    ip = data.get('ip', '')
    if not isinstance(group, str) or group not in _GROUP_SOURCES:
        raise ValueError('请选择有效的日志分组')
    if not isinstance(source, str) or source not in ('all', *_SOURCES):
        raise ValueError('请选择有效的日志来源')
    if limit not in ('50', '100', '200'):
        raise ValueError('日志条数只支持 50、100 或 200')
    if not isinstance(ip, str):
        raise ValueError('请输入单个 IP 地址')
    wanted = str(_address(ip.strip())) if ip.strip() else ''

    events, warnings = [], []
    for key in _GROUP_SOURCES[group]:
        if source != 'all' and source != key:
            continue
        try:
            events.extend((ts, row) for ts, row in _recent(key, group) if not wanted or row['ip'] == wanted)
        except (OSError, subprocess.SubprocessError):
            warnings.append(f'{_SOURCES[key][0]} 日志读取失败或超时，请检查 journalctl')
    events.sort(key=lambda item: item[0], reverse=True)
    rows = [row for _, row in events[:int(limit)]]
    locations = {}
    with ExitStack() as stack:
        geo, lookup = _database(stack)
        for row in rows:
            address = row['ip']
            if address not in locations:
                try:
                    locations[address] = _location(_address(address), lookup)
                except Exception:
                    locations[address] = '未知'
                    if '部分归属地查询失败' not in warnings:
                        warnings.append('部分归属地查询失败')
            row['location'] = locations[address]
    return dict(rows=rows, warnings=warnings, geo=geo,
                window=f'每个来源最近 {_WINDOW} 条系统日志 · 服务器本地时间')
