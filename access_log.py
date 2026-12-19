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

import huilang_time as clock


# journald 的下划线字段由系统设置，不能用客户端自报的 SYSLOG_IDENTIFIER 分流。
_SOURCES = {
    'panel': ('主面板', '_SYSTEMD_UNIT=huilang-main.service'),
    'tenant': ('租户面板', '_SYSTEMD_UNIT=huilang-limit.service'),
    'ssh': ('SSH', '_UID=0', '_COMM=sshd', '_COMM=sshd-session', '_COMM=sshd-auth'),
}
_EVENTS = {'login_ok': '登录成功', 'login_fail': '登录失败', 'logout': '退出登录'}
_GROUP_SOURCES = {'all': tuple(_SOURCES), 'ssh': ('ssh',), 'login': ('panel', 'tenant')}
_WINDOW = 500
_GEO_DIR = Path('/usr/share/GeoIP')
_DBIP_PATH = Path('/var/lib/huilang-geo/dbip-city-lite.mmdb')
_ISO_DIR = Path('/usr/share/iso-codes/json')
_LAN = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12',
                                        '192.168.0.0/16', 'fc00::/7')))

# DB-IP Lite 的省市可能只有英文。按国家限定常用译名，避免把其他国家的同名地点误译。
_PLACES = {
    'CN': {
        'beijing': '北京市', 'tianjin': '天津市', 'shanghai': '上海市', 'chongqing': '重庆市',
        'anhui': '安徽省', 'fujian': '福建省', 'gansu': '甘肃省', 'guangdong': '广东省',
        'guangxi': '广西', 'guizhou': '贵州省', 'hainan': '海南省', 'hebei': '河北省',
        'heilongjiang': '黑龙江省', 'henan': '河南省', 'hubei': '湖北省', 'hunan': '湖南省',
        'inner mongolia': '内蒙古', 'jiangsu': '江苏省', 'jiangxi': '江西省', 'jilin': '吉林',
        'liaoning': '辽宁省', 'ningxia': '宁夏', 'qinghai': '青海省', 'shaanxi': '陕西省',
        'shandong': '山东省', 'shanxi': '山西省', 'sichuan': '四川省', 'tibet': '西藏',
        'xinjiang': '新疆', 'yunnan': '云南省', 'zhejiang': '浙江省',
        'shenzhen': '深圳市', 'guangzhou': '广州市', 'dongguan': '东莞市', 'foshan': '佛山市',
        'zhuhai': '珠海市', 'hangzhou': '杭州市', 'ningbo': '宁波市', 'wenzhou': '温州市',
        'nanjing': '南京市', 'suzhou': '苏州市', 'wuxi': '无锡市', 'hefei': '合肥市',
        'chengdu': '成都市', 'wuhan': '武汉市', 'changsha': '长沙市', 'nanchang': '南昌市',
        'fuzhou': '福州市', 'xiamen': '厦门市', 'jinan': '济南市', 'qingdao': '青岛市',
        'zhengzhou': '郑州市', 'shijiazhuang': '石家庄市', 'taiyuan': '太原市', "xi'an": '西安市',
        'shenyang': '沈阳市', 'dalian': '大连市', 'changchun': '长春市', 'harbin': '哈尔滨市',
        'kunming': '昆明市', 'guiyang': '贵阳市', 'haikou': '海口市', 'nanning': '南宁市',
        'lanzhou': '兰州市', 'yinchuan': '银川市', 'xining': '西宁市', 'hohhot': '呼和浩特市',
        'urumqi': '乌鲁木齐市', 'lhasa': '拉萨市',
    },
    'HK': {'hong kong': '香港', 'kowloon': '九龙', 'new territories': '新界'},
    'MO': {'macau': '澳门', 'macao': '澳门'},
    'TW': {'taipei': '台北市', 'kaohsiung': '高雄市', 'taichung': '台中市'},
    'US': {
        'california': '加利福尼亚州', 'virginia': '弗吉尼亚州', 'texas': '得克萨斯州',
        'mountain view': '山景城', 'los angeles': '洛杉矶', 'san jose': '圣何塞',
        'san francisco': '旧金山', 'seattle': '西雅图', 'new york': '纽约',
        'ashburn': '阿什本', 'chicago': '芝加哥', 'dallas': '达拉斯', 'atlanta': '亚特兰大',
    },
    'JP': {'tokyo': '东京', 'osaka': '大阪'}, 'KR': {'seoul': '首尔'},
    'SG': {'singapore': '新加坡'}, 'GB': {'london': '伦敦', 'england': '英格兰'},
    'FR': {'paris': '巴黎'}, 'NL': {'amsterdam': '阿姆斯特丹'},
    'DE': {'frankfurt': '法兰克福', 'frankfurt am main': '法兰克福', 'berlin': '柏林'},
    'AU': {'sydney': '悉尼', 'melbourne': '墨尔本'}, 'RU': {'moscow': '莫斯科'},
}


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
    """只记录面板登录结果和退出，不记录路径、表单或转发头。"""
    prefix = 'panel.' if source == 'panel' else ''
    status = response.status_code
    endpoint = request.endpoint
    if endpoint == prefix + 'login' and request.method == 'POST' and status in (200, 302):
        event = 'login_ok' if status == 302 else 'login_fail'
    elif endpoint == prefix + 'logout' and status == 302:
        event = 'logout'
    else:
        return
    record(source, request.remote_addr, event, port() if callable(port) else port)


def _event(source, message):
    if source in ('panel', 'tenant'):
        fields = message.split(' ')
        if len(fields) == 5 and fields[:2] == ['HUILANG-ACCESS', source] and fields[2] in _EVENTS:
            return fields[3], _EVENTS[fields[2]], _port(fields[4])
    elif source == 'ssh':
        # 从末尾识别可信的连接字段；用户名可能带空格，port 是客户端临时端口。
        m = re.fullmatch(r'(Accepted|Failed) \S+ for .+ from (\S+) port [0-9]{1,5}'
                         r'(?: ssh[12](?:: .*)?)?(?: \[preauth\])?', message)
        if m:
            return m[2], '登录成功' if m[1] == 'Accepted' else '登录失败', ''
    return None


def _recent(source, zone):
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
            parsed = _event(source, entry['MESSAGE'])
            if not parsed:
                continue
            ip, event, port = parsed
            stamp = int(entry['__REALTIME_TIMESTAMP'])
            dt = datetime.fromtimestamp(stamp // 1_000_000, zone)
            local = dt.strftime('%Y-%m-%d %H:%M:%S')
            # 同一小时出现两次时，标明事件当时的偏移量，区分两个真实时刻。
            if dt.replace(fold=0).utcoffset() != dt.replace(fold=1).utcoffset():
                offset = dt.strftime('%z')
                local += f'（UTC{offset[:3]}:{offset[3:5]}）'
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


def _local_name(item, country, standard=None):
    names = item.get('names') or {}
    for lang in ('zh-CN', 'zh-Hans', 'zh', 'zh-TW', 'zh-Hant'):
        if _chinese(names.get(lang)):
            return names[lang]
    if standard and country and item.get('iso_code'):
        key = country if standard == '3166-1' else f"{country}-{item['iso_code']}"
        translated = _chinese(_region_names(standard).get(key))
        if translated:
            return translated
    original = names.get('en')
    if not isinstance(original, str):
        return ''
    original = original.strip()
    if standard == '3166-1':
        return original
    return _PLACES.get(country, {}).get(original.casefold(), original)


def _mmdb_details(data):
    """返回可确认的最细层级和完整显示名。缺省州不代表没有城市。"""
    if not data:
        return 0, ''
    country = data.get('country') or {}
    code = country.get('iso_code')
    country_name = _local_name(country, code, '3166-1')
    if not country_name:
        return 0, ''  # 交给下一级库，不显示缺少国家信息的孤立地名。
    province = ''
    for subdivision in data.get('subdivisions') or ():
        province = _local_name(subdivision, code, '3166-2')
        if province:
            break
    city = _local_name(data.get('city') or {}, code)
    parts = dict.fromkeys(filter(None, (country_name, province, city)))
    return (3 if city else 2 if province else 1), ' · '.join(parts)


def _mmdb_name(data):
    return _mmdb_details(data)[1]


def _database(stack):
    """城市库优先于国家库；同级数据优先使用管理员提供的 MMDB。"""
    databases = []
    for name, path, level in (('GeoLite2 City', _GEO_DIR / 'GeoLite2-City.mmdb', 3),
                              ('DB-IP City Lite', _DBIP_PATH, 3),
                              ('GeoLite2 Country', _GEO_DIR / 'GeoLite2-Country.mmdb', 1)):
        try:
            if not path.is_file():
                continue
            import maxminddb
            reader = maxminddb.open_database(str(path))
            stack.callback(reader.close)
            databases.append((name, level, lambda ip, db=reader: _mmdb_details(db.get(str(ip)))))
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
            return 1, _country_name(reader(str(ip))) if reader else ''

        versions = ' / '.join(f'IPv{v}' for v in readers)
        databases.append((f'GeoIP 国家/地区库（{versions}）', 1, country))
    if not databases:
        return '无可用的离线 IP 库，公网归属地显示为未知', lambda ip: ''

    def lookup(ip):
        # 城市库可能缺少当前地址，按 IP 逐级回退，不把不同库的结果拼在一起。
        best, value, error = 0, '', None
        for _, maximum, read in databases:
            if best >= maximum:
                break
            try:
                level, result = read(ip)
                if result and level > best:
                    best, value = level, result
            except Exception as exc:
                error = exc
        if error and not value:
            raise error
        return value

    return '离线 ' + ' → '.join(name for name, _, _ in databases), lookup


def _location(ip, lookup):
    if ip.is_loopback:
        return '本机'
    if ip.is_link_local or any(ip in net for net in _LAN):
        return '局域网'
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

    # 查询可能横跨一次时区修改，所有来源和页头使用同一套时区规则。
    zone = clock.zone()
    events, warnings = [], []
    for key in _GROUP_SOURCES[group]:
        if source != 'all' and source != key:
            continue
        try:
            events.extend((ts, row) for ts, row in _recent(key, zone) if not wanted or row['ip'] == wanted)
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
                window=f'每个来源最近 {_WINDOW} 条系统日志 · 服务器当前时区 {clock.label(tz=zone)}')
