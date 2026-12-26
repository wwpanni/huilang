"""Admin-only VPS diagnostics: backhaul routes, speed and unlock checks."""

import concurrent.futures
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import quote


MAIN = Path('/opt/huilang/main')
HISTORY_PATH = MAIN / 'vps-history.json'
LOCK_PATH = MAIN / '.vps-test.lock'
KINDS = ('line', 'speed', 'unlock')
HISTORY_LIMIT = 20
UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36')
_ENV = {'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}

# Public NXTrace endpoints: IPv4 and IPv6 addresses are kept as fallbacks so a
# broken local resolver cannot silently send the probe to the wrong target.
TARGETS = (
    {
        'key': 'telecom', 'carrier': '电信', 'city': '上海',
        'host4': 'ipv4.sha-4134.endpoint.nxtrace.org', 'ip4': '101.94.166.1',
        'host6': 'ipv6.sha-4134.endpoint.nxtrace.org', 'ip6': '240e:96c:6000:2100::cf',
    },
    {
        'key': 'unicom', 'carrier': '联通', 'city': '上海',
        'host4': 'ipv4.sha-4837.endpoint.nxtrace.org', 'ip4': '139.226.226.2',
        'host6': 'ipv6.sha-4837.endpoint.nxtrace.org', 'ip6': '2408:8000:9000:0:4000::437',
    },
    {
        'key': 'mobile', 'carrier': '移动', 'city': '上海',
        'host4': 'ipv4.sha-9808.endpoint.nxtrace.org', 'ip4': '120.204.34.85',
        'host6': 'ipv6.sha-9808.endpoint.nxtrace.org', 'ip6': '2409:801e:f0:1::4e1',
    },
)

LINE_ASN_TAGS = {
    4809: 'CN2', 4134: '163', 4812: '163', 23764: 'CTG',
    9929: '9929', 10099: 'CUG', 4837: '4837',
    58807: 'CMIN2', 58453: 'CMI', 9808: 'CMNET',
}
LINE_IP_RULES = (
    ('CN2', re.compile(r'^59\.43\.')),
    ('163', re.compile(r'^202\.97\.')),
    ('CTG', re.compile(r'^69\.194\.|^203\.22\.17[6-9]\.|^203\.22\.18[0-3]\.|^103\.117\.2[0-5]\.')),
    ('9929', re.compile(r'^218\.105\.|^210\.51\.')),
    ('CUG', re.compile(r'^209\.58\.|^43\.252\.|^202\.77\.23\.')),
    ('4837', re.compile(r'^219\.158\.|^221\.[4-7]\.')),
    ('CMIN2', re.compile(r'^223\.120\.(?:12[89]|1[3-9][0-9]|2[0-4][0-9]|25[0-5])\.')),
    ('CMI', re.compile(r'^223\.120\.|^223\.11[89]\.|^223\.12[01]\.')),
    ('CMNET', re.compile(r'^221\.(?:17[6-9]|18[0-3])\.|^211\.13[6-9]\.|^120\.19[2-9]\.')),
)
_LINE_PRIORITY = ('9929', 'CUG', 'CMIN2', 'CMI', 'CN2', 'CTG', '163', '4837', 'CMNET')
_LEVEL_LABELS = {'top': '顶级', 'good': '优质', 'ordinary': '普通', 'unknown': '未识别'}
_STATUS_LABELS = {'yes': '解锁', 'no': '屏蔽', 'partial': '仅部分', 'error': '失败', 'unknown': '未识别'}


def _run(args, timeout, input_text=None):
    try:
        result = subprocess.run(
            args, input=input_text, capture_output=True, text=True, errors='replace',
            timeout=timeout, env=_ENV,
        )
    except subprocess.TimeoutExpired:
        return 124, '', ''
    except OSError:
        return 127, '', ''
    return result.returncode, result.stdout or '', result.stderr or ''


def _family(value):
    family = str(value)
    if family not in ('4', '6'):
        raise ValueError('请选择 IPv4 或 IPv6')
    return family


def _parse_families(value):
    requested = []
    for token in re.split(r'[,\s]+', str(value or '')):
        if token in ('4', '6') and token not in requested:
            requested.append(token)
    if not requested:
        raise ValueError('请选择至少一种 IP 协议进行检测')
    return requested


def _resolve(host, fallback, family):
    af = socket.AF_INET6 if family == '6' else socket.AF_INET
    version = 6 if family == '6' else 4
    try:
        infos = socket.getaddrinfo(host, None, af, socket.SOCK_STREAM)
    except OSError:
        infos = []
    for info in infos:
        try:
            addr = ipaddress.ip_address(str(info[4][0]).split('%')[0])
        except ValueError:
            continue
        if (addr.version == version and not addr.is_loopback
                and not addr.is_unspecified and not addr.is_link_local):
            return str(addr)
    return fallback


def _candidate_ips(host, fallback, family):
    values = []
    for address in (fallback, _resolve(host, fallback, family)):
        if address and address not in values:
            values.append(address)
    return values


def _addresses(line, family):
    version = 6 if family == '6' else 4
    found = []
    for token in re.findall(r'[0-9A-Fa-f:.]+', line):
        token = token.strip('.,[]()')
        if not token:
            continue
        try:
            addr = ipaddress.ip_address(token)
        except ValueError:
            continue
        if addr.version == version and not addr.is_loopback and not addr.is_unspecified:
            found.append(str(addr))
    return found


def parse_trace(text, family):
    """Parse GNU traceroute -n/-A output into per-hop records."""
    hops = []
    for line in (text or '').splitlines():
        match = re.match(r'^\s*(\d+)\s+', line)
        if not match:
            continue
        addresses = _addresses(line, family)
        if not addresses:
            continue
        asns = [int(value) for value in re.findall(r'\bAS(\d+)\b', line)]
        rtt = re.search(r'([0-9]+(?:\.[0-9]+)?)\s*ms', line)
        hops.append({
            'ttl': int(match.group(1)),
            'ip': addresses[0],
            'asns': asns,
            'ms': round(float(rtt.group(1)), 1) if rtt else None,
        })
    return hops


def _hop_tags(hop):
    tags = set()
    for asn in hop.get('asns') or []:
        tag = LINE_ASN_TAGS.get(asn)
        if tag:
            tags.add(tag)
    ip = hop.get('ip', '')
    for tag, rule in LINE_IP_RULES:
        if rule.match(ip):
            tags.add(tag)
    return tags


def _evidence(hops):
    rows = []
    seen = set()
    for hop in hops:
        tags = _hop_tags(hop)
        for tag in _LINE_PRIORITY:
            key = (hop.get('ip'), tag)
            if tag in tags and key not in seen:
                seen.add(key)
                rows.append({
                    'ttl': hop.get('ttl'), 'ip': hop.get('ip'), 'tag': tag,
                    'asn': (hop.get('asns') or [None])[0], 'ms': hop.get('ms'),
                })
    return rows[:6]


def _cn2_transfer(hops, local_tag):
    """Require a real CN2 segment before the local carrier backbone."""
    if hops is None:
        return True
    ordered = [(index, _hop_tags(hop)) for index, hop in enumerate(hops)]
    cn2 = [index for index, tags in ordered if 'CN2' in tags]
    local = [index for index, tags in ordered if local_tag in tags]
    if len(cn2) < 2:
        return False
    return not local or any(index < follow for index in cn2 for follow in local)


def _ordered_before(hops, first_tag, second_tag):
    """Require the first tag to appear before the second in the hop sequence."""
    if hops is None:
        return True
    first = [index for index, hop in enumerate(hops) if first_tag in _hop_tags(hop)]
    second = [index for index, hop in enumerate(hops) if second_tag in _hop_tags(hop)]
    return any(index < follow for index in first for follow in second)


def _classify(isp, tags, *, backbone_163=None, hops=None, family=None):
    counts = {}
    if family == '6' and hops is not None:
        for hop in hops:
            for tag in _hop_tags(hop):
                counts[tag] = counts.get(tag, 0) + 1

    def enough(tag):
        return family != '6' or hops is None or counts.get(tag, 0) >= 2

    def enough_any(*names):
        return (family != '6' or hops is None
                or sum(counts.get(name, 0) for name in names) >= 2)

    carrier = {'telecom': '电信', 'unicom': '联通', 'mobile': '移动'}.get(isp, '')

    # TcpQuality / NetQuality both show 10099→9929 as a distinct optimized
    # path. Keep the transition visible instead of flattening it to "9929".
    if ('CUG' in tags and '9929' in tags and enough_any('CUG', '9929')
            and _ordered_before(hops, 'CUG', '9929')):
        return carrier + ' 10099→9929', 'top'
    if 'CUG' in tags and '4837' in tags and enough_any('CUG', '4837'):
        return carrier + ' CUG+4837', 'good'
    if '9929' in tags and enough('9929'):
        return carrier + ' 9929', 'top'
    if 'CUG' in tags and enough('CUG'):
        return carrier + ' CUG', 'good'
    if 'CMIN2' in tags and enough('CMIN2'):
        return carrier + ' CMIN2', 'top'
    if 'CMI' in tags and enough('CMI'):
        return carrier + ' CMI', 'good'
    if isp == 'telecom':
        if 'CN2' in tags and enough('CN2'):
            # Final local China Telecom ASNs also carry tag 163, so production
            # passes whether a 202.97.x.x (163 backbone) hop was actually seen.
            gt = ('163' in tags) if backbone_163 is None else bool(backbone_163)
            if gt:
                return '电信 CN2 GT', 'good'
            return '电信 CN2 GIA', 'top'
        if 'CTG' in tags and enough('CTG'):
            return '电信 CTG', 'good'
        if '163' in tags:
            return '电信 163', 'ordinary'
    elif isp == 'unicom':
        if 'CN2' in tags and _cn2_transfer(hops, '4837'):
            return 'CN2 转联通', 'good'
        if '4837' in tags:
            return '联通 4837', 'ordinary'
    elif isp == 'mobile':
        if 'CN2' in tags and _cn2_transfer(hops, 'CMNET'):
            return 'CN2 转移动', 'good'
        if 'CMNET' in tags:
            return '移动 CMNET', 'ordinary'
    return '线路未识别', 'unknown'


def _verdict(targets):
    ready = [row for row in targets if row.get('status') in ('ok', 'partial')]
    levels = [row.get('level') for row in ready]
    optimized = [level in ('top', 'good') for level in levels]
    if (len(ready) == len(targets) == 3 and all(optimized)
            and all(row.get('status') == 'ok' for row in targets)):
        return {'code': 'optimized', 'label': '三网优化'}
    if any(optimized):
        return {'code': 'partial', 'label': '部分优化'}
    if any(level == 'ordinary' for level in levels):
        return {'code': 'ordinary', 'label': '普通线路'}
    if targets and all(row.get('status') == 'error' for row in targets):
        return {'code': 'error', 'label': '检测失败'}
    return {'code': 'unknown', 'label': '线路未识别'}


def _ping(family, ip):
    code, out, _err = _run(
        ['ping', '-%s' % family, '-c', '3', '-W', '1', '-w', '4', ip], 6
    )
    if not out:
        return None, None
    avg = re.search(r'(?:rtt|round-trip)[^=]*=\s*[0-9.]+/([0-9.]+)/', out)
    loss = re.search(r'([0-9]+(?:\.[0-9]+)?)%\s*packet loss', out)
    return (
        round(float(avg.group(1)), 1) if avg else None,
        round(float(loss.group(1)), 1) if loss else None,
    )


def _probe_target(family, target):
    host = target['host6' if family == '6' else 'host4']
    fallback = target['ip6' if family == '6' else 'ip4']
    last = None
    for ip in _candidate_ips(host, fallback, family):
        code, out, _err = _run(
            ['traceroute', '-%s' % family, '-A', '-n', '-q', '2', '-m', '18', '-w', '1', ip], 14
        )
        hops = parse_trace(out, family)
        latency, loss = _ping(family, ip)
        tags = set()
        for hop in hops:
            tags.update(_hop_tags(hop))
        backbone_163 = any(
            str(hop.get('ip', '')).startswith('202.97.')
            or (family == '6' and 4134 in (hop.get('asns') or []))
            for hop in hops
        )
        line, level = _classify(target['key'], tags, backbone_163=backbone_163,
                                hops=hops, family=family)
        reached = any(hop.get('ip') == ip for hop in hops)
        status = 'ok' if reached else ('partial' if hops else 'error')
        if latency is None and hops:
            latency = next(
                (hop.get('ms') for hop in reversed(hops) if hop.get('ms') is not None), None
            )
        error = ''
        if status == 'error':
            error = ('未安装 traceroute 工具' if code == 127
                     else '未检测到回程路由，目标可能不可达')
        elif status == 'partial':
            error = '目标未直接响应，已按可见跳点判断'
        last = {
            'key': target['key'], 'carrier': target['carrier'], 'city': target['city'],
            'target': host, 'ip': ip, 'status': status, 'line': line, 'level': level,
            'level_label': _LEVEL_LABELS.get(level, '未识别'),
            'latency_ms': round(latency, 1) if latency is not None else None,
            'loss_percent': loss, 'key_hops': _evidence(hops), 'hops': hops, 'error': error,
        }
        if status != 'error':
            break
    return last or _failed_target(target)


def _failed_target(target):
    return {
        'key': target['key'], 'carrier': target['carrier'], 'city': target['city'],
        'target': '', 'ip': '', 'status': 'error', 'line': '线路未识别',
        'level': 'unknown', 'level_label': '未识别', 'latency_ms': None,
        'loss_percent': None, 'key_hops': [], 'hops': [], 'error': '检测任务失败',
    }


@contextlib.contextmanager
def _test_lock():
    try:
        LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise RuntimeError('无法创建测试锁文件') from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('已有测试正在进行，请稍后再试')
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _empty_history():
    return {kind: [] for kind in KINDS}


def _load_history():
    try:
        data = json.loads(HISTORY_PATH.read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return _empty_history()
    if not isinstance(data, dict):
        return _empty_history()
    out = _empty_history()
    for kind in KINDS:
        rows = data.get(kind)
        if not isinstance(rows, list):
            continue
        out[kind] = [
            row for row in rows
            if isinstance(row, dict) and row.get('kind') == kind
            and type(row.get('at')) is int and 0 < row['at'] < 253402300800
        ][:HISTORY_LIMIT]
    return out


def _save_history(data):
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix='.vps-history.', dir=str(HISTORY_PATH.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, HISTORY_PATH)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _compact_line(result):
    record = json.loads(json.dumps(result))
    for family in record.get('families', {}).values():
        for target in family.get('targets', []):
            target.pop('hops', None)
    return record


def _append_history(kind, result):
    data = _load_history()
    record = _compact_line(result) if kind == 'line' else result
    rows = [row for row in data.get(kind, []) if row.get('at') != record.get('at')]
    data[kind] = [record] + rows[:HISTORY_LIMIT - 1]
    _save_history(data)


def history(kind=None):
    data = _load_history()
    if kind is None:
        return data
    return data.get(kind, [])


def clear_history(kind=None):
    if kind is not None and kind not in KINDS:
        raise ValueError('无效的历史记录类型')
    with _test_lock():
        data = _load_history()
        if kind is None:
            data = _empty_history()
        else:
            data[kind] = []
        _save_history(data)
    return data


def run_line(families='4,6', ipv6_allowed=True):
    requested = _parse_families(families)
    with _test_lock():
        families_out = {}
        jobs = []
        for family in requested:
            if family == '6' and not ipv6_allowed:
                families_out['6'] = {
                    'label': 'IPv6', 'available': False,
                    'verdict': {'code': 'unavailable', 'label': 'IPv6 已关闭'},
                    'targets': [], 'error': 'IPv6 开关未开启，未执行 IPv6 线路检测',
                }
                continue
            for target in TARGETS:
                jobs.append((family, target))
        results = {}
        if jobs:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(jobs))) as pool:
                pending = {}
                for family, target in jobs:
                    future = pool.submit(_probe_target, family, target)
                    pending[future] = (family, target)
                for future in concurrent.futures.as_completed(pending):
                    family, target = pending[future]
                    try:
                        results[family, target['key']] = future.result()
                    except Exception:
                        results[family, target['key']] = _failed_target(target)
        for family in requested:
            if family in families_out:
                continue
            targets = [
                results.get((family, target['key'])) or _failed_target(target)
                for target in TARGETS
            ]
            families_out[family] = {
                'label': 'IPv4' if family == '4' else 'IPv6',
                'available': True, 'targets': targets, 'verdict': _verdict(targets),
            }
        result = {
            'kind': 'line', 'at': int(time.time()), 'city': '上海',
            'families': families_out,
        }
        _append_history('line', result)
        return result


def _speed_part(family, upload):
    if upload:
        args = [
            'curl', '-%s' % family, '-sS', '--compressed',
            '--connect-timeout', '5', '--max-time', '15',
            '-X', 'POST', '--data-binary', '@-',
            '-H', 'Content-Type: application/octet-stream',
            '-o', '/dev/null',
            '-w', '%{http_code} %{speed_upload} %{size_upload} %{time_total}',
            'https://speed.cloudflare.com/__up',
        ]
        code, out, _err = _run(args, 17, input_text='\0' * (8 * 1024 * 1024))
        rate_index, size_index, time_index = 1, 2, 3
    else:
        args = [
            'curl', '-%s' % family, '-sS', '--compressed',
            '--connect-timeout', '5', '--max-time', '12',
            '-o', '/dev/null',
            '-w', '%{http_code} %{speed_download} %{size_download} %{time_total}',
            'https://speed.cloudflare.com/__down?bytes=20000000',
        ]
        code, out, _err = _run(args, 14)
        rate_index, size_index, time_index = 1, 2, 3
    fields = out.strip().split()
    if len(fields) < 4:
        raise RuntimeError('测速失败，请检查服务器外网连接')
    try:
        http_code = int(fields[0])
        rate = float(fields[rate_index])
        transferred = int(float(fields[size_index]))
        elapsed = float(fields[time_index])
    except ValueError:
        raise RuntimeError('测速返回结果无法解析') from None
    if transferred <= 0 or http_code not in (200, 206):
        raise RuntimeError('测速失败，请检查服务器外网连接')
    return {
        'mbps': round(rate * 8 / 1000000, 2),
        'bytes': transferred,
        'time_ms': int(round(elapsed * 1000)),
        'partial': code == 28,
    }


def run_speed(family='4', ipv6_allowed=True):
    family = _family(family)
    if family == '6' and not ipv6_allowed:
        raise ValueError('IPv6 开关未开启，无法进行 IPv6 测速')
    with _test_lock():
        result = {
            'kind': 'speed', 'at': int(time.time()), 'family': family,
            'node': 'Cloudflare Speed',
        }
        errors = []
        for name, upload in (('download', False), ('upload', True)):
            try:
                result[name] = _speed_part(family, upload)
            except Exception as exc:
                result[name] = None
                errors.append(str(exc))
        if result.get('download') is None and result.get('upload') is None:
            raise RuntimeError('测速失败：' + '；'.join(errors))
        if errors:
            result['error'] = '；'.join(errors)
        _append_history('speed', result)
        return result


def _http(family, url, headers=(), timeout=6, data=None):
    args = [
        'curl', '-%s' % family, '-sS', '--compressed', '-L',
        '--connect-timeout', '4', '--max-time', str(timeout),
        '-A', UA, '-w', '\n__HL_HTTP__%{http_code}\t%{url_effective}',
    ]
    for header in headers:
        args += ['-H', header]
    if data is not None:
        args += ['--data-binary', data]
    args.append(url)
    code, out, _err = _run(args, timeout + 2)
    body, sep, meta = out.rpartition('\n__HL_HTTP__')
    if not sep:
        return {'code': 0, 'url': url, 'body': '', 'error': '网络请求失败'}
    code_text, _, final_url = meta.partition('\t')
    try:
        http_code = int(code_text)
    except ValueError:
        http_code = 0
    return {
        'code': http_code, 'url': final_url or url, 'body': body[:400000],
        'error': '' if http_code else '网络请求失败',
    }


def _ip_country(value):
    value = str(value or '').strip().upper()
    return value if re.fullmatch(r'[A-Z]{2}', value) else ''


def _ip_address(value, family):
    try:
        address = ipaddress.ip_address(str(value or '').strip())
    except ValueError:
        return ''
    if address.version != (6 if family == '6' else 4):
        return ''
    if address.is_loopback or address.is_unspecified or address.is_link_local:
        return ''
    return str(address)


def _ip_json(response):
    try:
        data = json.loads(response.get('body') or '')
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _ip_source_cloudflare(family):
    response = _http(family, 'https://www.cloudflare.com/cdn-cgi/trace', timeout=5)
    item = {'key': 'cloudflare', 'name': 'Cloudflare', 'ip': '', 'country': '',
            'region': '', 'org': 'Cloudflare', 'error': ''}
    body = response.get('body') or ''
    if not body:
        item['error'] = response.get('error') or 'Cloudflare 无法访问'
        return item
    fields = {}
    for line in body.splitlines():
        key, sep, value = line.partition('=')
        if sep:
            fields[key.strip()] = value.strip()
    raw_ip = fields.get('ip')
    item['ip'] = _ip_address(raw_ip, family)
    if raw_ip and not item['ip']:
        item['error'] = 'Cloudflare 出口地址不是 IPv%s' % ('6' if family == '6' else '4')
        return item
    item['country'] = _ip_country(fields.get('loc')) if item['ip'] else ''
    if not item['ip'] and not item['country']:
        item['error'] = 'Cloudflare 未返回地址或归属'
    return item


def _ip_source_ipinfo(family, ip=None):
    url = ('https://ipinfo.io/widget/demo/' + quote(ip, safe='')) if ip else 'https://ipinfo.io/json'
    response = _http(family, url, timeout=6)
    raw = _ip_json(response)
    data = raw.get('data') if isinstance(raw.get('data'), dict) else raw
    item = {'key': 'ipinfo', 'name': 'ipinfo.io', 'ip': '', 'country': '',
            'region': '', 'org': '', 'error': '', 'quality': {}}
    if not data:
        item['error'] = response.get('error') or 'ipinfo.io 返回异常'
        return item
    item['ip'] = _ip_address(data.get('ip') or ip, family)
    item['country'] = _ip_country(data.get('country'))
    item['region'] = ' · '.join(filter(None, (str(data.get('city') or '').strip(),
                                              str(data.get('region') or '').strip())))
    asn = data.get('asn') if isinstance(data.get('asn'), dict) else {}
    company = data.get('company') if isinstance(data.get('company'), dict) else {}
    privacy = data.get('privacy') if isinstance(data.get('privacy'), dict) else {}
    item['org'] = str(data.get('org') or asn.get('name') or company.get('name') or '').strip()
    privacy_flags = []
    for key, label in (('vpn', 'VPN'), ('proxy', '代理'), ('tor', 'Tor'),
                       ('relay', 'Relay'), ('hosting', '机房')):
        if privacy.get(key) is True:
            privacy_flags.append(label)
    hosting = bool(data.get('is_hosting') or privacy.get('hosting'))
    mobile = bool(data.get('is_mobile'))
    asn_type = str(asn.get('type') or '')
    company_type = str(company.get('type') or '')
    if mobile:
        network_type = '移动网络'
    elif hosting or asn_type == 'hosting':
        network_type = '机房/IDC'
    elif asn_type == 'isp' or company_type == 'isp':
        network_type = '家宽/ISP'
    else:
        network_type = asn_type or company_type
    item['quality'] = {
        'asn': str(asn.get('asn') or ''),
        'org': item['org'],
        'asn_type': asn_type,
        'company_type': company_type,
        'network_type': network_type,
        'hosting': hosting,
        'mobile': mobile,
        'anonymous': bool(data.get('is_anonymous')),
        'anycast': bool(data.get('is_anycast')),
        'timezone': str(data.get('timezone') or ''),
        'abuse_country': _ip_country((data.get('abuse') or {}).get('country')
                                     if isinstance(data.get('abuse'), dict) else ''),
        'privacy': {key: privacy.get(key) is True
                    for key in ('vpn', 'proxy', 'tor', 'relay', 'hosting')},
        'privacy_flags': privacy_flags,
    }
    if not item['ip'] and not item['country']:
        item['error'] = 'ipinfo.io 未返回地址或归属'
    return item


def _ip_source_ipsb(family, ip=None):
    url = ('https://api.ip.sb/geoip/' + quote(ip, safe='')) if ip else 'https://api.ip.sb/geoip'
    response = _http(family, url, timeout=6)
    data = _ip_json(response)
    item = {'key': 'ip.sb', 'name': 'ip.sb', 'ip': '', 'country': '',
            'region': '', 'org': '', 'error': ''}
    if not data:
        item['error'] = response.get('error') or 'ip.sb 返回异常'
        return item
    item['ip'] = _ip_address(data.get('ip') or ip, family)
    item['country'] = _ip_country(data.get('country_code'))
    item['region'] = ' · '.join(filter(None, (str(data.get('city') or '').strip(),
                                              str(data.get('region') or '').strip())))
    item['org'] = str(data.get('isp') or data.get('asn_organization') or '').strip()
    if not item['ip'] and not item['country']:
        item['error'] = 'ip.sb 未返回地址或归属'
    return item


def _ip_source_ipwho(family, ip=None):
    url = ('https://ipwho.is/' + quote(ip, safe='')) if ip else 'https://ipwho.is/'
    response = _http(family, url, timeout=6)
    data = _ip_json(response)
    item = {'key': 'ipwho', 'name': 'ipwho.is', 'ip': '', 'country': '',
            'region': '', 'org': '', 'error': ''}
    if not data or data.get('success') is False:
        item['error'] = response.get('error') or 'ipwho.is 返回异常'
        return item
    item['ip'] = _ip_address(data.get('ip') or ip, family)
    item['country'] = _ip_country(data.get('country_code'))
    item['region'] = ' · '.join(filter(None, (str(data.get('city') or '').strip(),
                                              str(data.get('region') or '').strip())))
    connection = data.get('connection') if isinstance(data.get('connection'), dict) else {}
    item['org'] = str(connection.get('isp') or connection.get('org') or '').strip()
    if not item['ip'] and not item['country']:
        item['error'] = 'ipwho.is 未返回地址或归属'
    return item


def _ip_risk_scamalytics(family, ip):
    if not ip:
        return {}
    try:
        response = _http(family, 'https://scamalytics.com/ip/' + quote(ip, safe=''), timeout=6)
    except Exception:
        return {}
    match = re.search(r'Fraud Score:\s*(\d{1,3})', response.get('body') or '')
    if not match:
        return {}
    score = min(100, int(match.group(1)))
    level = '低风险' if score < 20 else '中风险' if score < 50 else '高风险'
    return {'source': 'Scamalytics', 'score': score, 'level': level}


def _ip_identity_result(sources):
    """Cross-check the egress IP and country reported by independent sources."""
    rows = [dict(source) for source in sources if isinstance(source, dict)]
    addresses = []
    countries = []
    for source in rows:
        if source.get('ip') and source['ip'] not in addresses:
            addresses.append(source['ip'])
        if source.get('country') and source['country'] not in countries:
            countries.append(source['country'])
    cloudflare = next((source for source in rows
                       if source.get('key') == 'cloudflare' and source.get('ip')), None)
    primary = cloudflare or next((source for source in rows if source.get('ip')), {})
    counts = {}
    for source in rows:
        if source.get('country'):
            counts[source['country']] = counts.get(source['country'], 0) + 1
    country = (cloudflare or {}).get('country') or (
        max(counts, key=counts.get) if counts else '')
    available = sum(1 for source in rows if source.get('country'))
    address_mismatch = len(addresses) > 1
    code = 'unknown'
    label = '无法识别归属'
    if not available:
        if any(source.get('error') for source in rows):
            code, label = 'error', 'IP 识别失败'
    elif countries == ['CN']:
        code, label = 'china', '被识别为中国（CN）'
    elif 'CN' in countries:
        code, label = 'partial-china', '部分来源识别为中国（CN）'
    elif len(countries) > 1:
        code, label = 'mixed', '疑似广播（归属不一致：%s）' % ' / '.join(countries)
    elif address_mismatch:
        code, label = 'mixed', '多来源出口地址不一致（%s）' % countries[0]
    elif available < 2:
        code, label = 'single', '已识别为 %s（来源不足）' % countries[0]
    else:
        code, label = 'native', '原生（多源归属一致：%s）' % countries[0]
    notes = []
    if address_mismatch:
        notes.append('各来源看到的出口地址不一致：' + '、'.join(addresses))
    if available == 1:
        notes.append('仅 1 个来源返回归属，无法确认原生或广播')
    if code == 'china':
        notes.append('可用地理来源均将出口识别为中国')
    elif code == 'partial-china':
        notes.append('至少一个来源将出口识别为中国，其他来源归属不同')
    elif code == 'mixed' and len(countries) > 1:
        notes.append('多个来源的归属国家不一致，可能为广播 IP 或数据库偏差')
    elif code == 'native':
        notes.append('多个来源的出口地址和归属国家一致；原生判定不代表住宅 IP')
    elif code == 'error':
        notes.append('所有地理来源均不可用，请检查服务器网络或稍后重试')
    info = next((source for source in rows
                 if source.get('key') == 'ipinfo'
                 and isinstance(source.get('quality'), dict)), None)
    quality = dict(info.get('quality') or {}) if info else {}
    return {
        'address': primary.get('ip', ''),
        'addresses': addresses,
        'country': country,
        'countries': countries,
        'native': True if code == 'native' else (
            None if code in ('single', 'unknown', 'error') else False),
        'china': 'CN' in countries,
        'verdict': {'code': code, 'label': label},
        'note': '；'.join(notes),
        'quality': quality,
        'sources': rows,
    }


def _unlock_ip_identity(family):
    family = _family(family)
    cloudflare = _ip_source_cloudflare(family)
    ip = cloudflare.get('ip') or ''
    if not ip:
        for probe in (_ip_source_ipinfo, _ip_source_ipsb, _ip_source_ipwho):
            try:
                item = probe(family)
            except Exception:
                continue
            if item.get('ip'):
                ip = item['ip']
                break

    probes = (
        ('ipinfo', 'ipinfo.io', lambda: _ip_source_ipinfo(family, ip)),
        ('ip.sb', 'ip.sb', lambda: _ip_source_ipsb(family, ip)),
        ('ipwho', 'ipwho.is', lambda: _ip_source_ipwho(family, ip)),
        ('risk', 'Scamalytics', lambda: _ip_risk_scamalytics(family, ip)),
    )
    results = {}
    if ip:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            pending = {}
            for key, name, probe in probes:
                future = pool.submit(probe)
                pending[future] = (key, name)
            for future in concurrent.futures.as_completed(pending):
                key, name = pending[future]
                try:
                    results[key] = future.result()
                except Exception:
                    results[key] = {'key': key, 'name': name, 'ip': '', 'country': '',
                                    'region': '', 'org': '', 'error': '检测任务失败'}
    else:
        # The egress IP could not be confirmed; query caller-IP endpoints as a
        # last resort, but never mix those addresses into a single-IP verdict.
        for key, name, probe in (
            ('ipinfo', 'ipinfo.io', lambda: _ip_source_ipinfo(family)),
            ('ip.sb', 'ip.sb', lambda: _ip_source_ipsb(family)),
            ('ipwho', 'ipwho.is', lambda: _ip_source_ipwho(family)),
        ):
            try:
                results[key] = probe()
            except Exception:
                results[key] = {'key': key, 'name': name, 'ip': '', 'country': '',
                                'region': '', 'org': '', 'error': '检测任务失败'}

    sources = [cloudflare]
    for key, name in (('ipinfo', 'ipinfo.io'), ('ip.sb', 'ip.sb'), ('ipwho', 'ipwho.is')):
        sources.append(results.get(key) or {
            'key': key, 'name': name, 'ip': '', 'country': '',
            'region': '', 'org': '', 'error': '检测任务失败',
        })
    identity = _ip_identity_result(sources)
    risk = results.get('risk') if isinstance(results.get('risk'), dict) else {}
    if risk and ip:
        identity.setdefault('quality', {})['risk'] = risk
    return identity


def _unlock_native_label(region, local_country):
    """Compare an unlock service's region with the machine's main IP country."""
    region = _ip_country(region)
    local_country = _ip_country(local_country)
    if not region:
        return None, ''
    if region == 'CN':
        return False, '被识别为中国'
    if local_country == 'CN':
        return False, '本机被识别为中国'
    if not local_country:
        return None, ''
    if region == local_country:
        return True, '原生'
    return False, '地区不一致'


def _service(key, name, status, region='', note='', label=None):
    return {
        'key': key, 'name': name, 'status': status,
        'label': label or _STATUS_LABELS.get(status, '未识别'),
        'region': str(region or ''), 'note': str(note or ''),
    }


def _trace_region(body):
    match = re.search(r'^loc=([A-Z]{2})\s*$', body or '', re.M)
    return match.group(1) if match else ''


def _unlock_netflix(family):
    first = _http(family, 'https://www.netflix.com/title/81280792')
    second = _http(family, 'https://www.netflix.com/title/70143836')
    if not first['body'] and not second['body']:
        return _service('netflix', 'Netflix', 'error', note=first['error'])
    url_match = re.search(r'netflix\.com/([a-z]{2})/', first['url'] or second['url'])
    region = url_match.group(1).upper() if url_match else ''
    if not region:
        body = first['body'] or second['body']
        locale = re.search(r'property="og:locale"\s+content="[A-Za-z]{2}[-_]([A-Za-z]{2})"', body)
        if not locale:
            locale = re.search(r'"browserLocale"\s*:\s*"[a-z]{2}[-_]([A-Z]{2})"', body)
        if locale:
            region = locale.group(1).upper()
    oh_first = 'Oh no!' in first['body']
    oh_second = 'Oh no!' in second['body']
    if first['body'] and second['body']:
        if oh_first and oh_second:
            return _service('netflix', 'Netflix', 'partial', region, '两个测试片源均受限', '仅自制/受限')
        if not oh_first or not oh_second:
            return _service('netflix', 'Netflix', 'yes', region)
        return _service('netflix', 'Netflix', 'no', region)
    body = first['body'] or second['body']
    if 'Oh no!' in body:
        return _service('netflix', 'Netflix', 'partial', region, '片源不可用', '仅自制/受限')
    return _service('netflix', 'Netflix', 'yes', region)


def _unlock_youtube(family):
    page = _http(
        family, 'https://www.youtube.com/premium',
        headers=('Accept-Language: en-US,en;q=0.9',),
    )
    body = page['body']
    if not body:
        return _service('youtube', 'YouTube Premium', 'error', note=page['error'])
    region = ''
    match = re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', body)
    if match:
        region = match.group(1)
    if 'www.google.cn' in body:
        return _service('youtube', 'YouTube Premium', 'no', 'CN')
    if 'Premium is not available in your country' in body:
        return _service('youtube', 'YouTube Premium', 'no', region)
    if 'ad-free' in body or region:
        return _service('youtube', 'YouTube Premium', 'yes', region)
    return _service('youtube', 'YouTube Premium', 'unknown', region)


def _unlock_prime(family):
    page = _http(family, 'https://www.primevideo.com')
    body = page['body']
    if not body:
        return _service('prime', 'Prime Video', 'error', note=page['error'])
    url = page['url'] or ''
    if 'servicerestricted' in url or 'unavailable' in url:
        return _service('prime', 'Prime Video', 'no')
    match = re.search(r'"currentTerritory"\s*:\s*"([A-Z]{2})"', body)
    if not match:
        match = re.search(r'"recordTerritory"\s*:\s*"([A-Z]{2})"', body)
    if match:
        return _service('prime', 'Prime Video', 'yes', match.group(1))
    return _service('prime', 'Prime Video', 'no')


def _unlock_disney(family):
    page = _http(family, 'https://www.disneyplus.com/')
    body = page['body']
    if not body:
        return _service('disney', 'Disney+', 'error', note=page['error'])
    url = (page['url'] or '').lower()
    if 'unavailable' in url or 'preview' in url or page['code'] in (403, 451):
        return _service('disney', 'Disney+', 'no')
    if page['code'] == 200:
        match = re.search(r'disneyplus\.com/([a-z]{2})-([a-z]{2})', url)
        region = match.group(2).upper() if match else ''
        if not region:
            for pattern in (r'"location"\s*:\s*"([A-Za-z]{2})"',
                            r'"countryCode"\s*:\s*"([A-Za-z]{2})"'):
                found = re.search(pattern, body)
                if found:
                    region = found.group(1).upper()
                    break
        return _service('disney', 'Disney+', 'yes', region)
    return _service('disney', 'Disney+', 'unknown')


def _unlock_chatgpt(family):
    api = _http(
        family, 'https://api.openai.com/compliance/cookie_requirements',
        headers=(
            'Authorization: Bearer null',
            'Origin: https://platform.openai.com',
            'Referer: https://platform.openai.com/',
            'Content-Type: application/json',
        ),
    )
    app = _http(family, 'https://ios.chat.openai.com/')
    trace = _http(family, 'https://chat.openai.com/cdn-cgi/trace', timeout=5)
    region = _trace_region(trace['body'])
    if not api['body'] and not app['body']:
        return _service('chatgpt', 'ChatGPT', 'error', region, api['error'] or app['error'])
    unsupported = 'unsupported_country' in api['body']
    vpn = 'VPN' in app['body']
    if unsupported and vpn:
        return _service('chatgpt', 'ChatGPT', 'no', region)
    if unsupported:
        return _service('chatgpt', 'ChatGPT', 'partial', region, '网页端受限', '仅 App')
    if vpn:
        return _service('chatgpt', 'ChatGPT', 'partial', region, 'App 端受限', '仅网页')
    return _service('chatgpt', 'ChatGPT', 'yes', region)


def _unlock_claude(family):
    api = _http(family, 'https://api.anthropic.com/v1/messages', timeout=7)
    trace = _http(family, 'https://claude.ai/cdn-cgi/trace', timeout=5)
    region = _trace_region(trace['body'])
    if region in ('CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU'):
        return _service('claude', 'Claude', 'no', region)
    if api['code'] in (400, 401, 405):
        return _service('claude', 'Claude', 'yes', region)
    if api['code'] == 403:
        return _service('claude', 'Claude', 'no', region)
    if not api['code'] and not region:
        return _service('claude', 'Claude', 'error', note='网络请求失败')
    return _service('claude', 'Claude', 'unknown', region)


def _unlock_grok(family):
    api = _http(family, 'https://api.x.ai/v1/models', timeout=7)
    trace = _http(family, 'https://grok.com/cdn-cgi/trace', timeout=5)
    region = _trace_region(trace['body'])
    if region in ('CN', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU'):
        return _service('grok', 'Grok', 'no', region)
    if api['code'] in (200, 400, 401):
        return _service('grok', 'Grok', 'yes', region)
    if api['code'] == 403:
        return _service('grok', 'Grok', 'no', region)
    if not api['code'] and not region:
        return _service('grok', 'Grok', 'error', note='网络请求失败')
    return _service('grok', 'Grok', 'unknown', region)


def _unlock_reddit(family):
    page = _http(family, 'https://www.reddit.com/', timeout=7)
    if not page['body']:
        return _service('reddit', 'Reddit', 'error', note=page['error'])
    region = ''
    match = re.search(r'country="([A-Za-z]{2})"', page['body'])
    if not match:
        match = re.search(r'"country(?:Code)?"\s*:\s*"([A-Za-z]{2})"', page['body'])
    if match:
        region = match.group(1).upper()
    if page['code'] == 200:
        return _service('reddit', 'Reddit', 'yes', region)
    if page['code'] in (403, 451):
        return _service('reddit', 'Reddit', 'no', region)
    return _service('reddit', 'Reddit', 'unknown', region)


def _unlock_tiktok(family):
    page = _http(family, 'https://www.tiktok.com/', timeout=7)
    body = page['body']
    if not body:
        return _service('tiktok', 'TikTok', 'error', note=page['error'])
    region = ''
    for pattern in (
        r'"region"\s*:\s*"([A-Za-z]{2})"',
        r'"regionCode"\s*:\s*"([A-Za-z]{2})"',
        r'countryCode["\']?\s*[:=]\s*["\']([A-Za-z]{2})',
    ):
        match = re.search(pattern, body)
        if match:
            region = match.group(1).upper()
            break
    lowered = body.lower()
    if page['code'] in (403, 451) or 'not available in your region' in lowered:
        return _service('tiktok', 'TikTok', 'no', region)
    if region:
        return _service('tiktok', 'TikTok', 'yes', region)
    if page['code'] == 200:
        return _service('tiktok', 'TikTok', 'yes')
    return _service('tiktok', 'TikTok', 'unknown', region)


def _unlock_gemini(family):
    page = _http(
        family, 'https://gemini.google.com/app',
        headers=('Accept-Language: en-US,en;q=0.9',
                 'Cookie: CONSENT=YES+cb.20220301-11-p0.en+FX+700'),
        timeout=7,
    )
    if not page['body']:
        return _service('gemini', 'Gemini', 'error', note=page['error'])
    url = (page['url'] or '').lower()
    if page['code'] in (403, 451) or 'google.cn' in url or 'support.google.com' in url or 'unavailable' in url:
        return _service('gemini', 'Gemini', 'no', 'CN' if 'google.cn' in url else '')
    if 'google.com/sorry' in url or page['code'] == 429:
        return _service('gemini', 'Gemini', 'partial', note='需要人机验证', label='需验证')
    if page['code'] == 200:
        return _service('gemini', 'Gemini', 'yes')
    return _service('gemini', 'Gemini', 'unknown')


UNLOCK_SERVICES = (
    ('netflix', 'Netflix', _unlock_netflix),
    ('youtube', 'YouTube Premium', _unlock_youtube),
    ('prime', 'Prime Video', _unlock_prime),
    ('disney', 'Disney+', _unlock_disney),
    ('chatgpt', 'ChatGPT', _unlock_chatgpt),
    ('claude', 'Claude', _unlock_claude),
    ('grok', 'Grok', _unlock_grok),
    ('gemini', 'Gemini', _unlock_gemini),
    ('reddit', 'Reddit', _unlock_reddit),
    ('tiktok', 'TikTok', _unlock_tiktok),
)


def run_unlock(family='4', ipv6_allowed=True):
    family = _family(family)
    if family == '6' and not ipv6_allowed:
        raise ValueError('IPv6 开关未开启，无法进行 IPv6 IP 解锁检测')
    with _test_lock():
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
            identity = pool.submit(_unlock_ip_identity, family)
            pending = {}
            for key, name, check in UNLOCK_SERVICES:
                future = pool.submit(check, family)
                pending[future] = (key, name)
            for future in concurrent.futures.as_completed(pending):
                key, name = pending[future]
                try:
                    results[key] = future.result()
                except Exception:
                    results[key] = _service(key, name, 'error', note='检测任务失败')
            try:
                ip_identity = identity.result()
            except Exception:
                ip_identity = _ip_identity_result([])
        services = []
        for key, name, _check in UNLOCK_SERVICES:
            services.append(results.get(key) or _service(key, name, 'error', note='检测任务失败'))
        local_country = ip_identity.get('country') or next(
            iter(ip_identity.get('countries') or []), '')
        for service in services:
            region = _ip_country(service.get('region')) or service.get('region') or ''
            region_source = 'service' if region else ''
            if not region and local_country and service.get('status') != 'error':
                region = local_country
                region_source = 'local'
            service['region'] = region
            service['region_source'] = region_source
            if service.get('status') == 'error':
                native, native_label = None, ''
            elif service.get('status') in ('yes', 'partial'):
                native, native_label = _unlock_native_label(region, local_country)
            elif region == 'CN':
                native, native_label = False, '被识别为中国'
            elif local_country == 'CN':
                native, native_label = False, '本机被识别为中国'
            else:
                native, native_label = None, ''
            service['native'] = native
            service['native_label'] = native_label
        result = {
            'kind': 'unlock', 'at': int(time.time()), 'family': family,
            'ip': ip_identity, 'local_country': local_country, 'services': services,
        }
        _append_history('unlock', result)
        return result
