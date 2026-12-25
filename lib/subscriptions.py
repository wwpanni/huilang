"""User-scoped subscriptions. Store grants with their owner, never bearer URLs."""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
import urllib.request
from pathlib import Path


MAX_TEMPLATE_BYTES = 256 * 1024
_ACL4SSR = 'https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/'
HUILANG_TEMPLATE = r"""[custom]
; HuiLang 订阅模板（由 汇聚订阅.yaml 转换）
; 可直接在 HuiLang 后台「系统管理 → 订阅模板」中选择「HuiLang模板」使用。
; 当前 HuiLang 生成的是 classical/text 规则集，因此这里使用声明为 classical 的文本规则列表。
; 如果 git.6666519.xyz 镜像不可用，可将下面 URL 中的
;   https://git.6666519.xyz/https://raw.githubusercontent.com/
; 替换为
;   https://raw.githubusercontent.com/
; 原配置中的机场 proxy-providers（B-PPFlight / C-desivps / D-CF优选）无法通过 HuiLang 订阅注入，已省略。

[proxy_groups]
custom_proxy_group=🚀 节点选择`select`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(拒绝)).)*$
custom_proxy_group=🔯 故障转移`fallback`^((?!(🎯全球直连|5x|直连|拒绝)).)*$`http://www.gstatic.com/generate_204`300,,20
custom_proxy_group=♻️ 自动选择`url-test`^((?!(🎯全球直连|5x|直连|拒绝)).)*$`http://www.gstatic.com/generate_204`300,,20
custom_proxy_group=⚖️ 负载均衡散列`load-balance`.*`http://www.gstatic.com/generate_204`300
custom_proxy_group=自建代理`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=自建直连`select`[]DIRECT`[]🚀 节点选择`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=广告净化`select`[]REJECT`[]DIRECT`^((?!(🎯全球直连)).)*$
custom_proxy_group=steamCN`select`[]DIRECT`[]🚀 节点选择`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=steam`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=Telegram`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=YouTube`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=GitHub`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=docker`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=rockstar`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=cloudflare`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=TikTok`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=instagram`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=NETFLIX`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=PayPal`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=ChatGPT`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=Google`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=twitter`select`[]🚀 节点选择`[]DIRECT`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=微软`select`[]DIRECT`[]🚀 节点选择`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=苹果服务`select`[]DIRECT`[]🚀 节点选择`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$
custom_proxy_group=漏网之鱼`select`[]DIRECT`[]🚀 节点选择`[]🔯 故障转移`[]♻️ 自动选择`[]⚖️ 负载均衡散列`^((?!(🎯全球直连)).)*$

[rules]
ruleset=自建直连,https://git.6666519.xyz/https://raw.githubusercontent.com/wwpanni/clashdingyue/refs/heads/main/zhilian.list
ruleset=自建代理,https://git.6666519.xyz/https://raw.githubusercontent.com/wwpanni/clashdingyue/refs/heads/main/daili.list
ruleset=广告净化,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Advertising/Advertising.list
ruleset=steamCN,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/SteamCN/SteamCN.list
ruleset=steam,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Steam/Steam.list
ruleset=Telegram,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Telegram/Telegram.list
ruleset=YouTube,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/YouTube/YouTube.list
ruleset=GitHub,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/GitHub/GitHub.list
ruleset=docker,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Docker/Docker.list
ruleset=rockstar,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Rockstar/Rockstar.list
ruleset=cloudflare,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Cloudflare/Cloudflare.list
ruleset=TikTok,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/TikTok/TikTok.list
ruleset=instagram,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Instagram/Instagram.list
ruleset=NETFLIX,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Netflix/Netflix.list
ruleset=PayPal,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/PayPal/PayPal.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Anthropic/Anthropic.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Claude/Claude.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Gemini/Gemini.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/BardAI/BardAI.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Copilot/Copilot.list
ruleset=ChatGPT,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Civitai/Civitai.list
ruleset=Google,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Google/Google.list
ruleset=twitter,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Twitter/Twitter.list
ruleset=微软,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OneDrive/OneDrive.list
ruleset=微软,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Microsoft/Microsoft.list
ruleset=苹果服务,https://git.6666519.xyz/https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Apple/Apple.list
ruleset=漏网之鱼,[]FINAL
"""
BUILTIN_TEMPLATE_CONTENTS = {
    'huilang': HUILANG_TEMPLATE,
}
BUILTIN_TEMPLATES = [
    {
        'key': 'online',
        'name': 'ACL4SSR 标准版',
        'description': '常用分流规则，适合大多数场景',
        'url': _ACL4SSR + 'ACL4SSR_Online.ini',
    },
    {
        'key': 'full',
        'name': 'ACL4SSR 完整版',
        'description': '包含更多媒体、游戏与 AI 分流',
        'url': _ACL4SSR + 'ACL4SSR_Online_Full.ini',
    },
    {
        'key': 'mini',
        'name': 'ACL4SSR 精简版',
        'description': '规则更少，占用更低',
        'url': _ACL4SSR + 'ACL4SSR_Online_Mini.ini',
    },
    {
        'key': 'noauto',
        'name': 'ACL4SSR 无自动选择',
        'description': '不创建自动测速分组',
        'url': _ACL4SSR + 'ACL4SSR_Online_NoAuto.ini',
    },
    {
        'key': 'full_noauto',
        'name': 'ACL4SSR 完整版（无自动选择）',
        'description': '完整分流，但不创建自动测速分组',
        'url': _ACL4SSR + 'ACL4SSR_Online_Full_NoAuto.ini',
    },
    {
        'key': 'huilang',
        'name': 'HuiLang模板',
        'description': '自建直连/代理 + 常用媒体与 AI 分流（后台内置）',
        'url': 'builtin://huilang',
        'builtin': True,
    },
]


def builtin_template(key):
    key = (key or '').strip()
    return next((item for item in BUILTIN_TEMPLATES if item['key'] == key), None)


def builtin_template_content(key):
    key = (key or '').strip()
    if key not in BUILTIN_TEMPLATE_CONTENTS:
        raise ValueError('未知的内置模板')
    return BUILTIN_TEMPLATE_CONTENTS[key]


def server_host(host):
    """Accept a domain or a usable IPv4 address, never a URL or installer placeholder."""
    if not host:
        return ''
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if len(host) <= 253 and re.fullmatch(r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}', host):
            return host
    else:
        if ip.version == 4 and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
            return str(ip)
    return ''


_CLASH_CLIENT_UA = re.compile(
    r'(clash|mihomo|openclash|clashmeta|clash-verge|clashx|stash|flclash)',
    re.I,
)


def resolve_format(requested, user_agent=''):
    """Resolve an explicit format, or detect Clash clients from User-Agent."""
    requested = (requested or '').strip().lower()
    if requested in ('clash', 'base64'):
        return requested
    if requested in ('', 'auto'):
        return 'clash' if _CLASH_CLIENT_UA.search(user_agent or '') else 'base64'
    return None


def userinfo_header(upload=0, download=0, total=0, expire=0):
    """Build the standard Subscription-Userinfo response header value."""
    def number(value):
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0

    return 'upload=%d; download=%d; total=%d; expire=%d' % (
        number(upload), number(download), number(total), number(expire),
    )


def proxy_yaml(proxies):
    # JSON-quoted strings are YAML scalars too. In particular, preserve leading
    # zeroes in short IDs and prevent names/newlines becoming extra YAML keys.
    lines = ['proxies:']
    for proxy in proxies:
        lines.append('  - name: ' + json.dumps(proxy['name'], ensure_ascii=False))
        for key, value in proxy.items():
            if key == 'name':
                continue
            if isinstance(value, dict):
                lines.append(f'    {key}:')
                for subkey, item in value.items():
                    lines.append(f'      {subkey}: ' + json.dumps(item, ensure_ascii=False))
            else:
                lines.append(f'    {key}: ' + json.dumps(value, ensure_ascii=False))
    return '\n'.join(lines) + '\n'


def _match_nodes(names, pattern):
    try:
        rx = re.compile(pattern)
    except re.error:
        return []
    return [name for name in names if rx.search(name)]


def parse_template(text, node_names=()):
    """Parse an ACL4SSR/subconverter .ini template into Mihomo config parts."""
    groups = []
    rules = []
    rule_targets = []
    providers = []
    provider_by_url = {}

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith((';', '#', '[')):
            continue
        if line.startswith('ruleset='):
            value = line[len('ruleset='):]
            if ',' not in value:
                continue
            group, target = (part.strip() for part in value.split(',', 1))
            if not group or not target:
                continue
            if target.startswith('[]'):
                body = target[2:].strip()
                if not body:
                    continue
                if body.upper() in ('FINAL', 'MATCH'):
                    rules.append('MATCH,' + group)
                else:
                    rules.append(body + ',' + group)
                rule_targets.append(group)
            elif re.match(r'^https?://', target, re.I):
                if target not in provider_by_url:
                    provider = 'hl_rule_%d' % (len(providers) + 1)
                    provider_by_url[target] = provider
                    providers.append({'name': provider, 'url': target})
                rules.append('RULE-SET,%s,%s' % (provider_by_url[target], group))
                rule_targets.append(group)
        elif line.startswith('custom_proxy_group='):
            value = line[len('custom_proxy_group='):]
            parts = [part.strip() for part in value.split('`')]
            if len(parts) < 3 or not parts[0] or not parts[1]:
                continue
            name, group_type = parts[0], parts[1]
            options = parts[2:]
            group = {'name': name, 'type': group_type}
            if group_type in ('url-test', 'fallback', 'load-balance'):
                pattern = options[0] if options and options[0] else '.*'
                url = options[1] if len(options) > 1 and options[1] else 'http://www.gstatic.com/generate_204'
                settings = options[2] if len(options) > 2 else ''
                numbers = [int(item) for item in settings.split(',') if item.strip().isdigit()]
                group['proxies'] = _match_nodes(node_names, pattern) or ['DIRECT']
                group['url'] = url
                group['interval'] = numbers[0] if numbers else 300
                if group_type == 'url-test':
                    group['tolerance'] = numbers[-1] if len(numbers) > 1 else 50
                if group_type == 'load-balance':
                    group['strategy'] = 'consistent-hashing'
            else:
                # ACL4SSR uses select; treat other unknown group types as select.
                group['type'] = 'select'
                refs = []
                for item in options:
                    if not item:
                        continue
                    if item.startswith('[]'):
                        ref = item[2:].strip()
                        if ref and ref not in refs:
                            refs.append(ref)
                    else:
                        for node in _match_nodes(node_names, item):
                            if node not in refs:
                                refs.append(node)
                group['proxies'] = refs or ['DIRECT']
            groups.append(group)

    group_names = {group['name'] for group in groups}
    builtins = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'}
    known = group_names | builtins | set(node_names)
    for group in groups:
        group['proxies'] = [name for name in group['proxies'] if name in known]
        if not group['proxies']:
            group['proxies'] = ['DIRECT']
    for target in rule_targets:
        if target not in group_names and target not in builtins:
            raise ValueError('模板规则引用了不存在的策略组：%s' % target)
    return {'groups': groups, 'rules': rules, 'rule_providers': providers}


def fetch_template(url):
    url = (url or '').strip()
    if not re.match(r'^https?://', url, re.I):
        raise ValueError('模板链接必须以 http:// 或 https:// 开头')
    request = urllib.request.Request(url, headers={'User-Agent': 'HuiLang subscription template'})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = response.read(MAX_TEMPLATE_BYTES + 1)
    except Exception as exc:
        raise RuntimeError('模板下载失败：%s' % exc) from exc
    if len(data) > MAX_TEMPLATE_BYTES:
        raise ValueError('模板文件超过 256 KB，未保存')
    try:
        return data.decode('utf-8-sig')
    except UnicodeDecodeError:
        return data.decode('gb18030', errors='replace')


def load_template_settings(path):
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get('content'), str):
        return {}
    return data


def template_text(path):
    content = load_template_settings(path).get('content', '')
    return content if content else HUILANG_TEMPLATE


def template_summary(path):
    data = load_template_settings(path)
    is_default = not data.get('url') and not data.get('content')
    if is_default:
        data = {
            'url': 'builtin://huilang',
            'content': HUILANG_TEMPLATE,
            'updated_at': 0,
        }
    summary = {
        'url': data.get('url', ''),
        'updated_at': data.get('updated_at', 0),
        'preset': '',
        'default': is_default,
        'group_count': 0,
        'rule_count': 0,
        'rule_provider_count': 0,
        'groups': [],
        'rules': [],
        'presets': BUILTIN_TEMPLATES,
    }
    if summary['url']:
        summary['preset'] = next(
            (item['key'] for item in BUILTIN_TEMPLATES if item['url'] == summary['url']),
            'custom',
        )
    content = data.get('content', '')
    if content:
        try:
            parsed = parse_template(content, ['node'])
        except ValueError as exc:
            summary['error'] = str(exc)
        else:
            summary.update(
                group_count=len(parsed['groups']),
                rule_count=len(parsed['rules']),
                rule_provider_count=len(parsed['rule_providers']),
                groups=[group['name'] for group in parsed['groups']],
                rules=parsed['rules'][:50],
            )
    return summary


def save_template_settings(path, url, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {'url': url, 'content': content, 'updated_at': int(time.time())}
    fd, temp = tempfile.mkstemp(prefix='.subscription-template.', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(data, handle, ensure_ascii=False)
        os.chmod(temp, 0o644)
        os.replace(temp, path)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _default_groups(names):
    used = set(names)

    def unique(name):
        candidate = name
        while candidate in used:
            candidate += ' (策略)'
        used.add(candidate)
        return candidate

    select_name = unique('🚀 节点选择')
    auto_name = unique('♻️ 自动选择')
    fallback_name = unique('🔯 故障转移')
    return [
        {'name': select_name, 'type': 'select',
         'proxies': [auto_name, fallback_name, 'DIRECT', *names]},
        {'name': auto_name, 'type': 'url-test', 'proxies': list(names),
         'url': 'http://www.gstatic.com/generate_204', 'interval': 300, 'tolerance': 50},
        {'name': fallback_name, 'type': 'fallback', 'proxies': list(names),
         'url': 'http://www.gstatic.com/generate_204', 'interval': 300},
    ]


def _default_rules(select_name):
    return [
        'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
        'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
        'DOMAIN-SUFFIX,cn,DIRECT',
        'DOMAIN-SUFFIX,local,DIRECT',
        'MATCH,' + select_name,
    ]


def _groups_yaml(groups):
    lines = ['proxy-groups:']
    for group in groups:
        lines.append('  - name: ' + json.dumps(group['name'], ensure_ascii=False))
        lines.append('    type: ' + json.dumps(group['type'], ensure_ascii=False))
        lines.append('    proxies:')
        for name in group['proxies']:
            lines.append('      - ' + json.dumps(name, ensure_ascii=False))
        if group['type'] in ('url-test', 'fallback', 'load-balance'):
            lines.append('    url: ' + json.dumps(group.get('url', 'http://www.gstatic.com/generate_204'), ensure_ascii=False))
            lines.append('    interval: ' + json.dumps(int(group.get('interval', 300))))
        if group['type'] == 'url-test':
            lines.append('    tolerance: ' + json.dumps(int(group.get('tolerance', 50))))
        if group['type'] == 'load-balance':
            lines.append('    strategy: ' + json.dumps(group.get('strategy', 'consistent-hashing'), ensure_ascii=False))
    return lines


def clash_config(proxies, template=''):
    """Return a complete Mihomo config: proxies, policy groups and rules.

    The subscription endpoint used to return only a ``proxies:`` block, which
    OpenClash users had to merge into their own template.  A complete config
    can be imported as-is while proxy-provider users still ignore the extra
    keys and read only ``proxies``.
    """
    prepared = []
    for proxy in proxies:
        if proxy.get('type') == 'vless' and isinstance(proxy.get('reality-opts'), dict):
            proxy = dict(proxy)
            reality = dict(proxy['reality-opts'])
            # Xray-core >= v26.9.8 rejects REALITY ClientHello without the
            # X25519MLKEM768 key share.  Keep the option in subscription YAML
            # so a directly imported config works with current servers.
            reality['support-x25519mlkem768'] = True
            proxy['reality-opts'] = reality
        prepared.append(proxy)
    proxies = prepared
    names = [proxy['name'] for proxy in proxies]

    groups = None
    rules = None
    providers = []
    if template and template.strip():
        try:
            parsed = parse_template(template, names)
        except ValueError:
            parsed = None
        if parsed and parsed['groups'] and parsed['rules']:
            groups = parsed['groups']
            rules = parsed['rules']
            providers = parsed['rule_providers']
    if groups is None:
        groups = _default_groups(names)
        rules = _default_rules(groups[0]['name'])

    lines = [proxy_yaml(proxies).rstrip('\n')]
    lines += _groups_yaml(groups)
    if providers:
        lines.append('rule-providers:')
        for provider in providers:
            lines.append('  ' + json.dumps(provider['name'], ensure_ascii=False) + ':')
            lines.append('    type: "http"')
            lines.append('    behavior: "classical"')
            lines.append('    format: "text"')
            lines.append('    url: ' + json.dumps(provider['url'], ensure_ascii=False))
            lines.append('    interval: 86400')
    lines.append('rules:')
    for rule in rules:
        lines.append('  - ' + json.dumps(rule, ensure_ascii=False))
    lines += [
        'mode: rule',
        'mixed-port: 7890',
        'allow-lan: false',
        'log-level: info',
    ]
    return '\n'.join(lines) + '\n'


def token(secret, grant_id):
    # Use an independent domain from Flask's signed sessions. Authenticate the
    # random selector before doing any disk I/O on the public endpoint.
    msg = ('huilang:subscription:v1:' + grant_id).encode('ascii')
    return grant_id + hmac.new(secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()


def verified_id(secret, value):
    if re.fullmatch(r'[0-9a-f]{96}', value) and hmac.compare_digest(value, token(secret, value[:32])):
        return value[:32]
    return None


def binding_key(binding):
    return f"{binding['proto']}:{binding['node']}"


def issue(user, requested, available):
    """Create once per scope. A fixed set is never implicitly promoted to 'all'."""
    if user.get('disabled') or not available:
        raise ValueError('用户已暂停或没有可订阅的节点')
    if requested == 'all':
        scope = 'all'
    elif (isinstance(requested, list) and requested and len(requested) <= len(available)
          and all(isinstance(k, str) and k in available for k in requested)):
        scope = sorted(set(requested))
    else:
        raise ValueError('请重新选择当前可用的节点')
    grants = user.setdefault('subscriptions', [])
    for grant in grants:
        if grant['nodes'] == scope:
            return grant['id'], False
    if len(grants) >= 20:
        raise ValueError('每位用户最多保留 20 条订阅，请先撤销不再使用的链接')
    grant_id = secrets.token_hex(16)
    grants.append({'id': grant_id, 'nodes': scope})
    return grant_id, True


def revoke(user, grant_id):
    for grant in user.get('subscriptions', []):
        if grant['id'] == grant_id:
            user['subscriptions'].remove(grant)
            return
    raise ValueError('订阅不存在或已撤销，请重新打开窗口')


def prune(user, bound=None):
    """Unbinding is final for fixed selections, even if a port is reused later."""
    if not user.get('subscriptions'):
        return
    if bound is None:
        bound = {binding_key(b) for b in user['bindings']}
    for grant in user['subscriptions']:
        if grant['nodes'] != 'all':
            grant['nodes'] = [k for k in grant['nodes'] if k in bound]
    user['subscriptions'] = [g for g in user['subscriptions'] if g['nodes']]


def resolve(users, grant_id):
    """Always intersect a grant with the current user's authoritative bindings."""
    for user in users:
        if user.get('disabled'):
            continue
        for grant in user.get('subscriptions', []):
            if grant['id'] != grant_id:
                continue
            keys = grant['nodes']
            if keys == 'all':
                return user
            if isinstance(keys, list):
                selected = set(keys)
                return dict(user, bindings=[b for b in user['bindings'] if binding_key(b) in selected])
    return None
