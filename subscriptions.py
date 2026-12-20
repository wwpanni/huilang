"""User-scoped subscriptions. Store grants with their owner, never bearer URLs."""

import hashlib
import hmac
import ipaddress
import json
import re
import secrets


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


def clash_config(proxies):
    """Return a complete Mihomo config: proxies, policy groups and basic rules.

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

    lines = [proxy_yaml(proxies).rstrip('\n')]
    lines += [
        'proxy-groups:',
        '  - name: ' + json.dumps(select_name, ensure_ascii=False),
        '    type: select',
        '    proxies:',
    ]
    for name in [auto_name, fallback_name, 'DIRECT', *names]:
        lines.append('      - ' + json.dumps(name, ensure_ascii=False))
    for group, group_type in ((auto_name, 'url-test'), (fallback_name, 'fallback')):
        lines += [
            '  - name: ' + json.dumps(group, ensure_ascii=False),
            '    type: ' + group_type,
            '    proxies:',
        ]
        for name in names:
            lines.append('      - ' + json.dumps(name, ensure_ascii=False))
        lines += [
            '    url: "http://www.gstatic.com/generate_204"',
            '    interval: 300',
        ]
        if group_type == 'url-test':
            lines.append('    tolerance: 50')
    lines.append('rules:')
    for rule in (
        'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
        'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
        'DOMAIN-SUFFIX,cn,DIRECT',
        'DOMAIN-SUFFIX,local,DIRECT',
        'MATCH,' + select_name,
    ):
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
