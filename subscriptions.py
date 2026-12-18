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
