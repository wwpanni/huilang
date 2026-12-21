"""Main-panel traffic ledger. Only the collector supplies port counter samples.

Independent per-node and per-account totals share one baseline per listener.
Never distribute one port's bytes among multiple or unverified accounts.
"""

import contextlib
import fcntl
import json
import os

import port_usage

TRAFFIC_PATH = "/usr/local/etc/xray/traffic_totals.json"
LOCK_PATH = "/usr/local/etc/xray/.traffic.lock"
HY2_NODES_PATH = "/usr/local/etc/xray/hy2_nodes.json"
CONFIG_PATH = "/usr/local/etc/xray/config.json"
USERS_PATH = "/usr/local/etc/xray/users.json"


@contextlib.contextmanager
def _locked(suffix=''):
    """File lock so the collector process and web app never write
    traffic_totals.json at the same time and corrupt it."""
    os.makedirs(os.path.dirname(LOCK_PATH), exist_ok=True)
    with open(LOCK_PATH + suffix, "a") as lockf:
        fcntl.flock(lockf, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lockf, fcntl.LOCK_UN)


def user_key(name):
    """Keep the legacy reserved prefix so existing accounts keep their keys."""
    if name.endswith('_hy2') or name.startswith(('fwd:', 'user:')):
        return 'user:' + name.encode('utf-8').hex()
    return name


def _user_maps(users=None):
    """Resolve protocol logins to account keys; never choose between duplicates."""
    try:
        if users is None:
            with open(USERS_PATH) as f:
                users = json.load(f)['users']
        vless, hy2 = {}, {}
        for u in users:
            name = u['name']
            key = user_key(name)
            login = u.get('hy2_name') or name
            vless[name] = key if name not in vless else None
            hy2[login] = key + '_hy2' if login not in hy2 else None
        return ({k: v for k, v in vless.items() if v is not None},
                {k: v for k, v in hy2.items() if v is not None})
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None, {}


def _records(value):
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError('invalid record list')
    return value


def _name(value):
    if not isinstance(value, str) or not value:
        raise ValueError('invalid name')
    return value


def _bindings(users):
    bound = {}
    for user in users:
        _name(user['name'])
        for field in ('hy2_name', 'uuid'):
            if user.get(field) is not None and not isinstance(user[field], str):
                raise ValueError('invalid account identity')
        if not isinstance(user.get('disabled', False), bool):
            raise ValueError('invalid user state')
        for binding in _records(user.get('bindings', [])):
            key = (_name(binding['proto']), str(binding['node']))
            if not user.get('disabled'):
                bound.setdefault(key, []).append(user)
    return bound


def _port(value):
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError('invalid port')
    return value


def _main_ports(inbounds, hy2_nodes, users):
    bound = _bindings(users)
    vless, aliases = _user_maps(users)
    if vless is None:
        raise ValueError('invalid user map')
    ports, seen, listeners = {}, set(), set()

    def add(kind, port, tag, clients):
        proto = 'tcp' if kind == 'vless' else 'udp'
        node = kind + ':' + tag
        if node in seen or (proto, port) in listeners:
            raise ValueError('duplicate listener or node')
        seen.add(node)
        listeners.add((proto, port))
        if not clients:
            return
        # Both configs must independently say exactly one active user. Do
        # not filter unknown logins first: they also share the same counter.
        key = (kind, str(port) if kind == 'vless' else tag)
        matches = bound.get(key, ())
        field = 'email' if kind == 'vless' else 'name'
        logins = sorted((c.get(field) or '', c.get('id') or '') for c in clients)
        if any(not isinstance(value, str) for pair in logins for value in pair):
            raise ValueError('invalid client identity')
        account, uid = None, ''
        if len(logins) == len(matches) == 1:
            login, client_id = logins[0]
            user = matches[0]
            uid = user.get('uuid') or ''
            target = vless.get(user['name'])
            if kind == 'vless':
                if vless.get(login) == target and (not client_id or not uid or client_id == uid):
                    account = target
            elif target and aliases.get(login) == target + '_hy2':
                account = aliases[login]
        # Include the actual user set (in a stable order), not just its size.
        # Only this digest, not names or credentials, is stored in nft rules.
        owner = port_usage.identity('main', proto, port, node, account, uid, logins)
        ports[proto, port] = (owner, node, account)

    for inbound in inbounds:
        if _name(inbound['protocol']) == 'vless':
            add('vless', _port(inbound['port']), _name(inbound['tag']),
                _records(inbound['settings']['clients']))
    for node in hy2_nodes:
        if not isinstance(node.get('enabled', True), bool):
            raise ValueError('invalid node state')
        if node.get('enabled', True):
            add('hy2', _port(node['port']), _name(node['id']), _records(node['users']))
    return ports


def main_ports():
    """Return (protocol, port) -> (owner hash, node key, optional account key).

    A read/parse failure must abort the entire sync, never look like a request
    to remove existing counters. Only explicitly empty inventories mean idle.
    """
    try:
        with open(CONFIG_PATH) as f:
            inbounds = _records(json.load(f)['inbounds'])
        with open(HY2_NODES_PATH) as f:
            hy2_nodes = _records(json.load(f))
        with open(USERS_PATH) as f:
            users = _records(json.load(f)['users'])
        return _main_ports(inbounds, hy2_nodes, users)
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise RuntimeError('主面板节点或用户配置读取失败，未同步端口计数器') from exc


def _legacy_hy2_key(name):
    return name if name.endswith('_hy2') else name + '_hy2'


def _load_store_nolock():
    try:
        with open(TRAFFIC_PATH) as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    if not isinstance(data, dict):
        raise ValueError('Unrecognized traffic totals format')
    # A legacy entry is always a dict, even for an account named 'version'.
    if data.get('version') == 2:
        if not all(isinstance(data.get(section), dict) for section in ('accounts', 'nodes')):
            raise ValueError('Unrecognized traffic totals format')
        return data
    if not all(isinstance(v, dict) for v in data.values()):
        raise ValueError('Unrecognized traffic totals format')
    # Preserve totals and unsplit last_raw_* counters. The old collector
    # normalized Hy2 login names, which may differ from panel usernames.
    users, aliases = _user_maps() if data else (None, {})
    keys = dict(users or {})
    for login, key in aliases.items():
        keys.setdefault(_legacy_hy2_key(login), key)
    accounts = {email: entry for email, entry in data.items() if email not in keys}
    for email, key in keys.items():
        if email not in data:
            continue
        entry = data[email]
        # A login renamed in the past may have several historical buckets.
        if key in accounts:
            for field in ('total_up', 'total_down'):
                entry[field] = entry.get(field, 0) + accounts[key].get(field, 0)
        accounts[key] = entry
    return {'version': 2, 'accounts': accounts, 'nodes': {}}


def _save_store_nolock(store):
    tmp_path = TRAFFIC_PATH + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(store, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, TRAFFIC_PATH)


def _read(section):
    with _locked():
        rows = _load_store_nolock()[section]
    return {key: {'up': entry.get('total_up', 0), 'down': entry.get('total_down', 0)}
            for key, entry in rows.items()}


def read_totals():
    """Show only user accounts. Keep old forwarding buckets intact on disk."""
    return {k: v for k, v in _read('accounts').items() if not k.startswith('fwd:')}


def read_nodes():
    """Independent VLESS inbound and Hysteria2 node view."""
    return _read('nodes')


def _add(entry, up, down):
    entry['total_up'] = entry.get('total_up', 0) + up
    entry['total_down'] = entry.get('total_down', 0) + down


def settle_ports(ports, samples):
    """Commit both ledgers and every observed baseline in one transaction."""
    with _locked():
        store = _load_store_nolock()
        changed = False
        for owner, node, account in ports.values():
            entry = store['nodes'].get(node, {})
            up, down, advanced = port_usage.advance(entry, owner, samples.get(owner))
            if not advanced:
                continue
            store['nodes'][node] = entry
            changed = True
            if up or down:
                _add(entry, up, down)
                if account is not None:
                    _add(store['accounts'].setdefault(account, {}), up, down)
        if changed:
            _save_store_nolock(store)
        return changed


def remove_entry(email):
    if not email:
        return
    with _locked('.sample'), _locked():
        store = _load_store_nolock()
        if store['accounts'].pop(email, None) is not None:
            _save_store_nolock(store)


def remove_node(key):
    """Forget a deleted node, not its users' accumulated traffic."""
    if not key:
        return
    with _locked('.sample'), _locked():
        store = _load_store_nolock()
        removed = store['nodes'].pop(key, None) is not None
        if key.startswith('hy2:'):
            for entry in store['accounts'].values():
                if entry.get('last', {}).pop(key, None) is not None:
                    removed = True
        if removed:
            _save_store_nolock(store)


def reset_entry(email):
    if not email:
        return
    with _locked():
        store = _load_store_nolock()
        entry = store['accounts'].get(email)
        if entry is not None:
            entry["total_up"] = 0
            entry["total_down"] = 0
            _save_store_nolock(store)
