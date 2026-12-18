"""HuiLang — traffic accounting for the main panel.

Reads live byte counters from Xray's stats API and from each Hysteria2 node's
traffic-stats endpoint, then folds the deltas into a persistent totals file
(traffic_totals.json). The heavy queries only run in the background collector;
web requests just read the persisted totals.

See README.md.
"""

import contextlib
import fcntl
import http.client
import json
import os
import subprocess
import urllib.request

TRAFFIC_PATH = "/usr/local/etc/xray/traffic_totals.json"
LOCK_PATH = "/usr/local/etc/xray/.traffic.lock"
API_SERVER = "127.0.0.1:10085"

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
    """Keep ordinary names as-is; reserve the Hy2 suffix and forward prefix."""
    if name.endswith('_hy2') or name.startswith(('fwd:', 'user:')):
        return 'user:' + name.encode('utf-8').hex()
    return name


def _user_maps():
    """Map protocol login names to non-overlapping account keys."""
    try:
        with open(USERS_PATH) as f:
            users = json.load(f)['users']
        vless = {u['name']: user_key(u['name']) for u in users}
        hy2 = {u.get('hy2_name') or u['name']: vless[u['name']] + '_hy2' for u in users}
        return vless, hy2
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None, {}


def _vless_tags():
    try:
        with open(CONFIG_PATH) as f:
            return {ib['tag'] for ib in json.load(f).get('inbounds', [])
                    if ib.get('protocol') == 'vless' and ib.get('tag')}
    except (OSError, ValueError, TypeError, AttributeError):
        return set()


def _xray_samples(users):
    """Read the counters once; never count the API or an outbound as a node."""
    accounts, nodes = {}, {}
    try:
        out = subprocess.run(
            ["xray", "api", "statsquery", f"--server={API_SERVER}"],
            capture_output=True, text=True, timeout=5, check=True
        )
        stats = json.loads(out.stdout).get('stat') or []
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        return accounts, nodes
    tags = _vless_tags()
    for stat in stats:
        try:
            kind, rest = stat['name'].split('>>>', 1)
            name, field, direction = rest.rsplit('>>>', 2)
            direction = {'uplink': 'up', 'downlink': 'down'}[direction]
            value = int(stat.get('value', 0))  # protobuf omits an explicit zero
            if not name or field != 'traffic' or value < 0:
                continue
            if kind == 'user':
                # Xray may retain the counter after removing a user live.
                if users is not None and name not in users:
                    continue
                key = user_key(name)
                accounts.setdefault(key, {}).setdefault('xray', {})[direction] = value
            elif kind == 'inbound' and name in tags:
                nodes.setdefault('vless:' + name, {}).setdefault('xray', {})[direction] = value
            elif kind == 'inbound' and name.startswith('fwd-fwd-') and name.endswith(('-tcp', '-udp')):
                key = 'fwd:' + name[4:-4]
                accounts.setdefault(key, {}).setdefault(name[-3:], {})[direction] = value
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
    return accounts, nodes


def _aggregate(samples):
    return {key: {d: sum(s.get(d, 0) for s in sources.values()) for d in ('up', 'down')}
            for key, sources in samples.items()}


def get_traffic_map():
    """Current Xray counters by user or forward (not the per-node view)."""
    return _aggregate(_xray_samples(_user_maps()[0])[0])


def _hy2_nodes():
    """Read configured Hysteria2 nodes with a stable source ID."""
    try:
        with open(HY2_NODES_PATH) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    out = []
    for i, n in enumerate(data, 1):
        if not isinstance(n, dict) or not n.get('enabled', True):
            continue
        st = n.get("stats") or {}
        if not isinstance(st, dict):
            continue
        listen = st.get("listen")
        secret = st.get("secret")
        if not listen or not secret:
            continue
        users = [u['name'] for u in (n.get('users') or [])
                 if isinstance(u, dict) and isinstance(u.get('name'), str)]
        out.append({"id": str(n.get('id') or 'hy2-%d' % i),
                    "base": "http://%s/traffic" % listen, "secret": secret, "users": users})
    return out


def _legacy_hy2_key(name):
    return name if name.endswith('_hy2') else name + '_hy2'


def _hy2_samples(aliases):
    """Keep each node's counters separate until after computing deltas."""
    result, unavailable = {}, set()
    for node in _hy2_nodes():
        source = 'hy2:' + node['id']
        try:
            req = urllib.request.Request(
                node["base"],
                headers={"Authorization": node["secret"]}
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read())
            if not isinstance(data, dict):
                raise ValueError('invalid traffic snapshot')
            for name, v in data.items():
                if not isinstance(v, dict) or not name:
                    continue
                key = aliases.get(name, _legacy_hy2_key(name))
                for metric, direction in (('tx', 'up'), ('rx', 'down')):
                    if metric not in v:
                        continue
                    value = int(v[metric])
                    if value >= 0:
                        result.setdefault(key, {}).setdefault(source, {})[direction] = value
        except (OSError, TypeError, ValueError, http.client.HTTPException):
            # A v1 aggregate baseline cannot be split until its nodes reply.
            unavailable.update(aliases.get(n, _legacy_hy2_key(n)) for n in node['users'])
            if not node['users']:
                unavailable.add(None)
    return result, unavailable


def get_hy2_traffic_map():
    """Current Hysteria2 counters, aggregated for compatibility with callers."""
    return _aggregate(_hy2_samples(_user_maps()[1])[0])


def _load_store_nolock():
    try:
        with open(TRAFFIC_PATH) as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    # A legacy entry is always a dict, even for an account named 'version'.
    if data.get('version') == 2:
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
        # Keep every byte; only the current login provides the live baseline.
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
    """Accounts and forwards only. Do not add read_nodes() again."""
    return _read('accounts')


def read_nodes():
    """Independent VLESS inbound and Hysteria2 node view."""
    return _read('nodes')


def _add(entry, direction, delta):
    key = 'total_' + direction
    entry[key] = entry.get(key, 0) + delta


def _fold(entry, samples, nodes):
    """Fold only observed counters. Missing data is not a zero reading."""
    changed = False
    last = entry.setdefault('last', {})
    for direction in ('up', 'down'):
        observed = {source: sample[direction] for source, sample in samples.items()
                    if direction in sample}
        if not observed:
            continue
        # v1 stored just one raw sum per account, including all Hy2 nodes
        # or both TCP/UDP. Deduct that legacy baseline ONCE from the first
        # complete sample, then use independent per-source baselines.
        old_key = 'last_raw_' + direction
        credit = entry.pop(old_key, 0)
        if credit > sum(observed.values()):
            credit = 0  # the old aggregate itself rolled over
        for source, value in observed.items():
            previous = last.setdefault(source, {})
            if previous.get(direction) == value:
                continue
            prior = previous.get(direction, 0)
            delta = value - prior if value >= prior else value
            applied = min(credit, delta)
            credit -= applied
            delta -= applied
            previous[direction] = value  # persist a reset to zero too
            changed = True
            _add(entry, direction, delta)
            if source.startswith('hy2:'):
                _add(nodes.setdefault(source, {}), direction, delta)
    return changed


def accumulate_once():
    """Serialize background and pre-restart sampling without blocking readers."""
    with _locked('.sample'):
        users, aliases = _user_maps()
        accounts, vless = _xray_samples(users)
        hy2, unavailable = _hy2_samples(aliases)
        accounts.update(hy2)
        with _locked():
            store = _load_store_nolock()
            nodes = store['nodes']
            changed = False
            for key, samples in accounts.items():
                entry = store['accounts'].setdefault(key, {})
                if (key in hy2 and (key in unavailable or None in unavailable)
                        and (entry.get('last_raw_up') or entry.get('last_raw_down'))):
                    continue
                changed |= _fold(entry, samples, nodes)
            for key, samples in vless.items():
                changed |= _fold(nodes.setdefault(key, {}), samples, nodes)
            if changed:
                _save_store_nolock(store)
        return _aggregate(accounts)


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
