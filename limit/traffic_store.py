"""Read tenant upload and download counters and advance their raw baselines."""

import http.client
import json
import subprocess
import urllib.request


def _stats(api_server):
    r = subprocess.run(["xray", "api", "statsquery", "--server=%s" % api_server],
                       capture_output=True, text=True, timeout=6)
    if r.returncode:
        return []
    return json.loads(r.stdout or "{}").get("stat", []) or []


def get_xray_maps(api_server):
    """Read client and forwarding counters together. Missing is not a zero."""
    maps = {"user": {}, "inbound": {}}
    try:
        for s in _stats(api_server):
            parts = s.get("name", "").split(">>>")
            if len(parts) != 4 or parts[0] not in maps or parts[2] != "traffic":
                continue
            direction = {"uplink": "up", "downlink": "down"}.get(parts[3])
            # Xray can omit the value field for an explicit zero counter.
            value = int(s.get("value", 0))
            if direction and value >= 0:
                maps[parts[0]].setdefault(parts[1], {})[direction] = value
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        return {}, {}
    return maps["user"], maps["inbound"]


def get_hy2_users(nodes):
    """nodes: [{"id","listen","secret"}]; returns {node_id: {user: {"up","down"}}}."""
    out = {}
    for n in nodes:
        try:
            req = urllib.request.Request("http://%s/traffic" % n["listen"],
                                         headers={"Authorization": n.get("secret", "")})
            with urllib.request.urlopen(req, timeout=5) as resp:
                d = json.loads(resp.read())
            m = {}
            for name, v in d.items():
                up, down = int(v["tx"]), int(v["rx"])
                if min(up, down) < 0:
                    raise ValueError("invalid Hysteria2 counters")
                m[name] = {"up": up, "down": down}
            if m:
                out[n["id"]] = m
        except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, AttributeError):
            pass
    return out


def _delta(value, last):
    # A real counter decrease means the process started counting again.
    return value - last if value >= last else value


def advance(node, counters, *, protocols=()):
    """Return (up, down, changed); preserve unobserved directions and protocols."""
    changed = False
    deltas = {'up': 0, 'down': 0}
    for direction in deltas:
        key = 'last_' + direction
        last = node.get(key, 0)
        if protocols:
            observed = {p: counters[p][direction] for p in protocols
                        if direction in counters.get(p, {})}
            if not observed:
                continue
            # Old forwards only stored a combined TCP + UDP baseline. Do not
            # split it on a partial reply; afterwards track resets separately.
            prior = node.get('last_protocols', {}).get(direction)
            if prior is None:
                if last and len(observed) != len(protocols):
                    continue
                deltas[direction] = _delta(sum(observed.values()), last)
            else:
                deltas[direction] = sum(_delta(value, prior.get(p, 0))
                                        for p, value in observed.items())
            current = {**(prior or {}), **observed}
            if current != prior:
                node.setdefault('last_protocols', {})[direction] = current
                changed = True
            value = sum(current.values())
        elif direction in counters:
            value = counters[direction]
            deltas[direction] = _delta(value, last)
        else:
            continue
        if value != last:
            node[key] = value
            changed = True  # persist an explicit zero even if its delta is zero
    return deltas['up'], deltas['down'], changed
