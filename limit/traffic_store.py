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


def get_xray_users(api_server):
    """Read client counters only. Missing is not a zero."""
    users = {}
    try:
        for s in _stats(api_server):
            parts = s.get("name", "").split(">>>")
            if len(parts) != 4 or parts[0] != "user" or parts[2] != "traffic":
                continue
            direction = {"uplink": "up", "downlink": "down"}.get(parts[3])
            # Xray can omit the value field for an explicit zero counter.
            value = int(s.get("value", 0))
            if direction and value >= 0:
                users.setdefault(parts[1], {})[direction] = value
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        return {}
    return users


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


def advance(node, counters):
    """Return (up, down, changed); preserve unobserved directions."""
    changed = False
    deltas = {'up': 0, 'down': 0}
    for direction in deltas:
        if direction not in counters:
            continue
        key = 'last_' + direction
        last = node.get(key, 0)
        value = counters[direction]
        deltas[direction] = _delta(value, last)
        if value != last:
            node[key] = value
            changed = True  # persist an explicit zero even if its delta is zero
    return deltas['up'], deltas['down'], changed
