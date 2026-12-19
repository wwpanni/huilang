"""HuiLang — limit (multi-tenant) panel.

One process serves every tenant; the tenant is identified by the request port
(each tenant has its own random panel port, redirected to this base port by the
iptables HUILANGREDIR chain). It reads/writes the shared tenants.json and, for
privileged actions (systemctl / ufw / iptables), calls the root `huilang-limit-helper`
over a unix socket instead of running as root itself.

Runtime state lives under /opt/huilang/limit/ (data/tenants.json, xray/, hysteria/,
panel_port, secret_key, tls.crt/tls.key).

See README.md.
"""

import base64
import json, os, sys, re, secrets, hashlib, subprocess, threading, time, datetime, fcntl, contextlib, socket, uuid, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flask import Flask, abort, g, has_request_context, request, session, redirect, render_template_string, jsonify, Response
from flask.sessions import SecureCookieSessionInterface
import traffic_store
import access_log
import billing
import node_firewall
import login_retention
import subscriptions

BASE = "/opt/huilang/limit"
DATA_DIR = BASE + "/data"
TENANTS_PATH = DATA_DIR + "/tenants.json"
LOCK_PATH = DATA_DIR + "/.tenants.lock"
XRAY_DIR = BASE + "/xray"
XRAY_CONFIG = BASE + "/xray/config.json"      # legacy shared config (migrated away)
XRAY_SIG = BASE + "/xray/.applied.sig"
HY2_DIR = BASE + "/hysteria/conf.d"
HY2_CRT = BASE + "/hysteria/server.crt"
HY2_KEY = BASE + "/hysteria/server.key"
SECRET_FILE = BASE + "/secret_key"
LOGIN_LOCK_PATH = DATA_DIR + "/login_lock.json"
PANEL_PORT_FILE = BASE + "/panel_port"
SERVER_IP_FILE = BASE + "/server_ip"
XRAY_API_BASE = 10185
XRAY_API_MAX = 10999
XRAY_UNIT = "huilang-limit-xray@%s"                   # one xray process per tenant
XRAY_SVC = "huilang-limit-xray"                       # legacy shared unit (migrated away)
HY2_UNIT = "huilang-limit-hysteria@%s"
UFW_TRACK = DATA_DIR + "/ufw_ports.json"
HY2_USER = "u"
HY2_SNI = "www.amazon.com"
SITES = ["www.amazon.com", "www.microsoft.com", "www.bing.com", "www.apple.com",
         "www.cloudflare.com", "www.wikipedia.org", "www.samsung.com", "www.icloud.com"]

def _rand_site():
    """Random masquerade/SNI for new nodes so tenants don't all share one target."""
    return secrets.choice(SITES)

PROTOCOL_PORTS = node_firewall.TENANT_PORTS
SESSION_TTL = 3600
LOCK_FAIL = 3
LOCK_SECONDS = 6 * 3600


def find_xray():
    for p in ("/usr/local/bin/xray", "/usr/bin/xray", "/opt/xray/xray"):
        if os.path.exists(p):
            return p
    return "xray"


XRAY_BIN = find_xray()

APP_DIR = Path(__file__).resolve().parent
# 部署时两套面板各自带一份样式；源码目录只维护一份。
MOBILE_CSS = APP_DIR / "mobile.css"
if not MOBILE_CSS.is_file():
    MOBILE_CSS = APP_DIR.parent / "mobile.css"
BASE_CSS = (APP_DIR / "base.css").read_text(encoding="utf-8") + MOBILE_CSS.read_text(encoding="utf-8")
SUBSCRIPTION_DIALOG = MOBILE_CSS.with_name('subscriptions.html').read_text(encoding='utf-8')
SUBSCRIPTION_JS = MOBILE_CSS.with_name('subscriptions.js').read_text(encoding='utf-8')

app = Flask(__name__)


def _managed():
    # Cookie selection happens before Flask matches the URL to a view.
    return request.path.split('/', 3)[2:3] == ['manage']


def _panel_path(pt):
    return '/' + pt + ('/manage' if _managed() else '')


class _TenantSession(SecureCookieSessionInterface):
    """每个租户用独立 cookie 名（按请求端口），避免同主机下不同租户/主面板
    共用 "session" cookie 互相覆盖导致掉登录。"""
    def get_cookie_name(self, app):
        try:
            p = (request.host or "").rsplit(":", 1)[-1]
            if p and p.isdigit():
                return ('limit_delegate_' if _managed() else 'limit_sess_') + p
        except Exception:
            pass
        return app.config.get("SESSION_COOKIE_NAME", "limit_sess")

    def get_cookie_path(self, app):
        if _managed():
            return _panel_path(request.path.split('/')[1]) + '/'
        return super().get_cookie_path(app)

    def get_cookie_secure(self, app):
        return _managed() or super().get_cookie_secure(app)


app.session_interface = _TenantSession()


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except Exception as e:
        class R:
            returncode = 1; stdout = ""; stderr = str(e)
        return R()


HELPER_SOCK = "/run/huilang-limit-helper.sock"


def _priv_reply(**req):
    """Call the privileged root helper (systemctl / ufw / iptables). Returns dict."""
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(35)
        s.connect(HELPER_SOCK)
        s.sendall((json.dumps(req) + "\n").encode())
        data = b""
        while b"\n" not in data and len(data) < 65536:
            c = s.recv(4096)
            if not c:
                break
            data += c
        s.close()
        return json.loads(data.decode().strip() or "{}")
    except Exception as e:
        return {"ok": False, "err": str(e)}


class ApplyError(Exception):
    pass


def _priv(**req):
    reply = _priv_reply(**req)
    if not reply.get("ok"):
        app.logger.error("Limit helper failed: %s %s %s", req.get("op"), req.get("action"), req.get("unit"))
        raise ApplyError("服务配置未通过检查，请联系管理员查看日志")
    if req.get("op") == "systemctl" and req["action"] in ("start", "restart", "disable"):
        state = _run(["systemctl", "is-active", req["unit"]]).stdout.strip()
        allowed = ("inactive", "unknown") if req["action"] == "disable" else ("active",)
        if state not in allowed:
            raise ApplyError("服务状态异常，请联系管理员查看日志")
    return reply


def gen_reality_keys():
    r = _run([XRAY_BIN, "x25519"])
    out = (r.stdout or "") + "\n" + (r.stderr or "")
    # Xray versions label the same public value PublicKey, Password or Password (PublicKey).
    m1 = re.search(r"^\s*Private *Key:[ \t]*(\S+)", out, re.I | re.M)
    m2 = re.search(r"^\s*(?:Password(?: *\(PublicKey\))?|Public *Key):[ \t]*(\S+)", out, re.I | re.M)
    if r.returncode or not m1 or not m2:
        raise RuntimeError("生成 REALITY 密钥失败")
    return m1.group(1), m2.group(1)


def _load_secret():
    try:
        s = Path(SECRET_FILE).read_text().strip()
        if len(s) >= 32:
            return s
    except Exception:
        pass
    s = secrets.token_hex(32)
    try:
        fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, s.encode()); os.close(fd)
    except Exception:
        pass
    return s


def _server_ip():
    # deploy-limit.sh writes the public IP during installation. Never query an
    # external service from the panel at runtime; use a clear placeholder if the
    # file is missing so the admin can rerun the installer.
    try:
        v = Path(SERVER_IP_FILE).read_text().strip()
        if v:
            return v
    except Exception:
        pass
    return "SERVER_IP"


SERVER_IP = _server_ip()
app.secret_key = _load_secret()
_TLS_CRT = BASE + "/tls.crt"
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_NAME="limit_sess",
                  SESSION_COOKIE_SECURE=os.path.exists(_TLS_CRT),
                  PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=1))

@app.after_request
def _security_headers(resp):
    if os.path.exists(_TLS_CRT):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if _managed() or request.endpoint in ('tenant_subscription', 'subscription_feed', 'export_yaml', 'index', 'traffic'):
        resp.headers['Cache-Control'] = 'private, no-store'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        resp.headers['X-Robots-Tag'] = 'noindex, nofollow'
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    if _managed():
        if g.get('delegate') and request.endpoint not in ('index', 'traffic'):
            # Journal only the actor, target and operation; never request data or URLs.
            app.logger.warning('HUILANG-DELEGATION %s', json.dumps(dict(
                actor=g.delegate['actor'], tenant=g.delegate['tenant'], ip=request.remote_addr,
                action=request.endpoint, operation=g.get('operation'),
                protocol=request.view_args.get('kind'), status=resp.status_code)))
    else:
        access_log.record_request('tenant', request, resp, _req_port)
    return resp


def _base_port():
    try:
        return Path(PANEL_PORT_FILE).read_text().strip()
    except Exception:
        return ""


@contextlib.contextmanager
def _lock():
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(LOCK_PATH, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def _migrate(ts):
    for t in ts:
        t.setdefault("retired_up", 0)
        t.setdefault("retired_down", 0)
        for n in t.get("vless", []):
            n.setdefault("security", "none")
            n.setdefault("network", "tcp")
            n.setdefault("sni", "")
            if "clients" in n:
                cl = n.pop("clients") or []
                if not n.get("uuid") and cl:
                    n["uuid"] = cl[0].get("uuid")
                n["used_up"] = n.get("used_up", 0) + sum(c.get("used_up", 0) for c in cl)
                n["used_down"] = n.get("used_down", 0) + sum(c.get("used_down", 0) for c in cl)
                n.pop("last_up", None); n.pop("last_down", None)
            if not n.get("uuid"):
                n["uuid"] = str(uuid.uuid4())
            for k in ("last_up", "last_down", "used_up", "used_down"):
                n.setdefault(k, 0)
        for h in t.get("hy2", []):
            h.setdefault("name", "hy2%d" % h.get("port", 0))
            h.setdefault("sni", _rand_site())
            h.setdefault("masquerade", "https://" + h.get("sni", HY2_SNI))
            if "clients" in h:
                cl = h.pop("clients") or []
                if not h.get("password") and cl:
                    h["password"] = cl[0].get("password")
                h["used_up"] = h.get("used_up", 0) + sum(c.get("used_up", 0) for c in cl)
                h["used_down"] = h.get("used_down", 0) + sum(c.get("used_down", 0) for c in cl)
                h.pop("last_up", None); h.pop("last_down", None)
            if not h.get("password"):
                h["password"] = uuid.uuid4().hex
            for k in ("last_up", "last_down", "used_up", "used_down"):
                h.setdefault(k, 0)
        billing.retire_legacy_nodes(t)
    return ts


def load_tenants():
    with open(TENANTS_PATH) as f:
        d = json.load(f)
    ts = d.get("tenants") if isinstance(d, dict) else d
    if not isinstance(ts, list):
        raise ValueError("invalid tenants file")
    return _migrate(ts)


def save_tenants(ts):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = TENANTS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"tenants": ts}, f, indent=2, ensure_ascii=False)
    os.replace(tmp, TENANTS_PATH)


def sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


def human(n, separator=''):
    try:
        n = float(n)
    except Exception:
        return "0B"
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return "%.1f%s%s" % (n, separator, u)
        n /= 1024
    return "%.1f%sPB" % (n, separator)


def _used_tcp(ts):
    # Reservations belong to all saved nodes, even while a node or tenant is
    # paused or out of quota. Only deletion makes its transport/port reusable.
    return {int(n['port']) for t in ts for n in t.get('vless', [])}


def _used_udp(ts):
    return {int(h['port']) for t in ts for h in t.get('hy2', [])}


def _port_free(p, tcp=True, udp=True):
    # The unprivileged service cannot read the main panel's config. While
    # holding _lock(), query only the candidate port, including paused nodes.
    for proto, check in (('tcp', tcp), ('udp', udp)):
        if check and node_firewall.tenant_port(p):
            reply = _priv(op='node_reserved', port=p, proto=proto)
            if reply.get('out') is not False:
                return False
    types = []
    if tcp:
        types.append(socket.SOCK_STREAM)
    if udp:
        types.append(socket.SOCK_DGRAM)
    for typ in types:
        s = socket.socket(socket.AF_INET, typ)
        try:
            s.bind(("0.0.0.0", p))
        except Exception:
            return False
        finally:
            s.close()
    return True


def check_port(ts, port, tcp=True, udp=True):
    try:
        port = int(port)
    except Exception:
        raise RuntimeError("端口无效")
    if not 1 <= port <= 65535:
        raise RuntimeError("端口必须在 1-65535")
    if not node_firewall.tenant_port(port):
        raise RuntimeError('端口必须在 21000–21999 或 30000–30999 范围内')
    if port == int(_base_port() or 0) or any(port == int(t.get("panel_port") or 0) for t in ts):
        raise RuntimeError("端口 %d 为面板端口" % port)
    if (tcp and port in _used_tcp(ts)) or (udp and port in _used_udp(ts)):
        raise RuntimeError("端口 %d 已被占用" % port)
    if not _port_free(port, tcp, udp):
        raise RuntimeError("端口 %d 已被系统占用" % port)
    return port


def _sync_node_rules(ts, failed=()):
    desired, units = {}, {}
    for tenant in ts:
        if not _serving(tenant):
            continue
        for kind in PROTOCOL_PORTS:
            for node in tenant.get(kind, []):
                if not _on(node) or not node.get('ui_creator'):
                    continue
                unit = (XRAY_UNIT % tenant['id'] if kind == 'vless' else
                        HY2_UNIT % _hy2_nid(tenant['id'], node['id']))
                if unit not in failed:
                    node_firewall.add_node(desired, kind, node, tenant=True)
                    units[int(node['port']), 'tcp' if kind == 'vless' else 'udp'] = unit + '.service'

    if not desired and not Path(UFW_TRACK).exists():
        return

    def apply(action, port, proto, comment):
        try:
            _priv(op='ufw', action=action, port=port, proto=proto, comment=comment)
        except ApplyError as exc:
            raise RuntimeError('节点防火墙规则未能同步') from exc

    # A firewall outage must not undo a pause, resurrect an expired tenant or
    # lose a newly installed node. Keep the tracker and retry on the next check.
    warning = ''
    try:
        rows = [[*key, units[key], label] for key, label in desired.items()]
        actual, ready = set(), set()
        for i in range(0, len(rows), 128):
            result = _priv(op='node_status', nodes=rows[i:i+128])['out']
            if result['state'] != 'active':
                warning = 'UFW 未启用，节点防火墙规则未同步，请联系管理员。'
                break
            ready.update(map(tuple, result['ready']))
            actual.update((*key, desired[tuple(key)]) for key in result['seen'])
        if not warning:
            active = {key: label for key, label in desired.items() if key in ready}
            node_firewall.reconcile(UFW_TRACK, active, apply, actual=actual)
            if len(active) != len(desired):
                warning = '部分节点尚未确认监听，未放行相应端口，稍后自动重试。'
    except (ApplyError, OSError, ValueError, RuntimeError, TypeError, KeyError):
        app.logger.exception('Tenant node firewall sync failed; will retry')
        warning = '节点防火墙未同步，请联系管理员核对 UFW 与端口占用。'
    if warning:
        app.logger.warning(warning)
        if has_request_context():
            g.node_warning = warning


def _redir_sync(ports):
    base = _base_port()
    if not base:
        raise ApplyError("missing panel port")
    ports = [int(x) for x in ports if x]
    _priv(op="iptables_redir", base=int(base), ports=ports)


def _on(x):
    return x.get("enabled", True)


def _serving(t):
    return _on(t) and not billing.exhausted(t) and not billing.expired(t)


def _nodes(t):
    return t.get('vless', []) + t.get('hy2', [])


def _vless_email(tid, port):
    return "t%s-v%s" % (tid, port)


def _vless_tag(tid, port):
    return "t%s-vless-%s" % (tid, port)


def _hy2_nid(tid, nid):
    return "t%s-hy2-%s" % (tid, nid)


def _vless_flow(node):
    if node.get("security") == "reality" and node.get("network", "tcp") == "tcp":
        return "xtls-rprx-vision"
    return ""


def _stream(node):
    sec = node.get("security", "none")
    sni = node.get("sni", "") or _rand_site()
    st = {"network": "tcp", "security": "none"}
    if sec == "reality":
        st["security"] = "reality"
        st["realitySettings"] = {"show": True, "dest": node.get("dest") or (sni + ":443"), "xver": 0,
                                 "serverNames": [sni], "privateKey": node.get("reality_private", ""),
                                 "shortIds": [node.get("short_id", "")]}
    elif sec == "tls":
        st["security"] = "tls"
        st["tlsSettings"] = {"serverName": sni, "alpn": ["h2", "http/1.1"],
                             "certificates": [{"certificateFile": HY2_CRT, "keyFile": HY2_KEY}]}
    return st


def build_tenant_config(t, api_port):
    """Xray config for ONE tenant: its own process, own inbounds, own stats API."""
    inbounds = []
    for n in t.get("vless", []):
        if not _on(n):
            continue
        cl = {"id": n["uuid"], "email": _vless_email(t["id"], n["port"])}
        flow = _vless_flow(n)
        if flow:
            cl["flow"] = flow
        inbounds.append({"listen": "0.0.0.0", "port": int(n["port"]), "protocol": "vless",
                         "settings": {"clients": [cl], "decryption": "none"},
                         "streamSettings": _stream(n),
                         "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                         "tag": _vless_tag(t["id"], n["port"])})
    inbounds.append({"listen": "127.0.0.1", "port": int(api_port),
                     "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}, "tag": "api"})
    return {
        "log": {"loglevel": "warning", "access": "/dev/null"},
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "direct"},
                      {"protocol": "blackhole", "tag": "block"},
                      {"protocol": "freedom", "tag": "api"}],
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
                   "system": {"statsInboundUplink": True, "statsInboundDownlink": True,
                              "statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "api": {"tag": "api", "services": ["StatsService"]},
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
    }


def _sig(ts):
    rel = []
    for t in ts:
        rel.append({"id": t["id"], "e": _serving(t), "x": billing.exhausted(t),
                    "pp": t.get("panel_port"), "ap": t.get("api_port"),
                    "v": [[n.get("port"), _on(n), n.get("security"), n.get("network"), n.get("sni"),
                           n.get("reality_private"), n.get("short_id"), n.get("uuid")]
                          for n in t.get("vless", [])],
                    "h": [[h["id"], h.get("port"), h.get("listen"), h.get("secret"), h.get("sni"),
                           h.get("masquerade"), h.get("password"), _on(h)] for h in t.get("hy2", [])]})
    return hashlib.sha256(json.dumps(rel, sort_keys=True).encode()).hexdigest()


def _hy2_yaml(port, password, listen, secret, masq):
    lines = ["listen: :%d" % int(port), "",
             "tls:", "  cert: %s" % HY2_CRT, "  key: %s" % HY2_KEY, "",
             "auth:", "  type: password", "  password: '%s'" % str(password).replace("'", "''")]
    if masq:
        lines += ["", "masquerade:", "  type: proxy", "  proxy:",
                  "    url: %s" % masq, "    rewriteHost: true"]
    lines += ["", "trafficStats:", "  listen: %s" % listen, "  secret: %s" % secret]
    return "\n".join(lines) + "\n"


def _xray_conf(tid):
    return os.path.join(XRAY_DIR, "%s.json" % tid)


def _services(ts):
    """Map a service to its owner, served nodes and configuration file."""
    wanted, stopped = {}, {}
    for t in ts:
        live = _serving(t)
        nodes = t.get('vless', [])
        if nodes:
            unit = XRAY_UNIT % t['id']
            path = Path(_xray_conf(t['id']))
            if live and t.get('api_port') and any(map(_on, nodes)):
                wanted[unit] = (path, t, nodes, None)
            else:
                stopped[unit] = path
        for h in t.get('hy2', []):
            nid = _hy2_nid(t['id'], h['id'])
            unit = HY2_UNIT % nid
            path = Path(HY2_DIR) / (nid + '.yaml')
            if live and _on(h):
                wanted[unit] = (path, t, [h], h)
            else:
                stopped[unit] = path
    return wanted, stopped


def _active(unit):
    return _run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0


def _start_service(unit, path, tenant, nodes, hy2):
    if hy2 is None:
        config = json.dumps(build_tenant_config(tenant, int(tenant['api_port'])), indent=2)
    else:
        config = _hy2_yaml(hy2['port'], hy2.get('password'), hy2.get('listen', '127.0.0.1:0'),
                           hy2.get('secret', ''), hy2.get('masquerade', ''))
    changed = not path.is_file() or path.read_text() != config
    active = _active(unit)
    if active and not changed:
        return
    if changed:
        tmp = path.with_suffix('.tmp')
        tmp.write_text(config)
        tmp.chmod(0o640)
        os.replace(tmp, path)
    # Only the panel starts instances, after checking the persisted quota on boot.
    try:
        _priv(op='systemctl', action='restart' if active else 'start', unit=unit)
    except ApplyError:
        if changed and active:
            # A failed restart may leave the previous process alive. Make sure
            # the next apply cannot mistake the file for its running config.
            path.unlink(missing_ok=True)
        raise
    # A known new process starts at zero, even if the first poll already exceeds
    # the previous process's final reading. Do not reset any cumulative totals.
    for n in nodes:
        n.update(last_up=0, last_down=0)
    tenant['runtime_epoch'] = tenant.get('runtime_epoch', 0) + 1


def apply_all(ts, do_redir=True):
    # Persisted quota holds take priority over every start, even if a different
    # unit, the login redirect or a firewall update fails. Retry partial applies.
    global _runtime_dirty
    # A partial restore can start one instance and leave the old (exhausted)
    # signature on disk. If that tenant immediately hits quota again, the old
    # signature must not suppress a fresh stop. All callers hold _lock().
    _runtime_dirty = True
    # A deadline may pass during slow service calls. Never record a new hold
    # as applied if it wasn't part of the plan we actually executed.
    planned = _sig(ts)
    wanted, stopped = _services(ts)
    for path in Path(XRAY_DIR).glob('*.json'):
        unit = XRAY_SVC if path.stem == 'config' else XRAY_UNIT % path.stem
        if unit not in wanted:
            stopped[unit] = path
    for path in Path(HY2_DIR).glob('*.yaml'):
        unit = HY2_UNIT % path.stem
        if unit not in wanted:
            stopped[unit] = path
    errors = []
    for unit, path in stopped.items():
        try:
            _priv(op='systemctl', action='disable', unit=unit)  # helper: disable --now
            path.unlink(missing_ok=True)
        except (ApplyError, OSError) as exc:
            errors.append(exc)
    if do_redir:
        try:
            _redir_sync([t.get('panel_port') for t in ts])
        except ApplyError as exc:
            errors.append(exc)
    os.makedirs(XRAY_DIR, exist_ok=True)
    os.makedirs(HY2_DIR, exist_ok=True)
    failed = set()
    for unit, spec in wanted.items():
        try:
            _start_service(unit, *spec)
        except (ApplyError, OSError, KeyError, TypeError, ValueError) as exc:
            failed.add(unit)
            errors.append(exc)
    _sync_node_rules(ts, failed)
    if errors:
        raise errors[0]
    Path(XRAY_SIG).write_text(planned)
    _runtime_dirty = planned != _sig(ts)


def _ensure_ports(ts):
    changed = False
    used_pp = {int(t.get("panel_port", 0)) for t in ts if t.get("panel_port")}
    used_api = {int(t.get("api_port", 0)) for t in ts if t.get("api_port")}
    _bp = int(_base_port() or 0)
    for t in ts:
        if not t.get("panel_port"):
            for _ in range(300):
                cand = secrets.randbelow(10000) + 40000
                if cand == _bp or cand in used_pp:
                    continue
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind(("0.0.0.0", cand)); s.close()
                except Exception:
                    continue
                t["panel_port"] = cand; used_pp.add(cand); changed = True
                break
        if not t.get("api_port") and t.get('vless'):
            for p in range(XRAY_API_BASE, XRAY_API_MAX + 1):
                if p not in used_api:
                    t["api_port"] = p; used_api.add(p); changed = True
                    break
    return changed


def _usage_floor(t):
    """Preserve both the tenant ledger and any older, more complete node totals."""
    nodes = _nodes(t)
    up, down = int(t.get('retired_up', 0)), int(t.get('retired_down', 0))
    totals = dict(used_up=max(int(t.get('used_up', 0)), up + sum(n.get('used_up', 0) for n in nodes)),
                  used_down=max(int(t.get('used_down', 0)), down + sum(n.get('used_down', 0) for n in nodes)))
    changed = any(t.get(k) != v for k, v in totals.items())
    t.update(totals)
    return changed


def _read_counters(t):
    users, hy2 = {}, {}
    # Include the last interval of a running tenant whose deadline just passed.
    # Reconciliation disables further sampling before the processes are stopped.
    if _on(t) and not billing.exhausted(t):
        if t.get('api_port') and any(map(_on, t.get('vless', []))):
            users = traffic_store.get_xray_users('127.0.0.1:%d' % int(t['api_port']))
        nodes = [{'id': _hy2_nid(t['id'], h['id']), 'listen': h['listen'], 'secret': h.get('secret', '')}
                 for h in t.get('hy2', []) if _on(h) and h.get('listen')]
        if nodes:
            hy2 = traffic_store.get_hy2_users(nodes)
    return users, hy2


def _node_counters(t, counters):
    """Match only this tenant's running nodes, never Xray's inbound totals."""
    users, hy2 = counters
    for node in t.get('vless', []):
        key = _vless_email(t['id'], node['port'])
        if _on(node) and users.get(key):
            yield node, key, users[key]
    for node in t.get('hy2', []):
        key = _hy2_nid(t['id'], node['id'])
        rows = hy2.get(key)
        if _on(node) and rows:
            yield node, key, {d: sum(row[d] for row in rows.values()) for d in ('up', 'down')}


def _apply_counters(t, counters):
    changed = _usage_floor(t)
    changed |= billing.ensure_monthly(t)
    if _on(t) and not billing.exhausted(t):
        for node, _, sample in _node_counters(t, counters):
            up, down, advanced = traffic_store.advance(node, sample)
            changed |= advanced
            if up or down:
                for item in (node, t):
                    item['used_up'] = item.get('used_up', 0) + up
                    item['used_down'] = item.get('used_down', 0) + down
    # Close the old period at the first sample across the boundary. Keep the
    # latest raw counters as the next period's baseline, even on a live service.
    if billing.apply_due(t):
        return True
    return billing.reconcile(t) or changed


def sample_tenant(t):
    """Sample before a tenant mutation. Caller holds _lock and saves the result."""
    changed = _apply_counters(t, _read_counters(t))
    if changed:
        # Invalidate any older background snapshot even if this edit is denied.
        t['runtime_epoch'] = t.get('runtime_epoch', 0) + 1
    return changed


def _sample_epoch(t):
    return t.get('meter_epoch', 0), t.get('runtime_epoch', 0)


# An authenticated dashboard renews a short lease. All its tabs share one
# read-only sampler, independent of the administrator's billing interval.
_RATE_PERIOD = 1.0
_RATE_TTL = 3 * _RATE_PERIOD
_rate_lock = threading.Lock()
_rate_wake = threading.Event()
_rate_watch = {}
_rate_samples = {}


def _rate_epoch(t):
    return (_sample_epoch(t), tuple(n['port'] for n in t.get('vless', []) if _on(n)),
            tuple(h['id'] for h in t.get('hy2', []) if _on(h)))


def _rate_sample(t, observed, now, prior):
    epoch = _rate_epoch(t)
    rate = None
    if prior and prior['epoch'] == epoch and 0 < now - prior['at'] <= _RATE_TTL:
        # Compare each direction separately: a reset or a missing counter in
        # one direction must not manufacture a spike or mask the other one.
        last = prior['observed']
        deltas = [v - last[k] for k, v in observed.items() if k in last and v >= last[k]]
        if deltas:
            rate = sum(deltas) / (now - prior['at'])
    return dict(epoch=epoch, at=now, observed=observed, rate_down=rate)


def _download_rate(t):
    tid, now = t['id'], time.monotonic()
    with _rate_lock:
        if not _serving(t) or not any(map(_on, _nodes(t))):
            _rate_watch.pop(tid, None)
            _rate_samples.pop(tid, None)
            return '0 B/s'
        if not _rate_watch:
            _rate_wake.set()
        _rate_watch[tid] = now + _RATE_TTL
        sample = _rate_samples.get(tid)
    if (not sample or sample['rate_down'] is None or sample['epoch'] != _rate_epoch(t) or
            now - sample['at'] > _RATE_TTL):
        return '—'
    rate = sample['rate_down']
    return human(rate, ' ') + '/s' if rate else '0 B/s'


def _sample_live_rate(t):
    tid = t['id']
    try:
        # Do not advance last_up/last_down or write to the quota ledger.
        observed = {(key, direction): value
                    for _, key, row in _node_counters(t, _read_counters(t))
                    for direction, value in row.items()}
    except Exception:
        app.logger.exception('Tenant rate sampling failed')
        observed = {}
    now = time.monotonic()
    with _rate_lock:
        if _rate_watch.get(tid, 0) > now:
            _rate_samples[tid] = _rate_sample(t, observed, now, _rate_samples.get(tid))


def _refresh_rates(pool, pending):
    now = time.monotonic()
    with _rate_lock:
        for tid, expires in list(_rate_watch.items()):
            if expires <= now:
                del _rate_watch[tid]
                _rate_samples.pop(tid, None)
        active = set(_rate_watch)
        if not active:
            _rate_wake.clear()
    for tid in list(pending):
        if pending[tid].done() or (tid not in active and pending[tid].cancel()):
            del pending[tid]
    # A slow local API must not queue overlapping reads for the same tenant.
    wanted = active.difference(pending)
    if wanted:
        for t in load_tenants():
            if t['id'] in wanted and _serving(t) and any(map(_on, _nodes(t))):
                pending[t['id']] = pool.submit(_sample_live_rate, t)


def _rate_collector():
    pending = {}
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix='tenant-rate') as pool:
        while True:
            _rate_wake.wait()
            start = time.monotonic()
            try:
                _refresh_rates(pool, pending)
            except Exception:
                app.logger.exception('Tenant rate refresh failed, retrying')
            time.sleep(max(0, start + _RATE_PERIOD - time.monotonic()))


def _collect_once():
    # Slow API calls run outside the JSON lock. Re-read the ledger and compare
    # epochs under that lock so a reset or restart wins the race.
    samples = {t['id']: (_sample_epoch(t), _read_counters(t)) for t in load_tenants()}
    with _lock():
        ts = load_tenants()
        changed = _ensure_ports(ts)
        for t in ts:
            sample = samples.get(t['id'])
            if sample and sample[0] == _sample_epoch(t):
                changed |= _apply_counters(t, sample[1])
        if changed:
            save_tenants(ts)
    _recover_runtime()


_next_check = 0.0
_runtime_dirty = False


def _recover_runtime():
    global _next_check
    if os.path.exists(BASE + "/.paused"):
        return
    with _lock():
        ts = load_tenants()
        changed = _ensure_ports(ts)
        for t in ts:
            changed |= billing.ensure_monthly(t)
            if billing.reset_due(t):
                # Boot or a deadline that passed between sampling and recovery.
                # Bring any still-running counters forward before clearing usage.
                changed |= sample_tenant(t)
            elif t.get('quota_bytes'):
                changed |= _usage_floor(t)
            changed |= billing.reconcile(t)
        if changed:
            # Persist holds before touching any service, including during boot.
            save_tenants(ts)
        try:
            with open(XRAY_SIG) as f:
                applied = f.read().strip()
        except OSError:
            applied = ""
        marker = Path(DATA_DIR) / '.sync-ports'
        if not _runtime_dirty and time.monotonic() < _next_check and _sig(ts) == applied and not marker.exists():
            return
        before = [_sample_epoch(t) for t in ts]
        try:
            apply_all(ts)
        finally:
            # Even a partial apply may have restarted other healthy instances.
            if before != [_sample_epoch(t) for t in ts]:
                save_tenants(ts)
        if not _next_check:
            with open(DATA_DIR + "/.runtime-ready", "w") as f:
                f.write(str(os.getpid()))
        _next_check = time.monotonic() + 60
        marker.unlink(missing_ok=True)


def _collector():
    try:
        _recover_runtime()
    except Exception:
        # Keep metering healthy tenants while another service fails to start.
        app.logger.exception("Initial limit recovery failed, retrying")
    while True:
        try:
            _collect_once()
        except Exception:
            app.logger.exception("Limit collection or recovery failed, retrying")
        time.sleep(billing.interval())


threading.Thread(target=_collector, daemon=True).start()
threading.Thread(target=_rate_collector, daemon=True).start()


def _req_port():
    h = request.host or ""
    return h.rsplit(":", 1)[1] if ":" in h else ""


def _tenant_by_req(pt=None, tenants=None):
    p = _req_port()
    if not p:
        return None
    for t in (load_tenants() if tenants is None else tenants):
        if str(t.get("panel_port")) == p:
            if pt is not None and pt != t.get("path"):
                return None
            return t
    return None


def _authed(t):
    tid = t['id']
    if _managed():
        key = session.get('delegate', '')
        grant = t.get('admin_grants', {}).get(sha256(key)) if key else None
        if not _valid_delegation(grant, t, 'session'):
            return False
        g.delegate = grant
        return True
    return session.get("auth:" + tid) and (time.time() - session.get("t:" + tid, 0) < SESSION_TTL)


def _need(pt):
    t = _tenant_by_req(pt)
    if t and _authed(t):
        return t
    if _managed():
        abort(403)
    return None


def _panel_request():
    origin = request.host_url.rstrip('/')
    return (request.headers.get('X-Limit-Panel') == '1' and
            request.headers.get('Sec-Fetch-Site', 'same-origin') == 'same-origin' and
            request.headers.get('Origin', origin) == origin)


@app.before_request
def _protect_management():
    if _managed() and request.method == 'POST' and request.endpoint != 'delegate_enter' and not _panel_request():
        return jsonify(ok=False, msg='请从租户面板重新发起操作'), 403


def _valid_delegation(grant, t, kind):
    return (request.is_secure and isinstance(grant, dict) and grant.get('role') == 'admin'
            and grant.get('kind') == kind and grant.get('tenant') == t['id']
            and str(t['panel_port']) == _req_port() and t['path'] == request.view_args['pt']
            and grant.get('target') == request.host_url + t['path'] + '/manage/'
            and grant.get('expires', 0) > time.time())


@app.route('/<pt>/manage/enter', methods=['POST'])
def delegate_enter(pt):
    denied = ('授权无效或已过期，请重新打开面板。', 403)
    ticket = request.form.get('ticket', '')
    if not re.fullmatch(r'[a-f0-9]{64}', ticket):
        return denied
    with _lock():
        ts = load_tenants()
        t = _tenant_by_req(pt, ts)
        if not t:
            return denied
        grants = t.get('admin_grants', {})
        grant = grants.get(sha256(ticket))
        if not _valid_delegation(grant, t, 'ticket') or request.headers.get('Origin') != grant['origin']:
            return denied
        # Atomically trade the single-use ticket for a separately revocable session.
        del grants[sha256(ticket)]
        for key, other in list(grants.items()):
            if other.get('owner') == grant['owner'] and other.get('kind') == 'session':
                del grants[key]
        key = secrets.token_hex(32)
        grants[sha256(key)] = dict(grant, kind='session', expires=time.time() + 900)
        save_tenants(ts)
    session.clear()
    session['delegate'] = key
    g.delegate = grant
    return redirect(_panel_path(pt) + '/', code=303)


@app.route('/<pt>/manage/logout')
def delegate_logout(pt):
    with _lock():
        ts = load_tenants()
        t = _tenant_by_req(pt, ts)
        if t and _authed(t):
            del t['admin_grants'][sha256(session['delegate'])]
            save_tenants(ts)
    session.clear()
    return '已退出登录，可以关闭此标签页。'


def _allowed_protocols(t):
    # Only records predating protocol grants default to all. Fail closed on bad data.
    if "allowed_protocols" not in t:
        return set(PROTOCOL_PORTS)
    granted = t["allowed_protocols"]
    if not isinstance(granted, list) or any(not isinstance(k, str) or k not in PROTOCOL_PORTS for k in granted):
        return set()
    return set(granted)


def _node_limit(t, kind):
    # Old tenants have no limits field. Invalid explicit limits must not grant slots.
    limits = t.get('node_limits', {})
    limit = limits.get(kind, 2) if isinstance(limits, dict) else 0
    return limit if type(limit) is int and 0 <= limit <= 1000 else 0


def _tenant_block(t):
    if billing.expired(t):
        if billing.exhausted(t):
            return "租户已到期，流量配额也已耗尽。请联系管理员续期并补充配额。"
        return "租户已到期，节点已停用，请联系管理员续期。"
    if billing.exhausted(t):
        if billing.next_reset(t):
            return "本期流量已耗尽，节点已停用。请等待下次重置或联系管理员。"
        return "流量配额已耗尽，节点已停用，请联系管理员补充配额。"
    if not t.get("enabled", True):
        return "租户已停用，请联系管理员。"
    return ""


def _set_flash(msg, ok=True):
    session["f"] = msg + ('。' + g.node_warning if ok and g.get('node_warning') else '')
    session["fok"] = bool(ok)


def _take_flash():
    return session.pop("f", None), session.pop("fok", True)


def _find_node(t, kind, key):
    if kind == "vless":
        return next((n for n in t.get("vless", []) if str(n["port"]) == str(key)), None)
    if kind == "hy2":
        return next((h for h in t.get("hy2", []) if h["id"] == key), None)
    return None


def _q(s):
    return urllib.parse.quote(str(s), safe="")


def vless_link(node):
    sec = node.get("security", "none")
    q = [("encryption", "none")]
    flow = _vless_flow(node)
    if flow:
        q.append(("flow", flow))
    q.append(("type", "tcp"))
    if sec == "reality":
        q.append(("security", "reality"))
        if node.get("sni"):
            q.append(("sni", node["sni"]))
        q.append(("fp", "chrome"))
        if node.get("reality_public"):
            q.append(("pbk", node["reality_public"]))
        if node.get("short_id"):
            q.append(("sid", node["short_id"]))
    elif sec == "tls":
        q.append(("security", "tls")); q.append(("fp", "chrome"))
        if node.get("sni"):
            q.append(("sni", node["sni"]))
    else:
        q.append(("security", "none"))
    qs = "&".join("%s=%s" % (k, _q(v)) for k, v in q)
    return "vless://%s@%s:%d?%s#%s" % (_q(node["uuid"]), SERVER_IP, int(node["port"]), qs,
                                       _q(node.get("remark") or ("VLESS-REALITY %d" % int(node["port"]))))


def hy2_link(node):
    q = []
    if node.get("sni"):
        q.append("sni=%s" % _q(node["sni"]))
    q.append("insecure=1")
    return "hysteria2://%s@%s:%d/?%s#%s" % (
        _q(node.get("password", "")), SERVER_IP, int(node["port"]), "&".join(q),
        _q(node.get("name") or ("hy2%d" % int(node["port"]))))


QRLIB = r'''/**
 * Minified by jsDelivr using Terser v5.37.0.
 * Original file: /npm/qrcode-generator@1.4.4/qrcode.js
 *
 * Do NOT use SRI with dynamically generated files! More information: https://www.jsdelivr.com/using-sri-with-dynamic-files
 */
var qrcode=function(){var t=function(t,r){var e=t,n=g[r],o=null,i=0,a=null,u=[],f={},c=function(t,r){o=function(t){for(var r=new Array(t),e=0;e<t;e+=1){r[e]=new Array(t);for(var n=0;n<t;n+=1)r[e][n]=null}return r}(i=4*e+17),l(0,0),l(i-7,0),l(0,i-7),s(),h(),d(t,r),e>=7&&v(t),null==a&&(a=p(e,n,u)),w(a,r)},l=function(t,r){for(var e=-1;e<=7;e+=1)if(!(t+e<=-1||i<=t+e))for(var n=-1;n<=7;n+=1)r+n<=-1||i<=r+n||(o[t+e][r+n]=0<=e&&e<=6&&(0==n||6==n)||0<=n&&n<=6&&(0==e||6==e)||2<=e&&e<=4&&2<=n&&n<=4)},h=function(){for(var t=8;t<i-8;t+=1)null==o[t][6]&&(o[t][6]=t%2==0);for(var r=8;r<i-8;r+=1)null==o[6][r]&&(o[6][r]=r%2==0)},s=function(){for(var t=B.getPatternPosition(e),r=0;r<t.length;r+=1)for(var n=0;n<t.length;n+=1){var i=t[r],a=t[n];if(null==o[i][a])for(var u=-2;u<=2;u+=1)for(var f=-2;f<=2;f+=1)o[i+u][a+f]=-2==u||2==u||-2==f||2==f||0==u&&0==f}},v=function(t){for(var r=B.getBCHTypeNumber(e),n=0;n<18;n+=1){var a=!t&&1==(r>>n&1);o[Math.floor(n/3)][n%3+i-8-3]=a}for(n=0;n<18;n+=1){a=!t&&1==(r>>n&1);o[n%3+i-8-3][Math.floor(n/3)]=a}},d=function(t,r){for(var e=n<<3|r,a=B.getBCHTypeInfo(e),u=0;u<15;u+=1){var f=!t&&1==(a>>u&1);u<6?o[u][8]=f:u<8?o[u+1][8]=f:o[i-15+u][8]=f}for(u=0;u<15;u+=1){f=!t&&1==(a>>u&1);u<8?o[8][i-u-1]=f:u<9?o[8][15-u-1+1]=f:o[8][15-u-1]=f}o[i-8][8]=!t},w=function(t,r){for(var e=-1,n=i-1,a=7,u=0,f=B.getMaskFunction(r),c=i-1;c>0;c-=2)for(6==c&&(c-=1);;){for(var g=0;g<2;g+=1)if(null==o[n][c-g]){var l=!1;u<t.length&&(l=1==(t[u]>>>a&1)),f(n,c-g)&&(l=!l),o[n][c-g]=l,-1==(a-=1)&&(u+=1,a=7)}if((n+=e)<0||i<=n){n-=e,e=-e;break}}},p=function(t,r,e){for(var n=A.getRSBlocks(t,r),o=b(),i=0;i<e.length;i+=1){var a=e[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var u=0;for(i=0;i<n.length;i+=1)u+=n[i].dataCount;if(o.getLengthInBits()>8*u)throw"code length overflow. ("+o.getLengthInBits()+">"+8*u+")";for(o.getLengthInBits()+4<=8*u&&o.put(0,4);o.getLengthInBits()%8!=0;)o.putBit(!1);for(;!(o.getLengthInBits()>=8*u||(o.put(236,8),o.getLengthInBits()>=8*u));)o.put(17,8);return function(t,r){for(var e=0,n=0,o=0,i=new Array(r.length),a=new Array(r.length),u=0;u<r.length;u+=1){var f=r[u].dataCount,c=r[u].totalCount-f;n=Math.max(n,f),o=Math.max(o,c),i[u]=new Array(f);for(var g=0;g<i[u].length;g+=1)i[u][g]=255&t.getBuffer()[g+e];e+=f;var l=B.getErrorCorrectPolynomial(c),h=k(i[u],l.getLength()-1).mod(l);for(a[u]=new Array(l.getLength()-1),g=0;g<a[u].length;g+=1){var s=g+h.getLength()-a[u].length;a[u][g]=s>=0?h.getAt(s):0}}var v=0;for(g=0;g<r.length;g+=1)v+=r[g].totalCount;var d=new Array(v),w=0;for(g=0;g<n;g+=1)for(u=0;u<r.length;u+=1)g<i[u].length&&(d[w]=i[u][g],w+=1);for(g=0;g<o;g+=1)for(u=0;u<r.length;u+=1)g<a[u].length&&(d[w]=a[u][g],w+=1);return d}(o,n)};f.addData=function(t,r){var e=null;switch(r=r||"Byte"){case"Numeric":e=M(t);break;case"Alphanumeric":e=x(t);break;case"Byte":e=m(t);break;case"Kanji":e=L(t);break;default:throw"mode:"+r}u.push(e),a=null},f.isDark=function(t,r){if(t<0||i<=t||r<0||i<=r)throw t+","+r;return o[t][r]},f.getModuleCount=function(){return i},f.make=function(){if(e<1){for(var t=1;t<40;t++){for(var r=A.getRSBlocks(t,n),o=b(),i=0;i<u.length;i++){var a=u[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var g=0;for(i=0;i<r.length;i++)g+=r[i].dataCount;if(o.getLengthInBits()<=8*g)break}e=t}c(!1,function(){for(var t=0,r=0,e=0;e<8;e+=1){c(!0,e);var n=B.getLostPoint(f);(0==e||t>n)&&(t=n,r=e)}return r}())},f.createTableTag=function(t,r){t=t||2;var e="";e+='<table style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: "+(r=void 0===r?4*t:r)+"px;",e+='">',e+="<tbody>";for(var n=0;n<f.getModuleCount();n+=1){e+="<tr>";for(var o=0;o<f.getModuleCount();o+=1)e+='<td style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: 0px;",e+=" width: "+t+"px;",e+=" height: "+t+"px;",e+=" background-color: ",e+=f.isDark(n,o)?"#000000":"#ffffff",e+=";",e+='"/>';e+="</tr>"}return e+="</tbody>",e+="</table>"},f.createSvgTag=function(t,r,e,n){var o={};"object"==typeof arguments[0]&&(t=(o=arguments[0]).cellSize,r=o.margin,e=o.alt,n=o.title),t=t||2,r=void 0===r?4*t:r,(e="string"==typeof e?{text:e}:e||{}).text=e.text||null,e.id=e.text?e.id||"qrcode-description":null,(n="string"==typeof n?{text:n}:n||{}).text=n.text||null,n.id=n.text?n.id||"qrcode-title":null;var i,a,u,c,g=f.getModuleCount()*t+2*r,l="";for(c="l"+t+",0 0,"+t+" -"+t+",0 0,-"+t+"z ",l+='<svg version="1.1" xmlns="http://www.w3.org/2000/svg"',l+=o.scalable?"":' width="'+g+'px" height="'+g+'px"',l+=' viewBox="0 0 '+g+" "+g+'" ',l+=' preserveAspectRatio="xMinYMin meet"',l+=n.text||e.text?' role="img" aria-labelledby="'+y([n.id,e.id].join(" ").trim())+'"':"",l+=">",l+=n.text?'<title id="'+y(n.id)+'">'+y(n.text)+"</title>":"",l+=e.text?'<description id="'+y(e.id)+'">'+y(e.text)+"</description>":"",l+='<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>',l+='<path d="',a=0;a<f.getModuleCount();a+=1)for(u=a*t+r,i=0;i<f.getModuleCount();i+=1)f.isDark(a,i)&&(l+="M"+(i*t+r)+","+u+c);return l+='" stroke="transparent" fill="black"/>',l+="</svg>"},f.createDataURL=function(t,r){t=t||2,r=void 0===r?4*t:r;var e=f.getModuleCount()*t+2*r,n=r,o=e-r;return I(e,e,(function(r,e){if(n<=r&&r<o&&n<=e&&e<o){var i=Math.floor((r-n)/t),a=Math.floor((e-n)/t);return f.isDark(a,i)?0:1}return 1}))},f.createImgTag=function(t,r,e){t=t||2,r=void 0===r?4*t:r;var n=f.getModuleCount()*t+2*r,o="";return o+="<img",o+=' src="',o+=f.createDataURL(t,r),o+='"',o+=' width="',o+=n,o+='"',o+=' height="',o+=n,o+='"',e&&(o+=' alt="',o+=y(e),o+='"'),o+="/>"};var y=function(t){for(var r="",e=0;e<t.length;e+=1){var n=t.charAt(e);switch(n){case"<":r+="&lt;";break;case">":r+="&gt;";break;case"&":r+="&amp;";break;case'"':r+="&quot;";break;default:r+=n}}return r};return f.createASCII=function(t,r){if((t=t||1)<2)return function(t){t=void 0===t?2:t;var r,e,n,o,i,a=1*f.getModuleCount()+2*t,u=t,c=a-t,g={"██":"█","█ ":"▀"," █":"▄","  ":" "},l={"██":"▀","█ ":"▀"," █":" ","  ":" "},h="";for(r=0;r<a;r+=2){for(n=Math.floor((r-u)/1),o=Math.floor((r+1-u)/1),e=0;e<a;e+=1)i="█",u<=e&&e<c&&u<=r&&r<c&&f.isDark(n,Math.floor((e-u)/1))&&(i=" "),u<=e&&e<c&&u<=r+1&&r+1<c&&f.isDark(o,Math.floor((e-u)/1))?i+=" ":i+="█",h+=t<1&&r+1>=c?l[i]:g[i];h+="\n"}return a%2&&t>0?h.substring(0,h.length-a-1)+Array(a+1).join("▀"):h.substring(0,h.length-1)}(r);t-=1,r=void 0===r?2*t:r;var e,n,o,i,a=f.getModuleCount()*t+2*r,u=r,c=a-r,g=Array(t+1).join("██"),l=Array(t+1).join("  "),h="",s="";for(e=0;e<a;e+=1){for(o=Math.floor((e-u)/t),s="",n=0;n<a;n+=1)i=1,u<=n&&n<c&&u<=e&&e<c&&f.isDark(o,Math.floor((n-u)/t))&&(i=0),s+=i?g:l;for(o=0;o<t;o+=1)h+=s+"\n"}return h.substring(0,h.length-1)},f.renderTo2dContext=function(t,r){r=r||2;for(var e=f.getModuleCount(),n=0;n<e;n++)for(var o=0;o<e;o++)t.fillStyle=f.isDark(n,o)?"black":"white",t.fillRect(n*r,o*r,r,r)},f};t.stringToBytes=(t.stringToBytesFuncs={default:function(t){for(var r=[],e=0;e<t.length;e+=1){var n=t.charCodeAt(e);r.push(255&n)}return r}}).default,t.createStringToBytes=function(t,r){var e=function(){for(var e=S(t),n=function(){var t=e.read();if(-1==t)throw"eof";return t},o=0,i={};;){var a=e.read();if(-1==a)break;var u=n(),f=n()<<8|n();i[String.fromCharCode(a<<8|u)]=f,o+=1}if(o!=r)throw o+" != "+r;return i}(),n="?".charCodeAt(0);return function(t){for(var r=[],o=0;o<t.length;o+=1){var i=t.charCodeAt(o);if(i<128)r.push(i);else{var a=e[t.charAt(o)];"number"==typeof a?(255&a)==a?r.push(a):(r.push(a>>>8),r.push(255&a)):r.push(n)}}return r}};var r,e,n,o,i,a=1,u=2,f=4,c=8,g={L:1,M:0,Q:3,H:2},l=0,h=1,s=2,v=3,d=4,w=5,p=6,y=7,B=(r=[[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],[6,26,50,74,98],[6,30,54,78,102],[6,28,54,80,106],[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],[6,26,50,74,98,122],[6,30,54,78,102,126],[6,26,52,78,104,130],[6,30,56,82,108,134],[6,34,60,86,112,138],[6,30,58,86,114,142],[6,34,62,90,118,146],[6,30,54,78,102,126,150],[6,24,50,76,102,128,154],[6,28,54,80,106,132,158],[6,32,58,84,110,136,162],[6,26,54,82,110,138,166],[6,30,58,86,114,142,170]],e=1335,n=7973,i=function(t){for(var r=0;0!=t;)r+=1,t>>>=1;return r},(o={}).getBCHTypeInfo=function(t){for(var r=t<<10;i(r)-i(e)>=0;)r^=e<<i(r)-i(e);return 21522^(t<<10|r)},o.getBCHTypeNumber=function(t){for(var r=t<<12;i(r)-i(n)>=0;)r^=n<<i(r)-i(n);return t<<12|r},o.getPatternPosition=function(t){return r[t-1]},o.getMaskFunction=function(t){switch(t){case l:return function(t,r){return(t+r)%2==0};case h:return function(t,r){return t%2==0};case s:return function(t,r){return r%3==0};case v:return function(t,r){return(t+r)%3==0};case d:return function(t,r){return(Math.floor(t/2)+Math.floor(r/3))%2==0};case w:return function(t,r){return t*r%2+t*r%3==0};case p:return function(t,r){return(t*r%2+t*r%3)%2==0};case y:return function(t,r){return(t*r%3+(t+r)%2)%2==0};default:throw"bad maskPattern:"+t}},o.getErrorCorrectPolynomial=function(t){for(var r=k([1],0),e=0;e<t;e+=1)r=r.multiply(k([1,C.gexp(e)],0));return r},o.getLengthInBits=function(t,r){if(1<=r&&r<10)switch(t){case a:return 10;case u:return 9;case f:case c:return 8;default:throw"mode:"+t}else if(r<27)switch(t){case a:return 12;case u:return 11;case f:return 16;case c:return 10;default:throw"mode:"+t}else{if(!(r<41))throw"type:"+r;switch(t){case a:return 14;case u:return 13;case f:return 16;case c:return 12;default:throw"mode:"+t}}},o.getLostPoint=function(t){for(var r=t.getModuleCount(),e=0,n=0;n<r;n+=1)for(var o=0;o<r;o+=1){for(var i=0,a=t.isDark(n,o),u=-1;u<=1;u+=1)if(!(n+u<0||r<=n+u))for(var f=-1;f<=1;f+=1)o+f<0||r<=o+f||0==u&&0==f||a==t.isDark(n+u,o+f)&&(i+=1);i>5&&(e+=3+i-5)}for(n=0;n<r-1;n+=1)for(o=0;o<r-1;o+=1){var c=0;t.isDark(n,o)&&(c+=1),t.isDark(n+1,o)&&(c+=1),t.isDark(n,o+1)&&(c+=1),t.isDark(n+1,o+1)&&(c+=1),0!=c&&4!=c||(e+=3)}for(n=0;n<r;n+=1)for(o=0;o<r-6;o+=1)t.isDark(n,o)&&!t.isDark(n,o+1)&&t.isDark(n,o+2)&&t.isDark(n,o+3)&&t.isDark(n,o+4)&&!t.isDark(n,o+5)&&t.isDark(n,o+6)&&(e+=40);for(o=0;o<r;o+=1)for(n=0;n<r-6;n+=1)t.isDark(n,o)&&!t.isDark(n+1,o)&&t.isDark(n+2,o)&&t.isDark(n+3,o)&&t.isDark(n+4,o)&&!t.isDark(n+5,o)&&t.isDark(n+6,o)&&(e+=40);var g=0;for(o=0;o<r;o+=1)for(n=0;n<r;n+=1)t.isDark(n,o)&&(g+=1);return e+=Math.abs(100*g/r/r-50)/5*10},o),C=function(){for(var t=new Array(256),r=new Array(256),e=0;e<8;e+=1)t[e]=1<<e;for(e=8;e<256;e+=1)t[e]=t[e-4]^t[e-5]^t[e-6]^t[e-8];for(e=0;e<255;e+=1)r[t[e]]=e;var n={glog:function(t){if(t<1)throw"glog("+t+")";return r[t]},gexp:function(r){for(;r<0;)r+=255;for(;r>=256;)r-=255;return t[r]}};return n}();function k(t,r){if(void 0===t.length)throw t.length+"/"+r;var e=function(){for(var e=0;e<t.length&&0==t[e];)e+=1;for(var n=new Array(t.length-e+r),o=0;o<t.length-e;o+=1)n[o]=t[o+e];return n}(),n={getAt:function(t){return e[t]},getLength:function(){return e.length},multiply:function(t){for(var r=new Array(n.getLength()+t.getLength()-1),e=0;e<n.getLength();e+=1)for(var o=0;o<t.getLength();o+=1)r[e+o]^=C.gexp(C.glog(n.getAt(e))+C.glog(t.getAt(o)));return k(r,0)},mod:function(t){if(n.getLength()-t.getLength()<0)return n;for(var r=C.glog(n.getAt(0))-C.glog(t.getAt(0)),e=new Array(n.getLength()),o=0;o<n.getLength();o+=1)e[o]=n.getAt(o);for(o=0;o<t.getLength();o+=1)e[o]^=C.gexp(C.glog(t.getAt(o))+r);return k(e,0).mod(t)}};return n}var A=function(){var t=[[1,26,19],[1,26,16],[1,26,13],[1,26,9],[1,44,34],[1,44,28],[1,44,22],[1,44,16],[1,70,55],[1,70,44],[2,35,17],[2,35,13],[1,100,80],[2,50,32],[2,50,24],[4,25,9],[1,134,108],[2,67,43],[2,33,15,2,34,16],[2,33,11,2,34,12],[2,86,68],[4,43,27],[4,43,19],[4,43,15],[2,98,78],[4,49,31],[2,32,14,4,33,15],[4,39,13,1,40,14],[2,121,97],[2,60,38,2,61,39],[4,40,18,2,41,19],[4,40,14,2,41,15],[2,146,116],[3,58,36,2,59,37],[4,36,16,4,37,17],[4,36,12,4,37,13],[2,86,68,2,87,69],[4,69,43,1,70,44],[6,43,19,2,44,20],[6,43,15,2,44,16],[4,101,81],[1,80,50,4,81,51],[4,50,22,4,51,23],[3,36,12,8,37,13],[2,116,92,2,117,93],[6,58,36,2,59,37],[4,46,20,6,47,21],[7,42,14,4,43,15],[4,133,107],[8,59,37,1,60,38],[8,44,20,4,45,21],[12,33,11,4,34,12],[3,145,115,1,146,116],[4,64,40,5,65,41],[11,36,16,5,37,17],[11,36,12,5,37,13],[5,109,87,1,110,88],[5,65,41,5,66,42],[5,54,24,7,55,25],[11,36,12,7,37,13],[5,122,98,1,123,99],[7,73,45,3,74,46],[15,43,19,2,44,20],[3,45,15,13,46,16],[1,135,107,5,136,108],[10,74,46,1,75,47],[1,50,22,15,51,23],[2,42,14,17,43,15],[5,150,120,1,151,121],[9,69,43,4,70,44],[17,50,22,1,51,23],[2,42,14,19,43,15],[3,141,113,4,142,114],[3,70,44,11,71,45],[17,47,21,4,48,22],[9,39,13,16,40,14],[3,135,107,5,136,108],[3,67,41,13,68,42],[15,54,24,5,55,25],[15,43,15,10,44,16],[4,144,116,4,145,117],[17,68,42],[17,50,22,6,51,23],[19,46,16,6,47,17],[2,139,111,7,140,112],[17,74,46],[7,54,24,16,55,25],[34,37,13],[4,151,121,5,152,122],[4,75,47,14,76,48],[11,54,24,14,55,25],[16,45,15,14,46,16],[6,147,117,4,148,118],[6,73,45,14,74,46],[11,54,24,16,55,25],[30,46,16,2,47,17],[8,132,106,4,133,107],[8,75,47,13,76,48],[7,54,24,22,55,25],[22,45,15,13,46,16],[10,142,114,2,143,115],[19,74,46,4,75,47],[28,50,22,6,51,23],[33,46,16,4,47,17],[8,152,122,4,153,123],[22,73,45,3,74,46],[8,53,23,26,54,24],[12,45,15,28,46,16],[3,147,117,10,148,118],[3,73,45,23,74,46],[4,54,24,31,55,25],[11,45,15,31,46,16],[7,146,116,7,147,117],[21,73,45,7,74,46],[1,53,23,37,54,24],[19,45,15,26,46,16],[5,145,115,10,146,116],[19,75,47,10,76,48],[15,54,24,25,55,25],[23,45,15,25,46,16],[13,145,115,3,146,116],[2,74,46,29,75,47],[42,54,24,1,55,25],[23,45,15,28,46,16],[17,145,115],[10,74,46,23,75,47],[10,54,24,35,55,25],[19,45,15,35,46,16],[17,145,115,1,146,116],[14,74,46,21,75,47],[29,54,24,19,55,25],[11,45,15,46,46,16],[13,145,115,6,146,116],[14,74,46,23,75,47],[44,54,24,7,55,25],[59,46,16,1,47,17],[12,151,121,7,152,122],[12,75,47,26,76,48],[39,54,24,14,55,25],[22,45,15,41,46,16],[6,151,121,14,152,122],[6,75,47,34,76,48],[46,54,24,10,55,25],[2,45,15,64,46,16],[17,152,122,4,153,123],[29,74,46,14,75,47],[49,54,24,10,55,25],[24,45,15,46,46,16],[4,152,122,18,153,123],[13,74,46,32,75,47],[48,54,24,14,55,25],[42,45,15,32,46,16],[20,147,117,4,148,118],[40,75,47,7,76,48],[43,54,24,22,55,25],[10,45,15,67,46,16],[19,148,118,6,149,119],[18,75,47,31,76,48],[34,54,24,34,55,25],[20,45,15,61,46,16]],r=function(t,r){var e={};return e.totalCount=t,e.dataCount=r,e},e={};return e.getRSBlocks=function(e,n){var o=function(r,e){switch(e){case g.L:return t[4*(r-1)+0];case g.M:return t[4*(r-1)+1];case g.Q:return t[4*(r-1)+2];case g.H:return t[4*(r-1)+3];default:return}}(e,n);if(void 0===o)throw"bad rs block @ typeNumber:"+e+"/errorCorrectionLevel:"+n;for(var i=o.length/3,a=[],u=0;u<i;u+=1)for(var f=o[3*u+0],c=o[3*u+1],l=o[3*u+2],h=0;h<f;h+=1)a.push(r(c,l));return a},e}(),b=function(){var t=[],r=0,e={getBuffer:function(){return t},getAt:function(r){var e=Math.floor(r/8);return 1==(t[e]>>>7-r%8&1)},put:function(t,r){for(var n=0;n<r;n+=1)e.putBit(1==(t>>>r-n-1&1))},getLengthInBits:function(){return r},putBit:function(e){var n=Math.floor(r/8);t.length<=n&&t.push(0),e&&(t[n]|=128>>>r%8),r+=1}};return e},M=function(t){var r=a,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+2<r.length;)t.put(o(r.substring(n,n+3)),10),n+=3;n<r.length&&(r.length-n==1?t.put(o(r.substring(n,n+1)),4):r.length-n==2&&t.put(o(r.substring(n,n+2)),7))}},o=function(t){for(var r=0,e=0;e<t.length;e+=1)r=10*r+i(t.charAt(e));return r},i=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);throw"illegal char :"+t};return n},x=function(t){var r=u,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+1<r.length;)t.put(45*o(r.charAt(n))+o(r.charAt(n+1)),11),n+=2;n<r.length&&t.put(o(r.charAt(n)),6)}},o=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);if("A"<=t&&t<="Z")return t.charCodeAt(0)-"A".charCodeAt(0)+10;switch(t){case" ":return 36;case"$":return 37;case"%":return 38;case"*":return 39;case"+":return 40;case"-":return 41;case".":return 42;case"/":return 43;case":":return 44;default:throw"illegal char :"+t}};return n},m=function(r){var e=f,n=t.stringToBytes(r),o={getMode:function(){return e},getLength:function(t){return n.length},write:function(t){for(var r=0;r<n.length;r+=1)t.put(n[r],8)}};return o},L=function(r){var e=c,n=t.stringToBytesFuncs.SJIS;if(!n)throw"sjis not supported.";!function(){var t=n("友");if(2!=t.length||38726!=(t[0]<<8|t[1]))throw"sjis not supported."}();var o=n(r),i={getMode:function(){return e},getLength:function(t){return~~(o.length/2)},write:function(t){for(var r=o,e=0;e+1<r.length;){var n=(255&r[e])<<8|255&r[e+1];if(33088<=n&&n<=40956)n-=33088;else{if(!(57408<=n&&n<=60351))throw"illegal char at "+(e+1)+"/"+n;n-=49472}n=192*(n>>>8&255)+(255&n),t.put(n,13),e+=2}if(e<r.length)throw"illegal char at "+(e+1)}};return i},D=function(){var t=[],r={writeByte:function(r){t.push(255&r)},writeShort:function(t){r.writeByte(t),r.writeByte(t>>>8)},writeBytes:function(t,e,n){e=e||0,n=n||t.length;for(var o=0;o<n;o+=1)r.writeByte(t[o+e])},writeString:function(t){for(var e=0;e<t.length;e+=1)r.writeByte(t.charCodeAt(e))},toByteArray:function(){return t},toString:function(){var r="";r+="[";for(var e=0;e<t.length;e+=1)e>0&&(r+=","),r+=t[e];return r+="]"}};return r},S=function(t){var r=t,e=0,n=0,o=0,i={read:function(){for(;o<8;){if(e>=r.length){if(0==o)return-1;throw"unexpected end of file./"+o}var t=r.charAt(e);if(e+=1,"="==t)return o=0,-1;t.match(/^\s$/)||(n=n<<6|a(t.charCodeAt(0)),o+=6)}var i=n>>>o-8&255;return o-=8,i}},a=function(t){if(65<=t&&t<=90)return t-65;if(97<=t&&t<=122)return t-97+26;if(48<=t&&t<=57)return t-48+52;if(43==t)return 62;if(47==t)return 63;throw"c:"+t};return i},I=function(t,r,e){for(var n=function(t,r){var e=t,n=r,o=new Array(t*r),i={setPixel:function(t,r,n){o[r*e+t]=n},write:function(t){t.writeString("GIF87a"),t.writeShort(e),t.writeShort(n),t.writeByte(128),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(255),t.writeByte(255),t.writeByte(255),t.writeString(","),t.writeShort(0),t.writeShort(0),t.writeShort(e),t.writeShort(n),t.writeByte(0);var r=a(2);t.writeByte(2);for(var o=0;r.length-o>255;)t.writeByte(255),t.writeBytes(r,o,255),o+=255;t.writeByte(r.length-o),t.writeBytes(r,o,r.length-o),t.writeByte(0),t.writeString(";")}},a=function(t){for(var r=1<<t,e=1+(1<<t),n=t+1,i=u(),a=0;a<r;a+=1)i.add(String.fromCharCode(a));i.add(String.fromCharCode(r)),i.add(String.fromCharCode(e));var f,c,g,l=D(),h=(f=l,c=0,g=0,{write:function(t,r){if(t>>>r!=0)throw"length over";for(;c+r>=8;)f.writeByte(255&(t<<c|g)),r-=8-c,t>>>=8-c,g=0,c=0;g|=t<<c,c+=r},flush:function(){c>0&&f.writeByte(g)}});h.write(r,n);var s=0,v=String.fromCharCode(o[s]);for(s+=1;s<o.length;){var d=String.fromCharCode(o[s]);s+=1,i.contains(v+d)?v+=d:(h.write(i.indexOf(v),n),i.size()<4095&&(i.size()==1<<n&&(n+=1),i.add(v+d)),v=d)}return h.write(i.indexOf(v),n),h.write(e,n),h.flush(),l.toByteArray()},u=function(){var t={},r=0,e={add:function(n){if(e.contains(n))throw"dup key:"+n;t[n]=r,r+=1},size:function(){return r},indexOf:function(r){return t[r]},contains:function(r){return void 0!==t[r]}};return e};return i}(t,r),o=0;o<r;o+=1)for(var i=0;i<t;i+=1)n.setPixel(i,o,e(i,o));var a=D();n.write(a);for(var u=function(){var t=0,r=0,e=0,n="",o={},i=function(t){n+=String.fromCharCode(a(63&t))},a=function(t){if(t<0);else{if(t<26)return 65+t;if(t<52)return t-26+97;if(t<62)return t-52+48;if(62==t)return 43;if(63==t)return 47}throw"n:"+t};return o.writeByte=function(n){for(t=t<<8|255&n,r+=8,e+=1;r>=6;)i(t>>>r-6),r-=6},o.flush=function(){if(r>0&&(i(t<<6-r),t=0,r=0),e%3!=0)for(var o=3-e%3,a=0;a<o;a+=1)n+="="},o.toString=function(){return n},o}(),f=a.toByteArray(),c=0;c<f.length;c+=1)u.writeByte(f[c]);return u.flush(),"data:image/gif;base64,"+u};return t}();qrcode.stringToBytesFuncs["UTF-8"]=function(t){return function(t){for(var r=[],e=0;e<t.length;e++){var n=t.charCodeAt(e);n<128?r.push(n):n<2048?r.push(192|n>>6,128|63&n):n<55296||n>=57344?r.push(224|n>>12,128|n>>6&63,128|63&n):(e++,n=65536+((1023&n)<<10|1023&t.charCodeAt(e)),r.push(240|n>>18,128|n>>12&63,128|n>>6&63,128|63&n))}return r}(t)},function(t){"function"==typeof define&&define.amd?define([],t):"object"==typeof exports&&(module.exports=t())}((function(){return qrcode}));
//# sourceMappingURL=/sm/26b4b0d0b1e283d6b3ec9857ac597d7a60c76ac17be1ef4c965f03086de426bb.map'''

LOGIN_TPL = r"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HuiLang 租户登录</title><style>{{ css|safe }}</style></head><body>
<div class="login-shell"><div class="login-card"><div class="logo"></div>
<h2>HuiLang 租户登录</h2>
{% if err %}<div class="login-err">{{ err }}</div>{% endif %}
<form method="post" action="{{ P }}/login">
<div class="field"><label class="field-label">用户名</label><input type="text" name="username" autocomplete="username"></div>
<div class="field"><label class="field-label">密码</label><input type="password" name="password" autocomplete="current-password"></div>
<button class="btn-primary" type="submit">登 录</button>
</form></div></div></body></html>"""


DASH_TPL = r"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HuiLang 租户面板</title><style>{{ css|safe }}</style><script>{{ qrlib|safe }}</script></head><body class="console tenant-console">
<div class="topbar">
  <div class="brand"><span id="page-title">HuiLang 租户面板</span><span class="tenant-name">{{ t.name }}</span></div>
  <div class="top-actions">
    <span class="tag mono">{{ version }}</span>
    <button type="button" class="theme-btn" id="themeBtn" aria-label="切换日夜主题" title="切换日夜主题">☾</button>
    <a class="logout-link" href="{{ P }}/logout">退出登录</a>
  </div>
</div>
<main class="wrap" id="tenant-content">

  <span hidden id="op-result" data-ok="{{ 1 if flash_ok else 0 }}">{{ flash_msg or '' }}</span>
  {% macro meter(n) -%}
    <td data-label="已用流量" class="usage-cell">
      <strong class="traffic-used">{{ human(used_bytes(n)) }}</strong>
    </td>
  {%- endmacro %}
  <div class="panel" id="quota-panel" data-level="{{ level }}" data-blocked="{{ 1 if blocked else 0 }}">
    <div class="panel-head"><span>流量配额</span></div>
    <div class="quota-body">
      <div class="quota-values">
        <div>已用流量<strong id="q-used">{{ used_h }}</strong></div>
        <div>剩余流量<strong id="q-left">{{ remaining_h }}</strong></div>
      </div>
      <div class="tenant-gauge"><span id="q-fill" style="width:{{ pct }}%"></span></div>
      <div class="quota-info">
        <div class="traffic-down" title="本租户启用节点的上行与下行速率之和，约每秒刷新">↓ 下载速率 <strong id="q-down">{{ rate_down }}</strong></div>
        <div id="q-expiry">{{ expiry_note }}</div>
      </div>
      <div id="q-renewal" class="tenant-renewal" {% if not next_reset %}hidden{% endif %}>
        <span id="q-reset-time">{% if next_reset %}下次重置：{{ next_reset }}（北京时间）{% endif %}</span>
        <strong id="q-refill">{% if next_reset %}重置后流量：{{ next_quota_gb }} GB{% endif %}</strong>
      </div>
      <div id="q-warning" role="status">{{ warning }}</div>
    </div>
    {% if not blocked and not allowed %}
    <div class="ops-note" role="status">暂未获得新增节点的权限。如需开通，请联系管理员。</div>
    {% endif %}
  </div>

  {% macro subscription_button() -%}
    <button type="button" class="btn-sm-reset" aria-haspopup="dialog" aria-controls="subscription-modal" onclick="openSubscription(this)">复制订阅</button>
  {%- endmacro %}
  {% if not (allowed or t.vless or t.hy2) %}
  <div class="panel">
    <div class="panel-head"><span>我的节点</span>{{ subscription_button() }}</div>
  </div>
  {% endif %}

  {% macro node_header(kind, title, modal) %}
    {% set count = t[kind]|length %}
    <div class="panel-head">
      <div class="node-heading">
        <span>{{ title }} 节点</span>
        <span class="count" title="已有节点 / 数量上限">{{ count }} / {{ limits[kind] }}</span>
      </div>
      <div class="node-actions">
        {{ subscription_button() }}
        {% if kind in installable %}<button type="button" class="btn-sm" onclick="openAdd('{{ modal }}')">添加节点</button>
        {% elif kind in allowed %}<span class="tag">{{ '已超上限' if count > limits[kind] else ('已达上限' if limits[kind] else '禁止新增') }}</span>
        {% elif not blocked %}<span class="tag">仅管理已有节点</span>{% endif %}
      </div>
    </div>
  {% endmacro %}
  {% if 'vless' in allowed or t.vless %}
  <div class="panel" id="vless-panel">
    {{ node_header('vless', 'VLESS-REALITY', 'addVlessModal') }}
    {% if t.vless %}
    <table>
      <thead><tr><th>名称</th><th>端口</th><th>安全 · 网络</th><th>SNI</th><th>已用流量</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
      {% for n in t.vless %}
      {% set active = n.enabled|default(true) and not blocked %}
      <tr data-node="{{ n.port }}" class="{{ '' if active else 'paused' }}">
        <td><span class="mono" style="font-weight:600;">{{ n.remark or ('VLESS-REALITY ' ~ n.port) }}</span></td>
        <td class="mono" data-label="端口">{{ n.port }}</td>
        <td data-label="安全 · 网络">{{ ('REALITY' if n.security=='reality' else ('TLS' if n.security=='tls' else '无')) }} · {{ n.network|upper }}</td>
        <td class="mono" data-label="SNI">{{ n.sni or '—' }}</td>
        {{ meter(n) }}
        <td class="row-state">{% if active %}<span class="tag status-run">运行中</span>{% else %}<span class="tag status-pause">已暂停</span>{% endif %}</td>
        <td>
          <div class="row-actions">
            <button type="button" class="btn-sm-reset" data-l="{{ n.link|e }}" onclick="copyText(this.getAttribute('data-l'),'已复制链接')">复制链接</button>
            <button type="button" class="btn-sm-reset" data-l="{{ n.link|e }}" data-name="{{ n.remark or ('VLESS-REALITY ' ~ n.port) }}" onclick="showQR(this.dataset.l,this.dataset.name)">二维码</button>
            <button type="button" class="btn-sm-reset" onclick="copyYaml('vless','{{ n.port }}')">导出YAML</button>
            <button type="button" class="btn-sm-reset" data-secret="{{ n.uuid }}" onclick="openSetSecret('vless','{{ n.port }}',this.dataset.secret)">UUID</button>
            <button type="button" class="btn-sm{{ '-warn' if active else '-resume' }}" data-enabled="{{ 1 if active else 0 }}" onclick="postToggle(this,'{{ P }}/toggle/vless/{{ n.port }}')"{% if blocked %} disabled{% endif %}>{{ '暂停' if active else '恢复' }}</button>
            <form method="post" action="{{ P }}/del/vless/{{ n.port }}" style="margin:0;" data-confirm="确定删除该节点？"><button type="submit" class="btn-sm-danger">删除</button></form>
          </div>
        </td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}<div class="empty-state">暂无 VLESS-REALITY 节点</div>{% endif %}
  </div>
  {% endif %}

  {% if 'hy2' in allowed or t.hy2 %}
  <div class="panel" id="hy2-panel">
    {{ node_header('hy2', 'Hysteria2', 'addHy2Modal') }}
    {% if t.hy2 %}
    <table>
      <thead><tr><th>名称</th><th>端口</th><th>安全 · 网络</th><th>SNI</th><th>已用流量</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
      {% for h in t.hy2 %}
      {% set active = h.enabled|default(true) and not blocked %}
      <tr data-node="{{ h.id }}" class="{{ '' if active else 'paused' }}">
        <td><span class="mono" style="font-weight:600;">{{ h.name or ('hy2' ~ h.port) }}</span></td>
        <td class="mono" data-label="端口">{{ h.port }}</td>
        <td data-label="安全 · 网络">TLS · UDP</td>
        <td class="mono" data-label="SNI">{{ h.sni or '—' }}</td>
        {{ meter(h) }}
        <td class="row-state">{% if active %}<span class="tag status-run">运行中</span>{% else %}<span class="tag status-pause">已暂停</span>{% endif %}</td>
        <td>
          <div class="row-actions">
            <button type="button" class="btn-sm-reset" data-l="{{ h.link|e }}" onclick="copyText(this.getAttribute('data-l'),'已复制链接')">复制链接</button>
            <button type="button" class="btn-sm-reset" data-l="{{ h.link|e }}" data-name="{{ h.name or ('hy2' ~ h.port) }}" onclick="showQR(this.dataset.l,this.dataset.name)">二维码</button>
            <button type="button" class="btn-sm-reset" onclick="copyYaml('hy2','{{ h.id }}')">导出YAML</button>
            <button type="button" class="btn-sm-reset" data-secret="{{ h.password }}" onclick="openSetSecret('hy2','{{ h.id }}',this.dataset.secret)">密码</button>
            <button type="button" class="btn-sm{{ '-warn' if active else '-resume' }}" data-enabled="{{ 1 if active else 0 }}" onclick="postToggle(this,'{{ P }}/toggle/hy2/{{ h.id }}')"{% if blocked %} disabled{% endif %}>{{ '暂停' if active else '恢复' }}</button>
            <form method="post" action="{{ P }}/del/hy2/{{ h.id }}" style="margin:0;" data-confirm="确定删除该节点？"><button type="submit" class="btn-sm-danger">删除</button></form>
          </div>
        </td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}<div class="empty-state">暂无 Hysteria2 节点</div>{% endif %}
  </div>
  {% endif %}

{% macro port_field(kind, id, label) %}
  {% set lo, hi = ports[kind] %}
  <div class="full"><label for="{{ id }}">{{ label }}（21000–21999 或 30000–30999）</label><input type="number" inputmode="numeric" name="port" id="{{ id }}" min="21000" max="30999" data-lo="{{ lo }}" data-hi="{{ hi }}" required></div>
{% endmacro %}
{% if 'vless' in installable %}
<div class="modal-backdrop" id="addVlessModal"><div class="modal-box" style="width:520px;">
  <h3>添加 VLESS-REALITY 节点</h3>
  <form method="post" action="{{ P }}/add/vless">
    <div class="form-grid">
      <div class="full"><label>节点名称</label><input type="text" name="remark" id="avl-remark" required autocomplete="off" placeholder="VLESS-REALITY 1"></div>
      {{ port_field('vless', 'avl-port', 'TCP 端口') }}
      <div class="full"><label>域名 / SNI</label>
        <div style="display:flex;gap:8px;">
          <input type="text" name="sni" id="avl-sni" autocomplete="off" placeholder="www.amazon.com" style="flex:1;min-width:0;">
          <button type="button" class="btn-sm-reset" onclick="document.getElementById('avl-sni').value=rndSite()" style="flex-shrink:0;margin-top:0;">换</button>
        </div>
      </div>
    </div>
    <div class="hint" style="margin-top:10px;">添加时自动生成 REALITY 密钥和 UUID。</div>
    <div class="modal-actions" style="margin-top:16px;"><button type="button" class="btn-cancel" onclick="closeModal('addVlessModal')">取消</button><button type="submit" class="btn-sm">添加节点</button></div>
  </form>
</div></div>
{% endif %}

{% if 'hy2' in installable %}
<div class="modal-backdrop" id="addHy2Modal"><div class="modal-box" style="width:520px;">
  <h3>添加 Hysteria2 节点</h3>
  <form method="post" action="{{ P }}/add/hy2">
    <div class="form-grid">
      <div class="full"><label>节点名称</label><input type="text" name="name" id="ahy-name" required autocomplete="off" placeholder="hy21"></div>
      {{ port_field('hy2', 'ahy-port', 'UDP 端口') }}
      <div class="full"><label>域名 / SNI</label>
        <div style="display:flex;gap:8px;">
          <input type="text" name="sni" id="ahy-sni" autocomplete="off" placeholder="www.amazon.com" style="flex:1;min-width:0;">
          <button type="button" class="btn-sm-reset" onclick="document.getElementById('ahy-sni').value=rndSite()" style="flex-shrink:0;margin-top:0;">换</button>
        </div>
      </div>
    </div>
    <div class="hint" style="margin-top:10px;">节点使用自签证书。</div>
    <div class="modal-actions" style="margin-top:16px;"><button type="button" class="btn-cancel" onclick="closeModal('addHy2Modal')">取消</button><button type="submit" class="btn-sm">添加节点</button></div>
  </form>
</div></div>
{% endif %}

</main>

""" + SUBSCRIPTION_DIALOG + r"""

<div class="modal-backdrop" id="secretModal"><div class="modal-box" style="width:480px;">
  <h3 id="ssTitle">修改 UUID / 密码</h3>
  <form method="post" id="ssForm">
    <div class="form-grid">
      <div class="full"><label>新 UUID / 密码</label>
        <div style="display:flex;gap:8px;">
          <input type="text" name="newpass" id="ss-pass" required autocomplete="off" spellcheck="false" style="flex:1;min-width:0;font-family:'SFMono-Regular',Consolas,monospace;">
          <button type="button" class="btn-sm-reset" onclick="genSecret()" style="flex-shrink:0;margin-top:0;">生成</button>
        </div>
      </div>
    </div>
    <div class="hint" style="margin-top:10px;" id="ssHint"></div>
    <div class="modal-actions" style="margin-top:16px;"><button type="button" class="btn-cancel" onclick="closeModal('secretModal')">取消</button><button type="submit" class="btn-sm">确认修改</button></div>
  </form>
</div></div>

<div class="modal-backdrop" id="qrModal"><div class="modal-box" style="width:380px;text-align:center;">
  <h3 id="qrTitle" style="text-align:left;">节点二维码</h3>
  <div id="qrBox" style="display:flex;justify-content:center;align-items:center;padding:8px 0;min-height:220px;"></div>
  <div class="mono" id="qrLink" style="font-size:11px;color:#8a929e;word-break:break-all;white-space:pre-wrap;max-height:80px;overflow:auto;text-align:left;background:#fafbfc;padding:8px;border-radius:6px;"></div>
  <div class="modal-actions" style="margin-top:16px;"><button type="button" class="btn-cancel" onclick="closeModal('qrModal')">关闭</button></div>
</div></div>

<script>
var P = {{ P|tojson }};
var SITES = {{ sites | tojson }};
const themeBtn=document.getElementById('themeBtn');
function applyTheme(dark){
  document.documentElement.classList.toggle('dark',dark);
  themeBtn.textContent=dark?'☀':'☾';
  themeBtn.setAttribute('aria-pressed',String(dark));
}
try { applyTheme(localStorage.getItem('panel_theme')==='dark'); } catch(e) { applyTheme(false); }
themeBtn.onclick=function(){
  const dark=!document.documentElement.classList.contains('dark');
  applyTheme(dark);
  try { localStorage.setItem('panel_theme',dark?'dark':'light'); } catch(e) {}
};
function rndSite(){ return SITES[Math.floor(Math.random()*SITES.length)]; }
function showToast(msg, ok){
  if(!window._toastEl){ window._toastEl = document.createElement('div'); window._toastEl.id = 'async-toast'; document.body.appendChild(window._toastEl); }
  window._toastEl.textContent = msg;
  window._toastEl.classList.add('show');
  if(ok === false){ window._toastEl.classList.add('err'); } else { window._toastEl.classList.remove('err'); }
  if(window._toastTimer) clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(function(){ if(window._toastEl) window._toastEl.classList.remove('show'); }, 2500);
}
async function copyText(txt,msg){
  try {
    await navigator.clipboard.writeText(txt);
  } catch (_) {
    const ta = document.createElement('textarea');
    ta.value = txt; ta.style.position = 'fixed'; ta.style.top = '-1000px';
    document.body.appendChild(ta); ta.select();
    let copied = false;
    try { copied = document.execCommand('copy'); } catch (_) {}
    ta.remove();
    if (!copied) { window.prompt('浏览器不允许自动复制，请手动复制：', txt); return; }
  }
  showToast(msg || '已复制');
}
function openSubscription(button){
  subscriptionDialog(button, '我的节点', async fields => {
    const response = await fetch(P + '/subscription', {
      method:'POST', headers:{'X-Limit-Panel':'1','Content-Type':'application/json'},
      body:JSON.stringify(fields)
    });
    if (response.redirected) throw Error('请刷新并重新登录');
    const data = await response.json();
    if (!response.ok || !data.ok) throw Error(data.msg || '请刷新后重试');
    return data;
  }, msg => showToast(msg, false));
}
function showQR(text, title){
  document.getElementById('qrTitle').textContent = title || '节点二维码';
  document.getElementById('qrLink').textContent = text || '';
  var box = document.getElementById('qrBox');
  box.innerHTML = '';
  try {
    var qr = qrcode(0, 'L');
    qr.addData(text || '');
    qr.make();
    box.innerHTML = qr.createSvgTag({ cellSize: 5, margin: 2 });
  } catch (e) { box.innerHTML = '<div class="empty-state">生成二维码失败</div>'; }
  openModal('qrModal');
}
async function copyYaml(kind, key){
  try {
    var r = await fetch(P + '/yaml/' + kind + '/' + key);
    if(!r.ok){ showToast('读取失败', false); return; }
    await copyText(await r.text(), '已复制YAML');
  } catch(e){ showToast('读取失败', false); }
}
function openModal(id){ document.getElementById(id).classList.add('open'); }
function closeModal(id){ document.getElementById(id).classList.remove('open'); }
function openAdd(id){
  const form=document.getElementById(id).querySelector('form');
  form.reset();
  const port=form.elements.port;
  const lo=Number(port.dataset.lo),hi=Number(port.dataset.hi);
  port.value=lo+Math.floor(Math.random()*(hi-lo+1));
  port.setCustomValidity('');
  port.oninput=()=>port.setCustomValidity(port.valueAsNumber>21999 && port.valueAsNumber<30000 ? '请使用 21000–21999 或 30000–30999' : '');
  if(form.elements.sni) form.elements.sni.value=rndSite();
  openModal(id);
}
function genSecret(){
  var v = (window.crypto && crypto.randomUUID) ? crypto.randomUUID()
    : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(cc){ var r=Math.random()*16|0; return (cc==='x'?r:(r&0x3|0x8)).toString(16); });
  document.getElementById('ss-pass').value = v;
}
function openSetSecret(kind,key,val){
  document.getElementById('ssTitle').textContent = (kind==='vless' ? '修改节点 UUID' : '修改节点密码');
  document.getElementById('ssHint').textContent = (kind==='vless' ? 'UUID 格式；点「生成」随机生成。' : '点「生成」随机生成密码。');
  document.getElementById('ss-pass').value = val || '';
  document.getElementById('ssForm').setAttribute('action', P + '/setsecret/' + kind + '/' + key);
  openModal('secretModal');
}
async function postToggle(button,url){
  if(button.disabled) return;
  button.disabled=true;
  try {
    const bytes=crypto.getRandomValues(new Uint8Array(16));
    const id=Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('');
    const r=await fetch(url,{method:'POST',headers:{'X-Limit-Panel':'1'},body:new URLSearchParams({enabled:button.dataset.enabled==='1'?'0':'1',request_id:id})});
    const d=await r.json();
    if(!r.ok || !d.ok) throw Error(d.msg || '操作失败');
    const row=button.closest('tr'), tag=row.querySelector('.status-run,.status-pause');
    row.classList.toggle('paused',!d.enabled);
    tag.className='tag '+(d.enabled?'status-run':'status-pause');
    tag.textContent=d.enabled?'运行中':'已暂停';
    button.dataset.enabled=d.enabled?'1':'0';
    button.className=d.enabled?'btn-sm-warn':'btn-sm-resume';
    button.textContent=d.enabled?'暂停':'恢复';
    showToast(d.msg); pollTraffic();
  } catch(e){showToast(e.message || '请刷新核对状态',false)}
  finally {button.disabled=false}
}
let trafficTimer, trafficRequest;
function scheduleTraffic(delay=1000){
  clearTimeout(trafficTimer);
  if(!document.hidden) trafficTimer=setTimeout(pollTraffic,delay);
}
async function pollTraffic(){
  clearTimeout(trafficTimer);
  if(trafficRequest) trafficRequest.abort();
  if(document.hidden) return;
  const started=performance.now();
  const controller=trafficRequest=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),3000);
  try {
    const r=await fetch(P + '/traffic',{cache:'no-store',signal:controller.signal});
    if(!r.ok) throw Error();
    const d=await r.json();
    const panel=document.getElementById('quota-panel');
    if(trafficRequest!==controller || !panel) return;
    if(!d.rows) throw Error();
    // A hold changes which actions and forms are available. Render them from
    // the current grants rather than enabling buttons that may no longer apply.
    if (typeof d.blocked==='boolean' && d.blocked !== (panel.dataset.blocked==='1')) {
      location.reload(); return;
    }
    for(const [kind,rows] of Object.entries(d.rows)){
      for(const row of document.querySelectorAll('#'+kind+'-panel tr[data-node]')){
        const used=rows[row.dataset.node];
        if(typeof used==='string') row.querySelector('.traffic-used').textContent=used;
      }
    }
    panel.dataset.level=d.level;
    const showReset=!!d.next_reset && d.next_quota_gb != null;
    document.getElementById('q-renewal').hidden=!showReset;
    const fields={used:d.used_h,left:d.remaining_h,down:d.rate_down || '—',expiry:d.expiry_note,warning:d.warning,
      'reset-time':showReset ? '下次重置：'+d.next_reset+'（北京时间）' : '',
      refill:showReset ? '重置后流量：'+d.next_quota_gb+' GB' : ''};
    for(const [key,value] of Object.entries(fields))document.getElementById('q-'+key).textContent=value;
    document.getElementById('q-fill').style.width=d.pct+'%';
  } catch(e) {
    if(trafficRequest===controller) document.getElementById('q-down').textContent='—';
  } finally {
    clearTimeout(timeout);
    if(trafficRequest===controller){
      trafficRequest=null;
      scheduleTraffic(Math.max(250,1000-(performance.now()-started)));
    }
  }
}
document.addEventListener('visibilitychange',pollTraffic);
window.addEventListener('pageshow',e=>{if(e.persisted) pollTraffic()});
scheduleTraffic();
{% if flash_msg %}showToast({{ flash_msg | tojson }}, {{ 'true' if flash_ok else 'false' }});{% endif %}
document.addEventListener('submit',async function(e){
  var f=e.target;
  if(!f.matches('form[method="post"]')) return;
  e.preventDefault();
  if(f.dataset.busy || (f.dataset.confirm && !confirm(f.dataset.confirm))) return;
  f.dataset.busy='1';
  const submit=f.querySelector('[type=submit]');
  if(submit) submit.disabled=true;
  try {
    const r=await fetch(f.action,{method:'POST',headers:{'X-Limit-Panel':'1'},body:new FormData(f)});
    if(r.status===403){ location.reload(); return; }
    if(!r.ok){const d=await r.json(); throw Error(d.msg || '操作失败')}
    const dom=new DOMParser().parseFromString(await r.text(),'text/html');
    const result=dom.querySelector('#op-result');
    if(!result) throw Error('请刷新并重新登录');
    if(result.dataset.ok!=='1') throw Error(result.textContent);
    // Grants can change between requests; a deleted node may remove its whole panel.
    document.getElementById('tenant-content').replaceWith(dom.getElementById('tenant-content'));
    const modal=f.closest('.modal-backdrop'); if(modal) modal.classList.remove('open');
    showToast(result.textContent); pollTraffic();
  } catch(err){showToast(err.message || '请刷新核对状态',false)}
  finally{delete f.dataset.busy;if(submit)submit.disabled=false}
},true);
</script>
<script>""" + SUBSCRIPTION_JS + r"""</script>
</body></html>"""


def _page_login(pt, err=None):
    return render_template_string(LOGIN_TPL, css=BASE_CSS, P="/" + pt, err=err)


def _quota_view(t):
    view = billing.usage(t, human)
    view.pop('up_h')
    view.pop('down_h')
    view['interval'] = billing.interval()
    view['rate_down'] = _download_rate(t)
    expiry_note = '有效期：不限时' if view['expiry'] == '不限时' else '到期时间：%s（北京时间）' % view['expiry']
    block = _tenant_block(t)
    warning = block
    if not warning and view['pct'] >= 80:
        warning = '已使用 %s%% 配额，达到上限后会自动停用全部节点。' % view['pct']
    return dict(view, expiry_note=expiry_note, warning=warning, blocked=bool(block))


@app.route('/<pt>/manage/')
@app.route("/<pt>/")
def index(pt):
    t = _tenant_by_req(pt)
    if not t:
        return "not found", 404
    if not _authed(t):
        if _managed():
            return '授权已过期，请重新打开面板。', 403
        return redirect("/%s/login" % pt)
    if not _managed():
        session["t:" + t["id"]] = time.time()
    for n in t.get("vless", []):
        n["link"] = vless_link(n)
    for h in t.get("hy2", []):
        h["link"] = hy2_link(h)
    view = _quota_view(t)
    flash_msg, flash_ok = _take_flash()
    try:
        with open(os.path.join(BASE, "VERSION"), encoding="ascii") as version_file:
            version = version_file.read(64).strip()
    except OSError:
        version = "版本未知"
    allowed = set() if view['blocked'] else _allowed_protocols(t)
    limits = {kind: _node_limit(t, kind) for kind in PROTOCOL_PORTS}
    installable = {kind for kind in allowed if len(t.get(kind, [])) < limits[kind]}
    return render_template_string(DASH_TPL, version=version, css=BASE_CSS, t=t, P=_panel_path(pt),
                                  allowed=allowed, limits=limits, installable=installable, ports=PROTOCOL_PORTS,
                                  **view, used_bytes=billing.used_bytes, sites=SITES,
                                  qrlib=QRLIB, human=human, flash_msg=flash_msg, flash_ok=flash_ok)


@app.route("/<pt>/login", methods=["GET", "POST"])
def login(pt):
    t = _tenant_by_req(pt)
    if not t:
        return "not found", 404
    ip = request.remote_addr or "?"
    err = None
    if request.method == "POST":
        key = "%s|%s" % (t['id'], ip)
        try:
            left = login_retention.left(LOGIN_LOCK_PATH, key)
            if left > 0:
                err = "已锁定，剩余 %d 分钟" % ((left + 59) // 60)
            else:
                u = (request.form.get("username") or "").strip()
                p = request.form.get("password") or ""
                if u == t.get("user") and sha256(p) == t.get("pass_hash") and login_retention.clear(LOGIN_LOCK_PATH, key):
                    session["auth:" + t["id"]] = True
                    session.permanent = True
                    session["t:" + t["id"]] = time.time()
                    return redirect("/%s/" % pt)
                login_retention.fail(LOGIN_LOCK_PATH, key, LOCK_FAIL, LOCK_SECONDS, tenant=True)
                err = "用户名或密码错误"
        except (OSError, ValueError):
            return _page_login(pt, '登录保护数据暂不可用，请联系管理员'), 503
    return _page_login(pt, err)


@app.route("/<pt>/logout")
def logout(pt):
    t = _tenant_by_req(pt)
    if not t:
        return 'not found', 404
    session.pop("auth:" + t["id"], None)
    return redirect("/%s/login" % pt)


@app.route('/<pt>/manage/traffic')
@app.route("/<pt>/traffic")
def traffic(pt):
    t = _tenant_by_req(pt)
    if not t or not _authed(t):
        return jsonify({"used_h": "-", "quota_h": "-", "pct": 0}), 403
    rows = {kind: {str(n[key]): human(billing.used_bytes(n))
                   for n in t.get(kind, [])} for kind, key in (("vless", "port"), ("hy2", "id"))}
    return jsonify(rows=rows, **_quota_view(t))


def _mutate(tid, fn):
    with _lock():
        ts = load_tenants()
        t = next((x for x in ts if x.get("id") == tid), None)
        # A concurrently revoked delegation must not outlive the wait for this lock.
        if has_request_context() and _managed() and not (t and _authed(t)):
            abort(403)
        if t is None:
            return None
        import copy
        # Preserve uncollected usage before a restart or deletion. Charges must
        # survive a rejected operation and must not be rolled back with config.
        if not _tenant_block(t) and sample_tenant(t):
            save_tenants(ts)
            if _tenant_block(t):
                try:
                    apply_all(ts)
                finally:
                    save_tenants(ts)
                raise ApplyError(_tenant_block(t))
        original = copy.deepcopy(ts)
        fn(t, ts)
        if ts != original:
            try:
                if _sig(ts) != _sig(original):
                    apply_all(ts)
                save_tenants(ts)
            except Exception as err:
                app.logger.exception("Could not apply tenant change")
                try:
                    try:
                        apply_all(original)
                    finally:
                        save_tenants(original)
                except Exception:
                    app.logger.exception("Could not restore tenant services")
                if isinstance(err, ApplyError):
                    raise
                raise ApplyError("操作失败，请核对节点和服务状态") from err
        return t


@app.errorhandler(ApplyError)
def apply_failed(error):
    if "/toggle/" in request.path or request.headers.get("X-Limit-Panel"):
        return jsonify(ok=False, msg=str(error)), 503
    _set_flash(str(error), False)
    return redirect(_panel_path(request.view_args['pt']) + '/')


@app.route('/<pt>/manage/toggle/<any(vless,hy2):kind>/<key>', methods=['POST'])
@app.route("/<pt>/toggle/<any(vless,hy2):kind>/<key>", methods=["POST"])
def toggle(pt, kind, key):
    t = _need(pt)
    if not t:
        return jsonify({"ok": False, "msg": "未登录"}), 403
    if _tenant_block(t):
        return jsonify(ok=False, msg=_tenant_block(t)), 403
    target = request.form.get("enabled")
    rid = request.form.get("request_id", "")
    if target not in ("0", "1") or not re.fullmatch(r"[a-f0-9]{32}", rid):
        return jsonify(ok=False, msg="请刷新面板后重试"), 400
    wanted = target == "1"
    g.operation = 'resume' if wanted else 'pause'
    def fn(x, _ts):
        node = _find_node(x, kind, key)
        if node is None:
            raise LookupError()
        if _tenant_block(x):
            raise ApplyError(_tenant_block(x))
        recent = x.setdefault("toggle_requests", [])
        if rid not in recent:
            node["enabled"] = wanted
            recent.append(rid)
            del recent[:-256]
    try:
        updated = _mutate(t["id"], fn)
    except LookupError:
        updated = None
    if updated is None:
        return jsonify(ok=False, msg="节点不存在"), 404
    enabled = _find_node(updated, kind, key).get("enabled", True)
    return jsonify(ok=True, enabled=enabled, msg=("已恢复" if enabled else "已暂停") + g.get('node_warning', ''))


@app.route('/<pt>/manage/del/<any(vless,hy2):kind>/<key>', methods=['POST'])
@app.route("/<pt>/del/<any(vless,hy2):kind>/<key>", methods=["POST"])
def del_node(pt, kind, key):
    t = _need(pt)
    if not t:
        return redirect("/%s/login" % pt)
    def fn(x, _ts):
        x["retired_up"] = int(x.get("retired_up", 0))
        x["retired_down"] = int(x.get("retired_down", 0))
        def _retire(item):
            x["retired_up"] += int(item.get("used_up", 0))
            x["retired_down"] += int(item.get("used_down", 0))
        if kind == "vless":
            for n in list(x.get("vless", [])):
                if str(n["port"]) == str(key):
                    _retire(n)
                    x["vless"].remove(n)
        elif kind == "hy2":
            for h in list(x.get("hy2", [])):
                if h["id"] == key:
                    _retire(h)
                    x["hy2"].remove(h)
        # A fixed subscription must not gain a replacement on a reused port.
        subscriptions.prune(x, set(_subscription_nodes(x, include_paused=True)))
    _mutate(t["id"], fn)
    _set_flash("已删除")
    return redirect(_panel_path(pt) + '/')


def _ensure_api_port(ts, t):
    # A first installation may arrive before the collector assigns the stats API.
    if not t.get("api_port"):
        used = {int(x["api_port"]) for x in ts if x.get("api_port")}
        for port in range(XRAY_API_BASE, XRAY_API_MAX + 1):
            if port not in used and _port_free(port, udp=False):
                t["api_port"] = port
                return
        raise RuntimeError("没有可用的统计端口，请联系管理员。")


class InstallDenied(Exception):
    pass


def _check_install(t, kind):
    block = _tenant_block(t)
    if block:
        raise InstallDenied(block)
    if kind not in _allowed_protocols(t):
        raise InstallDenied("未获授权，无法新增此类节点。请联系管理员。")
    limit = _node_limit(t, kind)
    if len(t.get(kind, [])) >= limit:
        raise InstallDenied("此类节点数量已达上限（%d 个）。如需增加，请联系管理员。" % limit)


def _install(pt, kind, build):
    t = _need(pt)
    if not t:
        return redirect("/%s/login" % pt)

    def add(current, ts):
        # Recheck grants, slots and all tenants' port reservations under the same
        # lock as apply + save: another request may have taken the last slot.
        _check_install(current, kind)
        port = check_port(ts, request.form.get("port"), tcp=kind == "vless", udp=kind == "hy2")
        node = build(ts, port)
        node["ui_creator"] = current["name"]
        if kind == "vless":
            _ensure_api_port(ts, current)
        current.setdefault(kind, []).append(node)

    try:
        _check_install(t, kind)
        if not _panel_request():
            raise InstallDenied('请从租户面板重新发起操作')
        if _mutate(t["id"], add) is None:
            return redirect("/%s/login" % pt)
    except InstallDenied as err:
        _set_flash(str(err), False)
        if request.headers.get("X-Limit-Panel"):
            return jsonify(ok=False, msg=str(err)), 403
        return index(pt), 403
    except RuntimeError as err:
        _set_flash(str(err), False)
    else:
        _set_flash("节点已添加")
    return redirect(_panel_path(pt) + '/')


def _node_sni():
    sni = (request.form.get("sni") or "").strip() or _rand_site()
    if len(sni) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                                 for label in sni.split(".")):
        raise RuntimeError("请填写有效的 SNI 域名")
    return sni


@app.route('/<pt>/manage/add/vless', methods=['POST'])
@app.route("/<pt>/add/vless", methods=["POST"])
def add_vless(pt):
    return _install(pt, "vless", _new_vless)


def _new_vless(_ts, port):
    rm = (request.form.get("remark") or "").strip() or ("VLESS-REALITY %d" % port)
    sni = _node_sni()
    try:
        priv, pub = gen_reality_keys()
        if not priv or not pub:
            raise ValueError()
    except Exception:
        raise RuntimeError("生成 REALITY 密钥失败，未添加节点。请联系管理员检查 Xray。") from None
    return {"port": port, "remark": rm, "security": "reality", "network": "tcp", "sni": sni,
            "reality_private": priv, "reality_public": pub, "short_id": secrets.token_hex(8),
            "dest": sni + ":443", "uuid": str(uuid.uuid4()), "enabled": True,
            "last_up": 0, "last_down": 0, "used_up": 0, "used_down": 0}


@app.route('/<pt>/manage/add/hy2', methods=['POST'])
@app.route("/<pt>/add/hy2", methods=["POST"])
def add_hy2(pt):
    return _install(pt, "hy2", _new_hy2)


def _new_hy2(ts, port):
    name = (request.form.get("name") or "").strip() or ("hy2%d" % port)
    sni = _node_sni()
    used_stats = set()
    for t2 in ts:
        for h2 in t2.get("hy2", []):
            try:
                used_stats.add(int(str(h2.get("listen", "")).rsplit(":", 1)[-1]))
            except Exception:
                pass
    sp = 31000 + port % 1000
    for _ in range(1000):
        if sp not in used_stats and _port_free(sp, udp=False):
            break
        sp += 1
        if sp > 31999:
            sp = 31000
    else:
        raise RuntimeError("没有可用的 Hysteria2 统计端口，请联系管理员。")
    nid = uuid.uuid4().hex[:6]
    return {"id": nid, "name": name, "port": port, "sni": sni, "masquerade": "https://" + sni,
            "listen": "127.0.0.1:%d" % sp,
            "secret": secrets.token_hex(16), "password": uuid.uuid4().hex, "enabled": True,
            "last_up": 0, "last_down": 0, "used_up": 0, "used_down": 0}


@app.route('/<pt>/manage/setsecret/<any(vless,hy2):kind>/<key>', methods=['POST'])
@app.route("/<pt>/setsecret/<any(vless,hy2):kind>/<key>", methods=["POST"])
def set_secret(pt, kind, key):
    t = _need(pt)
    if not t:
        return redirect("/%s/login" % pt)
    val = (request.form.get("newpass") or "").strip()
    if val:
        def fn(x, _ts):
            n = _find_node(x, kind, key)
            if n is None:
                return
            field = {'vless': 'uuid', 'hy2': 'password'}.get(kind)
            if field and n.get(field) != val:
                n[field] = val
                # An old link must not disclose the replacement credential.
                if x.get('subscriptions'):
                    x['subscriptions'] = [g for g in x['subscriptions']
                                          if g['nodes'] != 'all' and kind + ':' + key not in g['nodes']]
        _mutate(t["id"], fn)
    _set_flash("已修改")
    return redirect(_panel_path(pt) + '/')


def _node_name(kind, n):
    if kind == 'vless':
        return n.get('remark') or 'VLESS-REALITY %d' % n['port']
    return n.get('name') or 'hy2%d' % n['port']


def _proxy(kind, n):
    proxy = dict(name=_node_name(kind, n), server=SERVER_IP, port=int(n['port']))
    if kind == 'hy2':
        proxy.update(type='hysteria2', password=n['password'], sni=n.get('sni', ''))
        proxy['skip-cert-verify'] = True
        return proxy
    sec = n.get('security', 'none')
    proxy.update(type='vless', uuid=n['uuid'], network=n.get('network', 'tcp'), udp=True,
                 tls=sec in ('reality', 'tls'))
    if proxy['tls']:
        proxy['servername'] = n.get('sni', '')
    if sec == 'reality':
        proxy['client-fingerprint'] = 'chrome'
        proxy['reality-opts'] = {'public-key': n.get('reality_public', ''), 'short-id': n.get('short_id', '')}
        if _vless_flow(n):
            proxy['flow'] = _vless_flow(n)
    return proxy


def _subscription_nodes(t, *, include_paused=False):
    return {f'{kind}:{n[field]}': (kind, n)
            for kind, field in (('vless', 'port'), ('hy2', 'id'))
            for n in t.get(kind, []) if include_paused or _on(n)}


@app.route('/<pt>/manage/subscription', methods=['POST'])
@app.route('/<pt>/subscription', methods=['POST'])
def tenant_subscription(pt):
    if not _panel_request():
        return jsonify(ok=False, msg='请从租户面板重新发起操作'), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('action') not in ('list', 'create', 'revoke'):
        return jsonify(ok=False, msg='无效的订阅操作'), 400
    g.operation = data['action']
    # Check the port, private path and session against the same locked snapshot.
    # Grant changes do not require sampling traffic or restarting any services.
    with _lock():
        ts = load_tenants()
        t = _tenant_by_req(pt, ts)
        if not t or not _authed(t):
            return jsonify(ok=False, msg='请刷新并重新登录'), 403
        try:
            if data['action'] == 'revoke':
                subscriptions.revoke(t, data.get('id'))
                save_tenants(ts)
                return jsonify(ok=True, grants=t['subscriptions'])
            reason = _tenant_block(t)
            nodes = {} if reason else _subscription_nodes(t)
            if data['action'] == 'list':
                options = [dict(key=k, name=_node_name(kind, n), port=n['port'])
                           for k, (kind, n) in nodes.items()]
                return jsonify(ok=True, nodes=options, reason=reason, grants=t.get('subscriptions', []))
            if reason or not nodes:
                return jsonify(ok=False, msg=reason or '没有可订阅的节点，请先启用节点。'), 403
            if not subscriptions.server_host(SERVER_IP):
                return jsonify(ok=False, msg='节点服务器地址不可用，请联系管理员检查配置'), 503
            grant_id, created = subscriptions.issue(t, data.get('nodes'), nodes)
            if created:
                save_tenants(ts)
            path = '/sub/' + subscriptions.token(app.secret_key, grant_id)
            return jsonify(ok=True, path=path, grants=t['subscriptions'])
        except ValueError as err:
            return jsonify(ok=False, msg=str(err)), 400


@app.route('/sub/<token>')
def subscription_feed(token):
    # A feed is independent of the private login path and accepts no tenant ID.
    grant_id = subscriptions.verified_id(app.secret_key, token)
    fmt = request.args.get('format', 'base64')
    if not grant_id or fmt not in ('base64', 'clash'):
        return '', 404
    try:
        t = _tenant_by_req()
        if not t or not _serving(t):
            return '', 404
        scope = next((g['nodes'] for g in t.get('subscriptions', []) if g['id'] == grant_id), None)
        if scope != 'all' and not isinstance(scope, list):
            return '', 404
        nodes = [entry for key, entry in _subscription_nodes(t).items() if scope == 'all' or key in scope]
        if not nodes:
            return '', 404
        if not subscriptions.server_host(SERVER_IP):
            return '', 503
        if fmt == 'clash':
            proxies = [_proxy(kind, n) for kind, n in nodes]
            names = set()
            for proxy in proxies:
                while proxy['name'] in names:
                    proxy['name'] += ' :%d' % proxy['port']
                names.add(proxy['name'])
            body = subscriptions.proxy_yaml(proxies)
        else:
            links = [vless_link(n) if kind == 'vless' else hy2_link(n) for kind, n in nodes]
            body = base64.b64encode(('\n'.join(links) + '\n').encode('utf-8'))
        return Response(body, mimetype='text/plain')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        return '', 503


@app.route('/<pt>/manage/yaml/<any(vless,hy2):kind>/<key>')
@app.route("/<pt>/yaml/<any(vless,hy2):kind>/<key>")
def export_yaml(pt, kind, key):
    t = _need(pt)
    if not t:
        return "not found", 404
    n = _find_node(t, kind, key)
    if n is None:
        return "not found", 404
    body = subscriptions.proxy_yaml([_proxy(kind, n)])
    return Response(body, mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=%s-%s.yaml" % (kind, key)})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8099)
