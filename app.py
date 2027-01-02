"""HuiLang — main (admin) panel.

A single Flask app (served by gunicorn over HTTPS) that manages the main
Xray (VLESS/REALITY) and Hysteria2 instances, end
users, the ufw firewall, and the multi-tenant "limit" sub-panel.

Runtime state lives under /usr/local/etc/xray/ (configs, users, hy2 nodes,
traffic totals) and /opt/huilang/main/ (url_prefix, server_ip,
secret_key, panel_auth.json, tls.crt/tls.key).

See README.md.
"""

import json, os, functools, datetime, subprocess, uuid, shutil, secrets, sys, threading, time, re, hashlib, hmac, socket
import base64
import contextlib
import ipaddress
import tempfile
from pathlib import Path
from urllib.parse import quote, urlsplit
_APP_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _APP_DIR)
_LIB_DIR = os.path.join(_APP_DIR, 'lib')
if os.path.isdir(_LIB_DIR):
    sys.path.insert(0, _LIB_DIR)
from flask import Flask, Blueprint, g, request, session, redirect, url_for, render_template_string, jsonify, send_file
import sqlite3
import billing
import huilang_time as clock
import timezone_admin
import node_template
import traffic_store
import nft_meter
import port_usage
import nic_traffic
import speed_history
import fail2ban_admin
import panel_tasks
import cert_admin
import panel_auth
import panel_update
import access_log
import limit_firewall
import node_firewall
import ufw_setup
import subscriptions
import disk_admin
import login_retention
import performance
import vps_test
import component_jobs
import nginx_sites
import site_cert_admin
import docker_admin
import docker_terminal
import file_manager
import host_terminal
import resource_monitor


def atomic_write_json(path, data, keep=5, chmod=None, chown=None):
    with disk_admin.staged_file(Path(path)) as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
        if os.path.exists(path):
            try:
                ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S%f")
                bak = path + ".bak." + ts
                shutil.copy2(path, bak)
                baks = sorted(
                    p for p in os.listdir(os.path.dirname(path))
                    if p.startswith(os.path.basename(path) + ".bak.")
                )
                for old in baks[:-keep]:
                    os.unlink(os.path.join(os.path.dirname(path), old))
            except OSError:
                pass
    if chown is not None:
        try:
            os.chown(path, chown[0], chown[1])
        except Exception:
            pass
    if chmod is not None:
        try:
            os.chmod(path, chmod)
        except Exception:
            pass

def _xrayconf_gid():
    try:
        import grp
        return grp.getgrnam("xrayconf").gr_gid
    except Exception:
        return None

def _xray_json_opts():
    """(chmod, chown) for the xray JSON files: 0640 root:xrayconf when that group
    exists (xray runs unprivileged in it), otherwise 0644 so xray can still read."""
    gid = _xrayconf_gid()
    if gid is not None:
        return 0o640, (0, gid)
    return 0o644, None

# Masquerade / REALITY target pool. The admin-managed, editable pool lives in
# node_template.py; SITES here is only the built-in fallback (see deploy.sh too).
# Every entry answers TLS 1.3 + ALPN h2, belongs to a large and long-lived
# global brand, and is NOT filtered from mainland China (the client sends this
# SNI in the clear, so a blocked one would make the node unusable).
# Deliberately excluded: Google- and Apple-owned domains (Xray warns that their
# shared REALITY fingerprint is blocked faster) and CN-blocked domains.
SITES = node_template.DEFAULT_SITES

def _rand_site():
    """Random masquerade/SNI for new nodes, drawn from the admin-managed pool."""
    return node_template.rand_site(NODE_TEMPLATE_PATH)

app = Flask(__name__)

SECRET_KEY_FILE = "/opt/huilang/main/secret_key"
def _load_secret_key():
    try:
        with open(SECRET_KEY_FILE) as f:
            s = f.read().strip()
        if len(s) >= 32:
            return s
    except Exception:
        pass
    s = secrets.token_hex(32)
    try:
        fd = os.open(SECRET_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, s.encode())
        os.close(fd)
    except Exception:
        pass
    return s

app.secret_key = _load_secret_key()
TLS_CRT_FILE = "/opt/huilang/main/tls.crt"
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_NAME="admin_sess",
                  SESSION_COOKIE_SECURE=os.path.exists(TLS_CRT_FILE),
                  PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=1))

@app.after_request
def _security_headers(resp):
    if os.path.exists(TLS_CRT_FILE):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint in ('subscription_feed', 'panel.user_subscription', 'panel.admin_view'):
        resp.headers['Cache-Control'] = 'private, no-store'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        resp.headers['X-Robots-Tag'] = 'noindex, nofollow'
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    access_log.record_request('panel', request, resp, request.environ.get('SERVER_PORT'))
    return resp

PANEL_PREFIX_FILE = "/opt/huilang/main/url_prefix"
SERVER_IP_FILE = "/opt/huilang/main/server_ip"
SUBSCRIPTION_TEMPLATE_PATH = "/opt/huilang/subscription-template.json"
NODE_TEMPLATE_PATH = "/opt/huilang/node-template.json"

def _load_panel_prefix():
    try:
        with open(PANEL_PREFIX_FILE) as f:
            p = f.read().strip()
        if p.startswith("/") and len(p) > 1:
            return p
    except Exception:
        pass
    return "/xK2u"

PANEL_PREFIX = _load_panel_prefix()

def _server_addr():
    try:
        with open(SERVER_IP_FILE) as f:
            v = f.read().strip()
        if v and not v.lower().startswith(("http", "/")):
            return v
    except Exception:
        pass
    return "127.0.0.1"


def _home_ip_info():
    """Public address information for the overview page (no network probe)."""
    address = _server_addr().strip()
    if address in ("127.0.0.1", "YOUR_SERVER_IP", "SERVER_IP"):
        address = ""
    try:
        status = performance.ipv6_status()
    except Exception:
        status = {}
    show_v6 = performance.settings().get("ipv6", True) is not False
    addresses = list(status.get("addresses") or []) if show_v6 else []
    return {"v4": address, "v6": addresses, "show_v6": show_v6}


panel = Blueprint("panel", __name__, url_prefix=PANEL_PREFIX)

AUTH_FILE = "/opt/huilang/main/panel_auth.json"

_verify_pw = panel_auth.verify_password

def _auth():
    return panel_auth.read(AUTH_FILE)

def _auth_tag(user, stored, revision):
    # Bind web sessions to the login that was verified, without disclosing its
    # password hash in a cookie or rotating the key used for user subscriptions.
    data = json.dumps(['admin-session-v1', PANEL_PREFIX, user, stored, revision]).encode()
    return hmac.new(app.secret_key.encode(), data, hashlib.sha256).hexdigest()

def _current_login():
    account = _auth()
    return bool(account[0] and hmac.compare_digest(session.get('auth_tag', ''), _auth_tag(*account)))

CONFIG_PATH = "/usr/local/etc/xray/config.json"
DISABLED_PATH = "/usr/local/etc/xray/disabled_clients.json"
DISABLED_INBOUNDS_PATH = "/usr/local/etc/xray/disabled_inbounds.json"
USERS_PATH = "/usr/local/etc/xray/users.json"
HY2_NODES_PATH = "/usr/local/etc/xray/hy2_nodes.json"
HY2_CONF_DIR = "/etc/hysteria/conf.d"
HY2_UNIT_PATH = "/etc/systemd/system/huilang-hysteria@.service"
HY2_UNIT_NAME = "huilang-hysteria@{id}.service"
XRAY_SERVICE_NAME = "xray"
DEFAULT_FLOW = "xtls-rprx-vision"
TLS_CERT_FILE = "/etc/hysteria/server.crt"
TLS_KEY_FILE = "/etc/hysteria/server.key"
PROTECTED_PORTS = {10085}
PROTECTED_HY2_IDS = set()
ADMIN_USERS = {"admin"}
VLESS_PROTOCOLS = {"vless"}
HY2_STATS_HOST = "127.0.0.1"

EXCLUDED_PROTOCOLS = {"dokodemo-door"}

LIMIT_DATA_DIR = "/opt/huilang/limit/data"
LIMIT_TENANTS_PATH = LIMIT_DATA_DIR + "/tenants.json"
LIMIT_PAUSED_FILE = "/opt/huilang/limit/.paused"
LIMIT_HELPER_SOCK = "/run/huilang-limit-helper.sock"


def _limit_sync_ports(ts):
    """Publish the committed tenant port list while holding the shared tenant lock."""
    base = _limit_panel_port()
    if not base or os.path.exists(LIMIT_PAUSED_FILE):
        raise RuntimeError("Limit panel port unavailable or service paused")
    ports = [int(t['panel_port']) for t in ts if t.get('panel_port')]
    request_data = {'op': 'iptables_redir', 'base': int(base), 'ports': ports}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(8)
        sock.connect(LIMIT_HELPER_SOCK)
        sock.sendall((json.dumps(request_data) + '\n').encode())
        with sock.makefile('rb') as stream:
            result = json.loads(stream.readline(65536))
    if not result.get('ok'):
        raise RuntimeError(result.get('err') or 'Limit port sync failed')


def _tenant_lock():
    return panel_auth.tenant_lock(LIMIT_DATA_DIR)


def _limit_update(mutator, *, sync_ports=False):
    try:
        with _tenant_lock():
            return _limit_update_locked(mutator, sync_ports)
    except Exception as e:
        return False, str(e)


def _limit_update_locked(mutator, sync_ports):
    try:
        ts = _limit_load(strict=True)
        res = mutator(ts)
        # Do not reuse a predictable temporary file in the shared directory.
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', dir=LIMIT_DATA_DIR, delete=False, encoding='utf-8') as f:
                tmp = f.name
                json.dump({'tenants': ts}, f, indent=2, ensure_ascii=False)
                os.fchmod(f.fileno(), 0o660)
            os.replace(tmp, LIMIT_TENANTS_PATH)
        finally:
            if tmp:
                Path(tmp).unlink(missing_ok=True)
        if sync_ports:
            try:
                _limit_sync_ports(ts)
            except Exception:
                # The account change is already durable. Do not invite a duplicate add.
                app.logger.exception('Limit panel port sync failed; pending background retry')
                return True, '租户变更已保存，但面板端口同步未确认。请勿重复创建，稍后重试访问；如仍打不开，请检查租户服务和助手。'
        return True, res
    except Exception as e:
        return False, str(e)


def _touch_limit_sync_marker():
    """Wake the limit panel so tenant configs pick up shared performance settings."""
    if not os.path.isdir(LIMIT_DATA_DIR):
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=LIMIT_DATA_DIR, delete=False) as f:
            temp = f.name
            os.fchmod(f.fileno(), 0o660)
        os.replace(temp, os.path.join(LIMIT_DATA_DIR, '.sync-ports'))
        temp = None
    finally:
        if temp:
            Path(temp).unlink(missing_ok=True)

def _limit_load(*, strict=False):
    try:
        with open(LIMIT_TENANTS_PATH) as f:
            d = json.load(f)
        ts = d.get('tenants') if isinstance(d, dict) else d
        if not isinstance(ts, list):
            raise ValueError('租户数据格式错误')
        for t in ts:
            billing.retire_legacy_nodes(t)
        return ts
    except (OSError, ValueError):
        if strict:
            raise RuntimeError('无法读取租户清单，未写入任何变更') from None
        return []

def _gen_pw(n=12):
    U = "ABCDEFGHJKLMNPQRSTUVWXYZ"; L = "abcdefghijkmnpqrstuvwxyz"
    D = "23456789"; S = "!@%^*_-=+."; A = U + L + D + S
    s = secrets.choice(U) + secrets.choice(L) + secrets.choice(D) + secrets.choice(S)
    while len(s) < n:
        s += secrets.choice(A)
    s = list(s)
    for i in range(len(s) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        s[i], s[j] = s[j], s[i]
    return "".join(s)

def _limit_panel_port():
    try:
        with open("/opt/huilang/limit/panel_port") as f:
            return f.read().strip()
    except Exception:
        pass
    try:
        m = re.search(r"-b 0\.0\.0\.0:(\d+)", Path("/etc/systemd/system/huilang-limit.service").read_text())
        return m.group(1) if m else ""
    except Exception:
        return ""

def _alloc_panel_port(ts, base_port):
    used = {int(t.get("panel_port", 0)) for t in ts if t.get("panel_port")}
    used.update(node_firewall.main_ports('tcp', os.path.dirname(CONFIG_PATH)))
    for _ in range(300):
        p = secrets.randbelow(10000) + 40000
        if p == int(base_port or 0) or p in used:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", p))
        except Exception:
            p = 0
        finally:
            s.close()
        if p:
            return p
    return 0

def _limit_host():
    return subscriptions.server_host(_server_addr()) or subscriptions.server_host(urlsplit(request.host_url).hostname)


def _limit_login_url(host, port, path):
    if not host or not re.fullmatch(r'[0-9]{1,5}', str(port)) or not 1 <= int(port) <= 65535:
        return ''
    if not path or '/' in path or path in ('.', '..'):
        return ''
    return 'https://%s:%d/%s/login' % (host, int(port), quote(path, safe=''))


TENANT_PROTOCOLS = {'vless': 'VLESS-REALITY', 'hy2': 'Hysteria2'}


def _tenant_protocols(t):
    # Only accounts created before the permissions feature lack this field.
    values = t.get('allowed_protocols', list(TENANT_PROTOCOLS))
    if not isinstance(values, list) or any(not isinstance(k, str) or k not in TENANT_PROTOCOLS for k in values):
        return []
    return [k for k in TENANT_PROTOCOLS if k in values]


def _protocols_from_form():
    values = request.form.getlist('allowed_protocols')
    if any(k not in TENANT_PROTOCOLS for k in values):
        raise ValueError('未知的创建权限，请刷新后重新选择')
    return [k for k in TENANT_PROTOCOLS if k in values]


def _tenant_limits(t, *, from_form=False):
    existing = t.get('node_limits', {})
    result = {}
    for kind in TENANT_PROTOCOLS:
        value = existing.get(kind, 2) if isinstance(existing, dict) else 0
        if from_form and 'limit_' + kind in request.form:
            fields = request.form.getlist('limit_' + kind)
            if len(fields) != 1 or not re.fullmatch(r'[0-9]{1,4}', fields[0]) or int(fields[0]) > 1000:
                raise ValueError('每种协议的节点上限必须为 0–1000 的整数')
            value = int(fields[0])
        result[kind] = value if type(value) is int and 0 <= value <= 1000 else 0
    return result


def _limit_view():
    out = []
    host = _limit_host()
    for t in _limit_load():
        pp = t.get("panel_port", "")
        out.append({"id": t.get("id", ""), "name": t.get("name", ""), "path": t.get("path", ""),
                    "user": t.get("user", ""), "pass": t.get("pass", ""), "port": pp,
                    "allowed_protocols": _tenant_protocols(t),
                    "limits": _tenant_limits(t), "counts": {k: len(t.get(k, [])) for k in TENANT_PROTOCOLS},
                    "show_node_stats": bool(t.get("show_node_stats", False)),
                    "addr": _limit_login_url(host, pp, t.get('path')),
                    **billing.admin_usage(t, human_bytes)})
    return out

_limit_state_cache = {"t": 0.0, "on": False}

def _limit_ctl(*args):
    return subprocess.run(["systemctl", *args], check=True, text=True,
                          capture_output=True, timeout=25).stdout


def _pause_limit():
    # The directory is owned by limitpanel. Never follow a symlink as root.
    import tempfile
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(LIMIT_PAUSED_FILE), delete=False) as f:
        f.write(b"1")
    os.replace(f.name, LIMIT_PAUSED_FILE)
    _limit_ctl("disable", "--now", "huilang-limit.service")
    patterns = ("huilang-limit-xray@*.service", "huilang-limit-hysteria@*.service")
    units = set()
    for cmd in ("list-units", "list-unit-files"):
        args = ["--all"] if cmd == "list-units" else ["--state=enabled,enabled-runtime"]
        for row in _limit_ctl(cmd, "--no-legend", "--plain", *args, *patterns).splitlines():
            name = row.split()[0] if row.split() else ""
            if re.fullmatch(r"huilang-limit-(xray|hysteria)@[A-Za-z0-9._@-]+\.service", name):
                units.add(name)
    if units:
        _limit_ctl("disable", "--now", *sorted(units))
    subprocess.run(["/usr/bin/python3", "-I", "/usr/local/libexec/huilang/huilang-limit-helper.py",
                    "clear"], check=True, timeout=20)
    for name in ["huilang-limit.service", *units]:
        if _limit_ctl("show", "-p", "ActiveState", "--value", name).strip() not in ("inactive", "failed"):
            raise RuntimeError("租户服务停止失败")
        if _limit_ctl("show", "-p", "UnitFileState", "--value", name).strip().startswith("enabled"):
            raise RuntimeError("租户服务自启未关闭")


def _start_limit():
    if _limit_on() and not os.path.exists(LIMIT_PAUSED_FILE):
        _limit_ctl("enable", "huilang-limit")
        _limit_ctl("is-active", "--quiet", "huilang-limit")
        return
    _limit_ctl("start", "huilang-limit-helper")
    for path in ("/opt/huilang/limit/data/.runtime-ready", LIMIT_PAUSED_FILE):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    _limit_ctl("enable", "huilang-limit")
    _limit_ctl("restart", "huilang-limit")
    for _ in range(80):
        if os.path.isfile("/opt/huilang/limit/data/.runtime-ready"):
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("租户服务尚未就绪")
    _limit_ctl("is-active", "--quiet", "huilang-limit")
    _limit_ctl("is-enabled", "--quiet", "huilang-limit")


def _limit_policy(on, edit=None, expected_ufw='active'):
    with node_firewall.lock():
        if not edit:
            if on and _ufw_state()[0] != expected_ufw:
                raise ValueError('UFW 状态已变化，请刷新后再试')
            return limit_firewall.change('sync', running=on, ufw_active=on and expected_ufw == 'active', require_grant=on)
        current = limit_firewall.status()
        if (not current['base'] or edit.get('base') != current['base']
                or edit.get('previous') != current['source']):
            raise ValueError('共享端口或放行策略已变化，请刷新后再试')
        state, _ = _ufw_state()
        if edit['action'] == 'enable' and (state == 'missing' or state != edit.get('ufw', 'active')):
            raise ValueError('UFW 状态已变化，请刷新后再试')
        return limit_firewall.change(edit['action'], source=edit.get('source', ''),
            confirm_all=edit.get('confirm_all', False), expected_base=current['base'],
            running=on, ufw_active=state == 'active')


def _switch_limit(on, edit=None, *, expected_ufw='active'):
    import fcntl
    with open(LIMIT_SWITCH_LOCK, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _limit_state_cache.update(t=0.0)
        try:
            if on is None:  # Edit only; never implicitly start a stopped listener.
                state = _limit_ctl('show', '-p', 'ActiveState', '--value', 'huilang-limit.service').strip()
                if state not in ('active', 'inactive', 'failed'):
                    raise RuntimeError('租户服务状态变化中，请稍后重试')
                msg = _limit_policy(state == 'active', edit)
            elif not on:
                _pause_limit()  # Keep the guards until the listener is definitely stopped.
                _limit_policy(False)
                msg = '租户服务已暂停，普通 UFW 规则保留。'
            else:
                if edit and _limit_on():
                    raise ValueError('租户服务已开启，请刷新后再试')
                msg = _limit_policy(True, edit, expected_ufw)
                try:
                    _start_limit()  # No UFW lock held: the worker reconciles its nodes here.
                except Exception:
                    _pause_limit()
                    _limit_policy(False)
                    raise
                msg = '租户服务已开启。' + msg
        finally:
            _limit_state_cache.update(t=0.0)
        try:
            _request_firewall_save()
        except (OSError, subprocess.SubprocessError):
            msg += '。即时快照未能启动，请检查防火墙快照服务。'
        return msg


def _limit_on():
    """limit 总开关是否开启：存在暂停标记则关闭；否则以 huilang-limit 是否运行判定。
    结果缓存 5 秒，避免每次渲染都调用 systemctl。"""
    now = time.time()
    if now - _limit_state_cache["t"] < 5:
        return _limit_state_cache["on"]
    on = False
    try:
        if not os.path.exists(LIMIT_PAUSED_FILE):
            r = subprocess.run(["systemctl", "is-active", "huilang-limit"],
                               capture_output=True, text=True, timeout=8)
            on = (r.stdout or "").strip() == "active"
    except Exception:
        on = False
    _limit_state_cache.update(t=now, on=on)
    return on

LOGIN_LOCK_PATH = "/usr/local/etc/xray/login_lock.json"
LOGIN_LOCK_FAIL_LIMIT = 3
LOGIN_LOCK_SECONDS = 6 * 3600

APP_DIR = Path(__file__).resolve().parent


def _asset(name):
    flat = APP_DIR / name
    return (flat if flat.is_file() else APP_DIR / 'web' / name).read_text(encoding='utf-8')


UI_CSS = _asset('ui.css')
THEME_JS = _asset('theme.js')
BRAND = _asset('brand.svg')
# Browser-tab icon: inline the brand SVG as a data URI so every panel (main,
# login, tenant) shows the same mark without an extra public route.
FAVICON = ('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,'
           + quote(BRAND, safe='') + '">')
APPS_CSS = _asset('apps.css')
TOOLS_CSS = _asset('tools.css')
BASE_CSS = (_asset('console.css') + _asset('mobile.css') + UI_CSS + _asset('navigation.css')
            + _asset('overview.css') + _asset('lists.css') + _asset('ops.css') + _asset('speed_chart.css') + APPS_CSS + TOOLS_CSS)
LOGIN_HTML = (_asset('login.html').replace('/*THEME_JS*/', THEME_JS)
              .replace('<!--BRAND-->', BRAND).replace('<!--FAVICON-->', FAVICON))
NAVIGATION = _asset('navigation.html').replace('<!--BRAND-->', BRAND)
SIDEBAR_JS = _asset('sidebar.js')
ADMIN_JS = _asset('admin.js')
OVERVIEW_JS = _asset('speed_chart.js') + '\n' + _asset('overview.js')
OVERVIEW = _asset('overview.html')
LISTS_JS = _asset('lists.js')
SUBSCRIPTION_JS = _asset('subscriptions.js')
SUBSCRIPTION_DIALOG = _asset('subscriptions.html')
ADMIN_PAGES = _asset('admin.html')
APPS_PAGES = _asset('apps.html')
APPS_JS = _asset('apps.js')
TOOLS_PAGES = _asset('tools.html')
TOOLS_JS = _asset('tools.js')

QRLIB = r'''/**
 * Minified by jsDelivr using Terser v5.37.0.
 * Original file: /npm/qrcode-generator@1.4.4/qrcode.js
 *
 * Do NOT use SRI with dynamically generated files! More information: https://www.jsdelivr.com/using-sri-with-dynamic-files
 */
var qrcode=function(){var t=function(t,r){var e=t,n=g[r],o=null,i=0,a=null,u=[],f={},c=function(t,r){o=function(t){for(var r=new Array(t),e=0;e<t;e+=1){r[e]=new Array(t);for(var n=0;n<t;n+=1)r[e][n]=null}return r}(i=4*e+17),l(0,0),l(i-7,0),l(0,i-7),s(),h(),d(t,r),e>=7&&v(t),null==a&&(a=p(e,n,u)),w(a,r)},l=function(t,r){for(var e=-1;e<=7;e+=1)if(!(t+e<=-1||i<=t+e))for(var n=-1;n<=7;n+=1)r+n<=-1||i<=r+n||(o[t+e][r+n]=0<=e&&e<=6&&(0==n||6==n)||0<=n&&n<=6&&(0==e||6==e)||2<=e&&e<=4&&2<=n&&n<=4)},h=function(){for(var t=8;t<i-8;t+=1)null==o[t][6]&&(o[t][6]=t%2==0);for(var r=8;r<i-8;r+=1)null==o[6][r]&&(o[6][r]=r%2==0)},s=function(){for(var t=B.getPatternPosition(e),r=0;r<t.length;r+=1)for(var n=0;n<t.length;n+=1){var i=t[r],a=t[n];if(null==o[i][a])for(var u=-2;u<=2;u+=1)for(var f=-2;f<=2;f+=1)o[i+u][a+f]=-2==u||2==u||-2==f||2==f||0==u&&0==f}},v=function(t){for(var r=B.getBCHTypeNumber(e),n=0;n<18;n+=1){var a=!t&&1==(r>>n&1);o[Math.floor(n/3)][n%3+i-8-3]=a}for(n=0;n<18;n+=1){a=!t&&1==(r>>n&1);o[n%3+i-8-3][Math.floor(n/3)]=a}},d=function(t,r){for(var e=n<<3|r,a=B.getBCHTypeInfo(e),u=0;u<15;u+=1){var f=!t&&1==(a>>u&1);u<6?o[u][8]=f:u<8?o[u+1][8]=f:o[i-15+u][8]=f}for(u=0;u<15;u+=1){f=!t&&1==(a>>u&1);u<8?o[8][i-u-1]=f:u<9?o[8][15-u-1+1]=f:o[8][15-u-1]=f}o[i-8][8]=!t},w=function(t,r){for(var e=-1,n=i-1,a=7,u=0,f=B.getMaskFunction(r),c=i-1;c>0;c-=2)for(6==c&&(c-=1);;){for(var g=0;g<2;g+=1)if(null==o[n][c-g]){var l=!1;u<t.length&&(l=1==(t[u]>>>a&1)),f(n,c-g)&&(l=!l),o[n][c-g]=l,-1==(a-=1)&&(u+=1,a=7)}if((n+=e)<0||i<=n){n-=e,e=-e;break}}},p=function(t,r,e){for(var n=A.getRSBlocks(t,r),o=b(),i=0;i<e.length;i+=1){var a=e[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var u=0;for(i=0;i<n.length;i+=1)u+=n[i].dataCount;if(o.getLengthInBits()>8*u)throw"code length overflow. ("+o.getLengthInBits()+">"+8*u+")";for(o.getLengthInBits()+4<=8*u&&o.put(0,4);o.getLengthInBits()%8!=0;)o.putBit(!1);for(;!(o.getLengthInBits()>=8*u||(o.put(236,8),o.getLengthInBits()>=8*u));)o.put(17,8);return function(t,r){for(var e=0,n=0,o=0,i=new Array(r.length),a=new Array(r.length),u=0;u<r.length;u+=1){var f=r[u].dataCount,c=r[u].totalCount-f;n=Math.max(n,f),o=Math.max(o,c),i[u]=new Array(f);for(var g=0;g<i[u].length;g+=1)i[u][g]=255&t.getBuffer()[g+e];e+=f;var l=B.getErrorCorrectPolynomial(c),h=k(i[u],l.getLength()-1).mod(l);for(a[u]=new Array(l.getLength()-1),g=0;g<a[u].length;g+=1){var s=g+h.getLength()-a[u].length;a[u][g]=s>=0?h.getAt(s):0}}var v=0;for(g=0;g<r.length;g+=1)v+=r[g].totalCount;var d=new Array(v),w=0;for(g=0;g<n;g+=1)for(u=0;u<r.length;u+=1)g<i[u].length&&(d[w]=i[u][g],w+=1);for(g=0;g<o;g+=1)for(u=0;u<r.length;u+=1)g<a[u].length&&(d[w]=a[u][g],w+=1);return d}(o,n)};f.addData=function(t,r){var e=null;switch(r=r||"Byte"){case"Numeric":e=M(t);break;case"Alphanumeric":e=x(t);break;case"Byte":e=m(t);break;case"Kanji":e=L(t);break;default:throw"mode:"+r}u.push(e),a=null},f.isDark=function(t,r){if(t<0||i<=t||r<0||i<=r)throw t+","+r;return o[t][r]},f.getModuleCount=function(){return i},f.make=function(){if(e<1){for(var t=1;t<40;t++){for(var r=A.getRSBlocks(t,n),o=b(),i=0;i<u.length;i++){var a=u[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var g=0;for(i=0;i<r.length;i++)g+=r[i].dataCount;if(o.getLengthInBits()<=8*g)break}e=t}c(!1,function(){for(var t=0,r=0,e=0;e<8;e+=1){c(!0,e);var n=B.getLostPoint(f);(0==e||t>n)&&(t=n,r=e)}return r}())},f.createTableTag=function(t,r){t=t||2;var e="";e+='<table style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: "+(r=void 0===r?4*t:r)+"px;",e+='">',e+="<tbody>";for(var n=0;n<f.getModuleCount();n+=1){e+="<tr>";for(var o=0;o<f.getModuleCount();o+=1)e+='<td style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: 0px;",e+=" width: "+t+"px;",e+=" height: "+t+"px;",e+=" background-color: ",e+=f.isDark(n,o)?"#000000":"#ffffff",e+=";",e+='"/>';e+="</tr>"}return e+="</tbody>",e+="</table>"},f.createSvgTag=function(t,r,e,n){var o={};"object"==typeof arguments[0]&&(t=(o=arguments[0]).cellSize,r=o.margin,e=o.alt,n=o.title),t=t||2,r=void 0===r?4*t:r,(e="string"==typeof e?{text:e}:e||{}).text=e.text||null,e.id=e.text?e.id||"qrcode-description":null,(n="string"==typeof n?{text:n}:n||{}).text=n.text||null,n.id=n.text?n.id||"qrcode-title":null;var i,a,u,c,g=f.getModuleCount()*t+2*r,l="";for(c="l"+t+",0 0,"+t+" -"+t+",0 0,-"+t+"z ",l+='<svg version="1.1" xmlns="http://www.w3.org/2000/svg"',l+=o.scalable?"":' width="'+g+'px" height="'+g+'px"',l+=' viewBox="0 0 '+g+" "+g+'" ',l+=' preserveAspectRatio="xMinYMin meet"',l+=n.text||e.text?' role="img" aria-labelledby="'+y([n.id,e.id].join(" ").trim())+'"':"",l+=">",l+=n.text?'<title id="'+y(n.id)+'">'+y(n.text)+"</title>":"",l+=e.text?'<description id="'+y(e.id)+'">'+y(e.text)+"</description>":"",l+='<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>',l+='<path d="',a=0;a<f.getModuleCount();a+=1)for(u=a*t+r,i=0;i<f.getModuleCount();i+=1)f.isDark(a,i)&&(l+="M"+(i*t+r)+","+u+c);return l+='" stroke="transparent" fill="black"/>',l+="</svg>"},f.createDataURL=function(t,r){t=t||2,r=void 0===r?4*t:r;var e=f.getModuleCount()*t+2*r,n=r,o=e-r;return I(e,e,(function(r,e){if(n<=r&&r<o&&n<=e&&e<o){var i=Math.floor((r-n)/t),a=Math.floor((e-n)/t);return f.isDark(a,i)?0:1}return 1}))},f.createImgTag=function(t,r,e){t=t||2,r=void 0===r?4*t:r;var n=f.getModuleCount()*t+2*r,o="";return o+="<img",o+=' src="',o+=f.createDataURL(t,r),o+='"',o+=' width="',o+=n,o+='"',o+=' height="',o+=n,o+='"',e&&(o+=' alt="',o+=y(e),o+='"'),o+="/>"};var y=function(t){for(var r="",e=0;e<t.length;e+=1){var n=t.charAt(e);switch(n){case"<":r+="&lt;";break;case">":r+="&gt;";break;case"&":r+="&amp;";break;case'"':r+="&quot;";break;default:r+=n}}return r};return f.createASCII=function(t,r){if((t=t||1)<2)return function(t){t=void 0===t?2:t;var r,e,n,o,i,a=1*f.getModuleCount()+2*t,u=t,c=a-t,g={"██":"█","█ ":"▀"," █":"▄","  ":" "},l={"██":"▀","█ ":"▀"," █":" ","  ":" "},h="";for(r=0;r<a;r+=2){for(n=Math.floor((r-u)/1),o=Math.floor((r+1-u)/1),e=0;e<a;e+=1)i="█",u<=e&&e<c&&u<=r&&r<c&&f.isDark(n,Math.floor((e-u)/1))&&(i=" "),u<=e&&e<c&&u<=r+1&&r+1<c&&f.isDark(o,Math.floor((e-u)/1))?i+=" ":i+="█",h+=t<1&&r+1>=c?l[i]:g[i];h+="\n"}return a%2&&t>0?h.substring(0,h.length-a-1)+Array(a+1).join("▀"):h.substring(0,h.length-1)}(r);t-=1,r=void 0===r?2*t:r;var e,n,o,i,a=f.getModuleCount()*t+2*r,u=r,c=a-r,g=Array(t+1).join("██"),l=Array(t+1).join("  "),h="",s="";for(e=0;e<a;e+=1){for(o=Math.floor((e-u)/t),s="",n=0;n<a;n+=1)i=1,u<=n&&n<c&&u<=e&&e<c&&f.isDark(o,Math.floor((n-u)/t))&&(i=0),s+=i?g:l;for(o=0;o<t;o+=1)h+=s+"\n"}return h.substring(0,h.length-1)},f.renderTo2dContext=function(t,r){r=r||2;for(var e=f.getModuleCount(),n=0;n<e;n++)for(var o=0;o<e;o++)t.fillStyle=f.isDark(n,o)?"black":"white",t.fillRect(n*r,o*r,r,r)},f};t.stringToBytes=(t.stringToBytesFuncs={default:function(t){for(var r=[],e=0;e<t.length;e+=1){var n=t.charCodeAt(e);r.push(255&n)}return r}}).default,t.createStringToBytes=function(t,r){var e=function(){for(var e=S(t),n=function(){var t=e.read();if(-1==t)throw"eof";return t},o=0,i={};;){var a=e.read();if(-1==a)break;var u=n(),f=n()<<8|n();i[String.fromCharCode(a<<8|u)]=f,o+=1}if(o!=r)throw o+" != "+r;return i}(),n="?".charCodeAt(0);return function(t){for(var r=[],o=0;o<t.length;o+=1){var i=t.charCodeAt(o);if(i<128)r.push(i);else{var a=e[t.charAt(o)];"number"==typeof a?(255&a)==a?r.push(a):(r.push(a>>>8),r.push(255&a)):r.push(n)}}return r}};var r,e,n,o,i,a=1,u=2,f=4,c=8,g={L:1,M:0,Q:3,H:2},l=0,h=1,s=2,v=3,d=4,w=5,p=6,y=7,B=(r=[[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],[6,26,50,74,98],[6,30,54,78,102],[6,28,54,80,106],[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],[6,26,50,74,98,122],[6,30,54,78,102,126],[6,26,52,78,104,130],[6,30,56,82,108,134],[6,34,60,86,112,138],[6,30,58,86,114,142],[6,34,62,90,118,146],[6,30,54,78,102,126,150],[6,24,50,76,102,128,154],[6,28,54,80,106,132,158],[6,32,58,84,110,136,162],[6,26,54,82,110,138,166],[6,30,58,86,114,142,170]],e=1335,n=7973,i=function(t){for(var r=0;0!=t;)r+=1,t>>>=1;return r},(o={}).getBCHTypeInfo=function(t){for(var r=t<<10;i(r)-i(e)>=0;)r^=e<<i(r)-i(e);return 21522^(t<<10|r)},o.getBCHTypeNumber=function(t){for(var r=t<<12;i(r)-i(n)>=0;)r^=n<<i(r)-i(n);return t<<12|r},o.getPatternPosition=function(t){return r[t-1]},o.getMaskFunction=function(t){switch(t){case l:return function(t,r){return(t+r)%2==0};case h:return function(t,r){return t%2==0};case s:return function(t,r){return r%3==0};case v:return function(t,r){return(t+r)%3==0};case d:return function(t,r){return(Math.floor(t/2)+Math.floor(r/3))%2==0};case w:return function(t,r){return t*r%2+t*r%3==0};case p:return function(t,r){return(t*r%2+t*r%3)%2==0};case y:return function(t,r){return(t*r%3+(t+r)%2)%2==0};default:throw"bad maskPattern:"+t}},o.getErrorCorrectPolynomial=function(t){for(var r=k([1],0),e=0;e<t;e+=1)r=r.multiply(k([1,C.gexp(e)],0));return r},o.getLengthInBits=function(t,r){if(1<=r&&r<10)switch(t){case a:return 10;case u:return 9;case f:case c:return 8;default:throw"mode:"+t}else if(r<27)switch(t){case a:return 12;case u:return 11;case f:return 16;case c:return 10;default:throw"mode:"+t}else{if(!(r<41))throw"type:"+r;switch(t){case a:return 14;case u:return 13;case f:return 16;case c:return 12;default:throw"mode:"+t}}},o.getLostPoint=function(t){for(var r=t.getModuleCount(),e=0,n=0;n<r;n+=1)for(var o=0;o<r;o+=1){for(var i=0,a=t.isDark(n,o),u=-1;u<=1;u+=1)if(!(n+u<0||r<=n+u))for(var f=-1;f<=1;f+=1)o+f<0||r<=o+f||0==u&&0==f||a==t.isDark(n+u,o+f)&&(i+=1);i>5&&(e+=3+i-5)}for(n=0;n<r-1;n+=1)for(o=0;o<r-1;o+=1){var c=0;t.isDark(n,o)&&(c+=1),t.isDark(n+1,o)&&(c+=1),t.isDark(n,o+1)&&(c+=1),t.isDark(n+1,o+1)&&(c+=1),0!=c&&4!=c||(e+=3)}for(n=0;n<r;n+=1)for(o=0;o<r-6;o+=1)t.isDark(n,o)&&!t.isDark(n,o+1)&&t.isDark(n,o+2)&&t.isDark(n,o+3)&&t.isDark(n,o+4)&&!t.isDark(n,o+5)&&t.isDark(n,o+6)&&(e+=40);for(o=0;o<r;o+=1)for(n=0;n<r-6;n+=1)t.isDark(n,o)&&!t.isDark(n+1,o)&&t.isDark(n+2,o)&&t.isDark(n+3,o)&&t.isDark(n+4,o)&&!t.isDark(n+5,o)&&t.isDark(n+6,o)&&(e+=40);var g=0;for(o=0;o<r;o+=1)for(n=0;n<r;n+=1)t.isDark(n,o)&&(g+=1);return e+=Math.abs(100*g/r/r-50)/5*10},o),C=function(){for(var t=new Array(256),r=new Array(256),e=0;e<8;e+=1)t[e]=1<<e;for(e=8;e<256;e+=1)t[e]=t[e-4]^t[e-5]^t[e-6]^t[e-8];for(e=0;e<255;e+=1)r[t[e]]=e;var n={glog:function(t){if(t<1)throw"glog("+t+")";return r[t]},gexp:function(r){for(;r<0;)r+=255;for(;r>=256;)r-=255;return t[r]}};return n}();function k(t,r){if(void 0===t.length)throw t.length+"/"+r;var e=function(){for(var e=0;e<t.length&&0==t[e];)e+=1;for(var n=new Array(t.length-e+r),o=0;o<t.length-e;o+=1)n[o]=t[o+e];return n}(),n={getAt:function(t){return e[t]},getLength:function(){return e.length},multiply:function(t){for(var r=new Array(n.getLength()+t.getLength()-1),e=0;e<n.getLength();e+=1)for(var o=0;o<t.getLength();o+=1)r[e+o]^=C.gexp(C.glog(n.getAt(e))+C.glog(t.getAt(o)));return k(r,0)},mod:function(t){if(n.getLength()-t.getLength()<0)return n;for(var r=C.glog(n.getAt(0))-C.glog(t.getAt(0)),e=new Array(n.getLength()),o=0;o<n.getLength();o+=1)e[o]=n.getAt(o);for(o=0;o<t.getLength();o+=1)e[o]^=C.gexp(C.glog(t.getAt(o))+r);return k(e,0).mod(t)}};return n}var A=function(){var t=[[1,26,19],[1,26,16],[1,26,13],[1,26,9],[1,44,34],[1,44,28],[1,44,22],[1,44,16],[1,70,55],[1,70,44],[2,35,17],[2,35,13],[1,100,80],[2,50,32],[2,50,24],[4,25,9],[1,134,108],[2,67,43],[2,33,15,2,34,16],[2,33,11,2,34,12],[2,86,68],[4,43,27],[4,43,19],[4,43,15],[2,98,78],[4,49,31],[2,32,14,4,33,15],[4,39,13,1,40,14],[2,121,97],[2,60,38,2,61,39],[4,40,18,2,41,19],[4,40,14,2,41,15],[2,146,116],[3,58,36,2,59,37],[4,36,16,4,37,17],[4,36,12,4,37,13],[2,86,68,2,87,69],[4,69,43,1,70,44],[6,43,19,2,44,20],[6,43,15,2,44,16],[4,101,81],[1,80,50,4,81,51],[4,50,22,4,51,23],[3,36,12,8,37,13],[2,116,92,2,117,93],[6,58,36,2,59,37],[4,46,20,6,47,21],[7,42,14,4,43,15],[4,133,107],[8,59,37,1,60,38],[8,44,20,4,45,21],[12,33,11,4,34,12],[3,145,115,1,146,116],[4,64,40,5,65,41],[11,36,16,5,37,17],[11,36,12,5,37,13],[5,109,87,1,110,88],[5,65,41,5,66,42],[5,54,24,7,55,25],[11,36,12,7,37,13],[5,122,98,1,123,99],[7,73,45,3,74,46],[15,43,19,2,44,20],[3,45,15,13,46,16],[1,135,107,5,136,108],[10,74,46,1,75,47],[1,50,22,15,51,23],[2,42,14,17,43,15],[5,150,120,1,151,121],[9,69,43,4,70,44],[17,50,22,1,51,23],[2,42,14,19,43,15],[3,141,113,4,142,114],[3,70,44,11,71,45],[17,47,21,4,48,22],[9,39,13,16,40,14],[3,135,107,5,136,108],[3,67,41,13,68,42],[15,54,24,5,55,25],[15,43,15,10,44,16],[4,144,116,4,145,117],[17,68,42],[17,50,22,6,51,23],[19,46,16,6,47,17],[2,139,111,7,140,112],[17,74,46],[7,54,24,16,55,25],[34,37,13],[4,151,121,5,152,122],[4,75,47,14,76,48],[11,54,24,14,55,25],[16,45,15,14,46,16],[6,147,117,4,148,118],[6,73,45,14,74,46],[11,54,24,16,55,25],[30,46,16,2,47,17],[8,132,106,4,133,107],[8,75,47,13,76,48],[7,54,24,22,55,25],[22,45,15,13,46,16],[10,142,114,2,143,115],[19,74,46,4,75,47],[28,50,22,6,51,23],[33,46,16,4,47,17],[8,152,122,4,153,123],[22,73,45,3,74,46],[8,53,23,26,54,24],[12,45,15,28,46,16],[3,147,117,10,148,118],[3,73,45,23,74,46],[4,54,24,31,55,25],[11,45,15,31,46,16],[7,146,116,7,147,117],[21,73,45,7,74,46],[1,53,23,37,54,24],[19,45,15,26,46,16],[5,145,115,10,146,116],[19,75,47,10,76,48],[15,54,24,25,55,25],[23,45,15,25,46,16],[13,145,115,3,146,116],[2,74,46,29,75,47],[42,54,24,1,55,25],[23,45,15,28,46,16],[17,145,115],[10,74,46,23,75,47],[10,54,24,35,55,25],[19,45,15,35,46,16],[17,145,115,1,146,116],[14,74,46,21,75,47],[29,54,24,19,55,25],[11,45,15,46,46,16],[13,145,115,6,146,116],[14,74,46,23,75,47],[44,54,24,7,55,25],[59,46,16,1,47,17],[12,151,121,7,152,122],[12,75,47,26,76,48],[39,54,24,14,55,25],[22,45,15,41,46,16],[6,151,121,14,152,122],[6,75,47,34,76,48],[46,54,24,10,55,25],[2,45,15,64,46,16],[17,152,122,4,153,123],[29,74,46,14,75,47],[49,54,24,10,55,25],[24,45,15,46,46,16],[4,152,122,18,153,123],[13,74,46,32,75,47],[48,54,24,14,55,25],[42,45,15,32,46,16],[20,147,117,4,148,118],[40,75,47,7,76,48],[43,54,24,22,55,25],[10,45,15,67,46,16],[19,148,118,6,149,119],[18,75,47,31,76,48],[34,54,24,34,55,25],[20,45,15,61,46,16]],r=function(t,r){var e={};return e.totalCount=t,e.dataCount=r,e},e={};return e.getRSBlocks=function(e,n){var o=function(r,e){switch(e){case g.L:return t[4*(r-1)+0];case g.M:return t[4*(r-1)+1];case g.Q:return t[4*(r-1)+2];case g.H:return t[4*(r-1)+3];default:return}}(e,n);if(void 0===o)throw"bad rs block @ typeNumber:"+e+"/errorCorrectionLevel:"+n;for(var i=o.length/3,a=[],u=0;u<i;u+=1)for(var f=o[3*u+0],c=o[3*u+1],l=o[3*u+2],h=0;h<f;h+=1)a.push(r(c,l));return a},e}(),b=function(){var t=[],r=0,e={getBuffer:function(){return t},getAt:function(r){var e=Math.floor(r/8);return 1==(t[e]>>>7-r%8&1)},put:function(t,r){for(var n=0;n<r;n+=1)e.putBit(1==(t>>>r-n-1&1))},getLengthInBits:function(){return r},putBit:function(e){var n=Math.floor(r/8);t.length<=n&&t.push(0),e&&(t[n]|=128>>>r%8),r+=1}};return e},M=function(t){var r=a,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+2<r.length;)t.put(o(r.substring(n,n+3)),10),n+=3;n<r.length&&(r.length-n==1?t.put(o(r.substring(n,n+1)),4):r.length-n==2&&t.put(o(r.substring(n,n+2)),7))}},o=function(t){for(var r=0,e=0;e<t.length;e+=1)r=10*r+i(t.charAt(e));return r},i=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);throw"illegal char :"+t};return n},x=function(t){var r=u,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+1<r.length;)t.put(45*o(r.charAt(n))+o(r.charAt(n+1)),11),n+=2;n<r.length&&t.put(o(r.charAt(n)),6)}},o=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);if("A"<=t&&t<="Z")return t.charCodeAt(0)-"A".charCodeAt(0)+10;switch(t){case" ":return 36;case"$":return 37;case"%":return 38;case"*":return 39;case"+":return 40;case"-":return 41;case".":return 42;case"/":return 43;case":":return 44;default:throw"illegal char :"+t}};return n},m=function(r){var e=f,n=t.stringToBytes(r),o={getMode:function(){return e},getLength:function(t){return n.length},write:function(t){for(var r=0;r<n.length;r+=1)t.put(n[r],8)}};return o},L=function(r){var e=c,n=t.stringToBytesFuncs.SJIS;if(!n)throw"sjis not supported.";!function(){var t=n("友");if(2!=t.length||38726!=(t[0]<<8|t[1]))throw"sjis not supported."}();var o=n(r),i={getMode:function(){return e},getLength:function(t){return~~(o.length/2)},write:function(t){for(var r=o,e=0;e+1<r.length;){var n=(255&r[e])<<8|255&r[e+1];if(33088<=n&&n<=40956)n-=33088;else{if(!(57408<=n&&n<=60351))throw"illegal char at "+(e+1)+"/"+n;n-=49472}n=192*(n>>>8&255)+(255&n),t.put(n,13),e+=2}if(e<r.length)throw"illegal char at "+(e+1)}};return i},D=function(){var t=[],r={writeByte:function(r){t.push(255&r)},writeShort:function(t){r.writeByte(t),r.writeByte(t>>>8)},writeBytes:function(t,e,n){e=e||0,n=n||t.length;for(var o=0;o<n;o+=1)r.writeByte(t[o+e])},writeString:function(t){for(var e=0;e<t.length;e+=1)r.writeByte(t.charCodeAt(e))},toByteArray:function(){return t},toString:function(){var r="";r+="[";for(var e=0;e<t.length;e+=1)e>0&&(r+=","),r+=t[e];return r+="]"}};return r},S=function(t){var r=t,e=0,n=0,o=0,i={read:function(){for(;o<8;){if(e>=r.length){if(0==o)return-1;throw"unexpected end of file./"+o}var t=r.charAt(e);if(e+=1,"="==t)return o=0,-1;t.match(/^\s$/)||(n=n<<6|a(t.charCodeAt(0)),o+=6)}var i=n>>>o-8&255;return o-=8,i}},a=function(t){if(65<=t&&t<=90)return t-65;if(97<=t&&t<=122)return t-97+26;if(48<=t&&t<=57)return t-48+52;if(43==t)return 62;if(47==t)return 63;throw"c:"+t};return i},I=function(t,r,e){for(var n=function(t,r){var e=t,n=r,o=new Array(t*r),i={setPixel:function(t,r,n){o[r*e+t]=n},write:function(t){t.writeString("GIF87a"),t.writeShort(e),t.writeShort(n),t.writeByte(128),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(255),t.writeByte(255),t.writeByte(255),t.writeString(","),t.writeShort(0),t.writeShort(0),t.writeShort(e),t.writeShort(n),t.writeByte(0);var r=a(2);t.writeByte(2);for(var o=0;r.length-o>255;)t.writeByte(255),t.writeBytes(r,o,255),o+=255;t.writeByte(r.length-o),t.writeBytes(r,o,r.length-o),t.writeByte(0),t.writeString(";")}},a=function(t){for(var r=1<<t,e=1+(1<<t),n=t+1,i=u(),a=0;a<r;a+=1)i.add(String.fromCharCode(a));i.add(String.fromCharCode(r)),i.add(String.fromCharCode(e));var f,c,g,l=D(),h=(f=l,c=0,g=0,{write:function(t,r){if(t>>>r!=0)throw"length over";for(;c+r>=8;)f.writeByte(255&(t<<c|g)),r-=8-c,t>>>=8-c,g=0,c=0;g|=t<<c,c+=r},flush:function(){c>0&&f.writeByte(g)}});h.write(r,n);var s=0,v=String.fromCharCode(o[s]);for(s+=1;s<o.length;){var d=String.fromCharCode(o[s]);s+=1,i.contains(v+d)?v+=d:(h.write(i.indexOf(v),n),i.size()<4095&&(i.size()==1<<n&&(n+=1),i.add(v+d)),v=d)}return h.write(i.indexOf(v),n),h.write(e,n),h.flush(),l.toByteArray()},u=function(){var t={},r=0,e={add:function(n){if(e.contains(n))throw"dup key:"+n;t[n]=r,r+=1},size:function(){return r},indexOf:function(r){return t[r]},contains:function(r){return void 0!==t[r]}};return e};return i}(t,r),o=0;o<r;o+=1)for(var i=0;i<t;i+=1)n.setPixel(i,o,e(i,o));var a=D();n.write(a);for(var u=function(){var t=0,r=0,e=0,n="",o={},i=function(t){n+=String.fromCharCode(a(63&t))},a=function(t){if(t<0);else{if(t<26)return 65+t;if(t<52)return t-26+97;if(t<62)return t-52+48;if(62==t)return 43;if(63==t)return 47}throw"n:"+t};return o.writeByte=function(n){for(t=t<<8|255&n,r+=8,e+=1;r>=6;)i(t>>>r-6),r-=6},o.flush=function(){if(r>0&&(i(t<<6-r),t=0,r=0),e%3!=0)for(var o=3-e%3,a=0;a<o;a+=1)n+="="},o.toString=function(){return n},o}(),f=a.toByteArray(),c=0;c<f.length;c+=1)u.writeByte(f[c]);return u.flush(),"data:image/gif;base64,"+u};return t}();qrcode.stringToBytesFuncs["UTF-8"]=function(t){return function(t){for(var r=[],e=0;e<t.length;e++){var n=t.charCodeAt(e);n<128?r.push(n):n<2048?r.push(192|n>>6,128|63&n):n<55296||n>=57344?r.push(224|n>>12,128|n>>6&63,128|63&n):(e++,n=65536+((1023&n)<<10|1023&t.charCodeAt(e)),r.push(240|n>>18,128|n>>12&63,128|n>>6&63,128|63&n))}return r}(t)},function(t){"function"==typeof define&&define.amd?define([],t):"object"==typeof exports&&(module.exports=t())}((function(){return qrcode}));
//# sourceMappingURL=/sm/26b4b0d0b1e283d6b3ec9857ac597d7a60c76ac17be1ef4c965f03086de426bb.map'''

METER_HTML = r"""
{% macro meter(row, kind, key) -%}
<td data-label="流量" class="usage-cell" data-meter="{{ kind }}" data-key="{{ key }}" data-bytes="{{ row.total_bytes }}">
  <div><span class="traffic-up">↑ {{ row.up }}</span> <span class="traffic-down">↓ {{ row.down }}</span></div>
  <strong>合计 <span class="traffic-total">{{ row.total }}</span></strong>
</td>
{%- endmacro %}
"""

USER_PANEL_HTML = METER_HTML + r"""  <div class="panel" id="clients-panel">
    <div class="panel-head">
      <span>用户</span>
      <span class="count">{{ clients|length }}</span>
      <button type="button" class="btn-sm" onclick="openAddUserModal()">+ 用户</button>
    </div>
    {% if clients %}
    <table>
      <thead><tr><th>用户</th><th>绑定节点</th><th>流量</th><th>配额 / 有效期</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
      {% for c in clients %}
      <tr class="{{ 'paused' if c.status != 'running' else '' }}" data-cid="{{ c.id }}" data-type="user" data-admin="{{ '1' if c.is_admin else '' }}">
        <td><span class="mono">{{ c.label }}</span></td>
        <td data-label="绑定节点">
          <div class="node-chips">
            {% for nc in c.nodes %}
              <span class="node-chip{{ ' chip-protected' if nc.protected else '' }}" data-kind="{{ nc.kind }}" data-key="{{ nc.key }}" title="{{ nc.title or nc.label }}">{{ nc.label }}</span>
            {% else %}
              <span class="badge-flow">未绑定节点</span>
            {% endfor %}
          </div>
        </td>
        {{ meter(c, 'user', c.id) }}
        <td data-label="配额 / 有效期" class="user-quota-cell">
          {% if c.quota_bytes %}
          <strong class="tenant-total">已用 {{ c.used_h }} / {{ c.quota_h }}</strong>
          <span class="tenant-left">{{ c.pct }}% · 剩余 {{ c.remaining_h }}</span>
          {% else %}
          <span class="badge-flow">不限流量</span>
          {% endif %}
          <div class="tenant-renewal">{{ c.reset_note }}</div>
          <div class="tenant-expiry">{{ c.expiry }}{% if c.expiry != '不限时' %} 到期{% endif %}</div>
        </td>
        <td class="row-state">
          {% if c.status != 'running' %}
            <span class="tag status-pause">{{ c.status_label }}</span>
          {% else %}
            <span class="tag status-run">运行中</span>
          {% endif %}
        </td>
        <td>
          <div class="row-actions">
            <button type="button" class="btn-sm" onclick="openUserQuotaModal(this.dataset)"
              data-id="{{ c.id }}" data-name="{{ c.label }}" data-gb="{{ c.quota_gb }}" data-used="{{ c.used_gb }}"
              data-expiry="{{ c.expiry }}" data-expired="{{ 1 if c.expired else 0 }}" data-revision="{{ c.revision }}"
              data-reset-note="{{ c.reset_note }}" data-last-reset="{{ c.last_reset }}" data-next-reset="{{ c.next_reset }}"
              data-next-quota-gb="{{ c.next_quota_gb if c.next_quota_gb is not none else '' }}"
              data-renewal-gb="{{ c.renewal_gb if c.renewal_gb is not none else '' }}"
              data-renewal-dates='{{ c.renewal_dates|default({})|tojson }}'
              data-reset-day="{{ c.reset_day or '' }}" data-reset-time="{{ c.reset_time or '' }}">调整配额</button>
            <button type="button" class="btn-sm" onclick="openAddNodeModal(this.closest('tr').dataset.cid)">节点</button>
            <button type="button" class="btn-sm" onclick="exportUserYaml(this.closest('tr').dataset.cid)" title="导出该用户名下所有启用节点（mihomo/Clash YAML）">导出YAML</button>
            <button type="button" class="btn-sm" onclick="exportUserLink(this.closest('tr').dataset.cid)" title="复制标准分享链接（vless:// / hysteria2://）">复制链接</button>
            <button type="button" class="btn-sm" onclick="openSubscription(this)" aria-haspopup="dialog">复制订阅</button>
            <button type="button" class="btn-sm" data-label="{{ c.label }}" onclick="showUserQR(this.closest('tr').dataset.cid,this.dataset.label)" title="显示节点二维码">二维码</button>
            <form class="async-form" method="post" action="{{ url_for('panel.user_toggle', name=c.id) }}" style="margin:0;">
              <input type="hidden" name="disabled" value="{{ '0' if c.manual_disabled else '1' }}">
              {% if c.manual_disabled %}
                <button type="submit" class="btn-sm-resume">恢复</button>
              {% else %}
                <button type="submit" class="btn-sm-warn">暂停</button>
              {% endif %}
            </form>
            <button type="button" class="btn-sm-reset" {{ 'disabled' if not (c.has_hy2 or c.has_vless) else '' }} onclick="openHy2PassModal(this.closest('tr').dataset.cid)" title="{{ '修改该用户的 VLESS-REALITY UUID 与 Hysteria2 密码' if (c.has_hy2 or c.has_vless) else '该用户未绑定任何节点' }}">UUID/密码</button>
            <form class="async-form" method="post" action="{{ url_for('panel.user_reset_traffic', name=c.id) }}" style="margin:0;" data-confirm="清零 {{ c.label }} 的流量？">
              <button type="submit" class="btn-sm-reset">清零</button>
            </form>
            <form class="async-form" method="post" action="{{ url_for('panel.user_delete', name=c.id) }}" style="margin:0;" data-confirm="删除用户 {{ c.label }}？将从全部节点移除。">
              <button type="submit" class="btn-sm-danger">删除</button>
            </form>
          </div>
        </td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}
      <div class="empty-state">暂无用户</div>
    {% endif %}
  </div>
"""

PANEL_HTML = METER_HTML + r"""
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HuiLang</title>
""" + FAVICON + r"""
<script>""" + THEME_JS + r"""</script>
<style>""" + BASE_CSS + r"""</style>
<script>""" + QRLIB + r"""</script></head>
<body class="console admin-console">
""" + NAVIGATION + r"""
<div class="wrap">
  {% if flash_msg %}
    <script>var INIT_FLASH = {{ ({"m": flash_msg, "t": flash_type}) | tojson }};</script>
  {% else %}
    <script>var INIT_FLASH = null;</script>
  {% endif %}

""" + OVERVIEW + r"""

{% if error %}
  <div class="panel" id="config-error"><div class="empty-state">读取配置失败：{{ error }}</div></div>
{% else %}

<div id="create-node-page" hidden>
<div class="panel" id="vless-panel">
    <div class="panel-head">
      <span>VLESS-REALITY 节点</span>
      <span class="count">{{ nodes|length }}</span>
      <button type="button" class="btn-sm" onclick="openVlessModal()">+ 添加节点</button>
    </div>
    {% if nodes %}
    <table>
      <colgroup>
        <col style="width:13%"><col style="width:8%"><col style="width:14%"><col style="width:20%"><col style="width:19%"><col style="width:10%"><col style="width:16%">
      </colgroup>
      <thead><tr><th>名称</th><th>端口</th><th>安全 · 网络</th><th>SNI</th><th>流量</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
      {% for n in nodes %}
      <tr data-protected="{{ 1 if n.protected else 0 }}" class="{{ 'paused' if n.status == 'paused' else '' }}">
        <td><span class="mono" style="font-weight:600;">{{ n.seq_name }}</span></td>
        <td class="mono" data-label="端口">{{ n.port }}</td>
        <td data-label="安全 · 网络">{{ n.security }} · {{ n.network }}</td>
        <td class="mono" data-label="SNI">{{ n.sni }}</td>
        {{ meter(n, 'vless', n.tag) }}
        <td class="row-state">
          {% if n.status == 'paused' %}
            <span class="tag status-pause">已暂停</span>
          {% else %}
            <span class="tag status-run">运行中</span>
          {% endif %}
        </td>
        <td>
          <div class="row-actions">
            <form class="async-form" method="post" action="{{ url_for('panel.inbound_toggle', port=n.port) }}" style="margin:0;">
              {% if n.status == 'paused' %}
                <button type="submit" class="btn-sm-resume">恢复</button>
              {% else %}
                <button type="submit" class="btn-sm-warn" {{ 'disabled' if n.protected else '' }}>暂停</button>
              {% endif %}
            </form>
            <form class="async-form" method="post" action="{{ url_for('panel.inbound_delete', port=n.port) }}" style="margin:0;" data-confirm="确定删除入站端口 {{ n.port }}？其下客户端将被一并移除。">
              <button type="submit" class="btn-sm-danger" {{ 'disabled' if n.protected else '' }}>删除</button>
            </form>
          </div>
        </td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}
      <div class="empty-state">暂无 VLESS-REALITY 节点。添加后请到「用户管理」绑定用户。</div>
    {% endif %}
  </div>

  <div class="panel" id="hy2-panel">
    <div class="panel-head">
      <span>Hysteria2 节点</span>
      <span class="count">{{ hy2_nodes|length }}</span>
      <button type="button" class="btn-sm" onclick="openHy2Modal()">+ 添加节点</button>
    </div>
    {% if hy2_nodes %}
    <table>
      <colgroup>
        <col style="width:13%"><col style="width:8%"><col style="width:14%"><col style="width:20%"><col style="width:19%"><col style="width:10%"><col style="width:16%">
      </colgroup>
      <thead><tr><th>名称</th><th>端口</th><th>安全 · 网络</th><th>SNI</th><th>流量</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
      {% for h in hy2_nodes %}
      <tr data-hy2-id="{{ h.id }}" data-protected="{{ 1 if h.protected else 0 }}" class="{{ 'paused' if not h.enabled else '' }}">
        <td><span class="mono" style="font-weight:600;">{{ h.seq_name }}</span></td>
        <td class="mono" data-label="端口">{{ h.port }}</td>
        <td data-label="安全 · 网络">{{ h.security }} · {{ h.network }}</td>
        <td class="mono" data-label="SNI">{{ h.sni }}</td>
        {{ meter(h, 'hy2', h.id) }}
        <td class="row-state">
          {% if h.enabled and h.awaiting_user %}
            <span class="tag status-pause">待绑定用户</span>
          {% elif h.enabled %}
            <span class="tag status-run">运行中</span>
          {% else %}
            <span class="tag status-pause">已暂停</span>
          {% endif %}
        </td>
        <td>
          <div class="row-actions">
            <form class="async-form" method="post" action="{{ url_for('panel.hy2node_toggle', node_id=h.id) }}" style="margin:0;">
              {% if h.enabled %}
                <button type="submit" class="btn-sm-warn" {{ 'disabled' if h.protected else '' }}>暂停</button>
              {% else %}
                <button type="submit" class="btn-sm-resume">恢复</button>
              {% endif %}
            </form>
            <form class="async-form" method="post" action="{{ url_for('panel.hy2node_delete', node_id=h.id) }}" style="margin:0;" data-confirm="确定删除 Hysteria2 节点 {{ h.seq_name }}？其全部用户将被移除，对应服务停止。">
              <button type="submit" class="btn-sm-danger" {{ 'disabled' if h.protected else '' }}>删除</button>
            </form>
          </div>
        </td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}
      <div class="empty-state">暂无 Hysteria2 节点。添加后请到「用户管理」绑定首位用户，服务将自动启动。</div>
    {% endif %}
  </div>
</div>

  <div class="panel" id="admin-panel">
    <style>
      #admin-panel{overflow:visible;}
      #admin-panel .admin-scroll{overflow-x:auto;}
      @media (min-width:961px) {
        #admin-panel td,#admin-panel th{vertical-align:middle;white-space:nowrap;}
      }
      .limit-switch{position:relative;display:inline-block;width:44px;height:24px;flex:0 0 auto;}
      .limit-switch input{opacity:0;width:0;height:0;}
      .limit-slider{position:absolute;cursor:pointer;inset:0;background:#cfd6df;border-radius:24px;transition:.2s;}
      .limit-slider:before{content:"";position:absolute;height:18px;width:18px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s;}
      .limit-switch input:checked + .limit-slider{background:var(--primary);}
      .limit-switch input:focus-visible + .limit-slider{outline:2px solid var(--accent);outline-offset:3px;}
      .limit-switch input:checked + .limit-slider:before{transform:translateX(20px);}
      .tenant-stats-toggle{display:flex;align-items:center;gap:8px;white-space:nowrap;}
      .tenant-stats-toggle>span{font-size:12px;color:var(--muted);}
    </style>
    <div class="panel-head">
      <span>租户管理</span>
      <span style="flex:1;"></span>
      <label for="limitToggle" class="switch-label">租户总开关</label>
      <label class="limit-switch" title="开启 / 关闭租户服务">
        <input type="checkbox" id="limitToggle" {% if limit_on %}checked{% endif %}>
        <span class="limit-slider"></span>
      </label>
    </div>
    <div id="tenant-access" class="ops-bar limit-access" aria-live="polite"></div>
    <div id="admin-body"{% if not limit_on %} style="display:none;"{% endif %}>
      <div class="ops-bar tenant-create"><button type="button" class="btn-sm" onclick="openTenantModal()">+ 创建租户</button>
        <span>共 {{ tenants|length }} 个租户 · 时区：{{ server_zone }} · 云安全组需放行各自的 TCP 入口。</span><a class="rate-link" href="#traffic-settings">流量统计设置</a>
      </div>
      {% if tenants %}
      <div class="admin-scroll">
      <table>
        <thead><tr><th>名称</th><th>可创建</th><th>入口端口</th><th>账号</th><th>流量 / 有效期</th><th>节点流量使用情况显示</th><th>状态</th><th>操作</th></tr></thead>
        <tbody>
        {% for t in tenants %}
        <tr data-tenant="{{ t.id }}" data-level="{{ t.level }}" class="{{ 'paused' if t.exhausted or t.expired else '' }}">
          <td class="tenant-label">{{ t.name }}</td>
          <td data-label="可创建"><div class="tenant-grants">{% for k in protocol_labels if k in t.allowed_protocols or t.counts[k] %}<span>{{ protocol_labels[k] }} {{ t.counts[k] }} / {{ t.limits[k] }}{% if k not in t.allowed_protocols %} · 禁止新增{% elif t.counts[k] > t.limits[k] %} · 超限{% endif %}</span>{% else %}不允许新增{% endfor %}</div></td>
          <td class="mono" data-label="入口端口">{% if t.addr %}<a href="{{ t.addr }}" target="_blank" rel="noopener noreferrer" title="打开租户登录页">{{ t.port }} ↗</a>{% else %}{{ t.port }}{% endif %}<small class="limit-route" data-entry="{{ t.port }}"></small></td>
          <td class="mono" data-label="账号">{{ t.user }}</td>
          <td data-label="流量 / 有效期" class="tenant-usage">
            <div class="tenant-actual">↑ {{ t.up_h }} · ↓ {{ t.down_h }}</div>
            <strong class="tenant-total">已用 {{ t.used_h }} / {{ t.quota_h }}</strong>
            <div class="tenant-gauge"><span style="width:{{ t.pct }}%"></span></div>
            <span class="tenant-left">{{ t.pct }}% · 剩余 {{ t.remaining_h }}</span>
            <div class="tenant-renewal" title="重置时间（{{ server_zone }}）">{{ t.reset_note }}</div>
            <div class="tenant-expiry" title="到期时间（{{ server_zone }}）">{{ t.expiry }}{% if t.expiry != '不限时' %} 到期{% endif %}</div>
          </td>
          <td class="tenant-stats-cell" data-label="节点流量使用情况显示">
            <div class="tenant-stats-toggle">
              <span>流量 / 速率</span>
              <label class="limit-switch" title="显示节点本期已用流量和上传、下载速率">
                <input type="checkbox" data-id="{{ t.id }}" {% if t.show_node_stats %}checked{% endif %} onchange="setTenantNodeStats(this)">
                <span class="limit-slider"></span>
              </label>
            </div>
          </td>
          <td class="row-state"><span class="tag {{ 'status-pause' if t.exhausted or not t.enabled else 'status-run' }}">{{ t.status }}</span></td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn-sm" data-view-tenant="{{ t.id }}" onclick="viewTenantPanel(this)">查看面板</button>
              <button type="button" class="btn-sm-reset" data-addr="{{ t.addr }}" onclick="copyText(this.dataset.addr,'已复制地址')">复制地址</button>
              <button type="button" class="btn-sm-reset" data-password="{{ t.pass }}" onclick="copyText(this.dataset.password,'已复制密码')">复制密码</button>
              <button type="button" class="btn-sm-reset" data-name="{{ t.name }}" data-action="{{ url_for('panel.admin_protocols', tid=t.id) }}" data-grants="{{ t.allowed_protocols|join(',') }}" data-vless="{{ t.limits.vless }}" data-hy2="{{ t.limits.hy2 }}" onclick="openTenantModal(this)">创建权限</button>
              <button type="button" class="btn-sm-reset" data-name="{{ t.name }}" data-id="{{ t.id }}" data-gb="{{ t.quota_gb }}" data-used="{{ t.used_gb }}" data-expiry="{{ t.expiry }}"
                data-expired="{{ 1 if t.expired else 0 }}" data-revision="{{ t.revision }}" data-reset-note="{{ t.reset_note }}" data-last-reset="{{ t.last_reset }}"
                data-renewal-gb="{{ t.renewal_gb or '' }}" data-renewal-dates='{{ t.renewal_dates|default({})|tojson }}' data-next-reset="{{ t.next_reset }}"
                data-next-quota-gb="{{ t.next_quota_gb or '' }}" data-reset-day="{{ t.reset_day or '' }}" data-reset-time="{{ t.reset_time or '' }}" onclick="openQuotaModal(this.dataset)">调整配额</button>
              <form class="async-form" method="post" action="{{ url_for('panel.admin_reset', tid=t.id) }}" style="margin:0;" data-confirm="清零租户 {{ t.name }} 的已用流量？此操作不改变有效期，已到期的租户不会恢复。">
                <button type="submit" class="btn-sm-warn">重置</button>
              </form>
              <form class="async-form" method="post" action="{{ url_for('panel.admin_delete', tid=t.id) }}" style="margin:0;" data-confirm="删除租户 {{ t.name }} 及其全部节点？">
                <button type="submit" class="btn-sm-danger">删除</button>
              </form>
            </div>
          </td>
        </tr>
        {% endfor %}
        </tbody>
      </table>
      </div>
      {% else %}
        <div class="empty-state">暂无租户。创建时可分别授权两种节点协议。</div>
      {% endif %}
    </div>
  </div>
""" + USER_PANEL_HTML[len(METER_HTML):] + r"""
{% endif %}
  <div class="panel" id="fw-panel">
    <div class="panel-head">
      <span>防火墙</span><span class="count" id="fw-count"></span>
      <span style="flex:1;"></span>
      <button type="button" class="btn-sm-reset" id="fw-reconcile" hidden>同步节点端口</button>
      <button type="button" class="btn-sm-reset" onclick="loadFirewall()">刷新</button>
      <button type="button" class="btn-sm" id="fw-allow-open" hidden>+ 放行端口</button>
      <button type="button" class="btn-sm-danger" id="fw-block-open" hidden>+ 封禁 IP</button>
    </div>
    <div id="fw-metrics" class="ops-metrics" hidden></div>
    <div class="ops-bar limit-access" id="fw-activation" hidden>
      <div class="ops-copy">
        <strong>UFW 未启用</strong>
        <p>先检查 SSH、主面板和租户入口，确认放行范围后才会启用。请保留当前 SSH 会话，并核对其他业务端口。</p>
      </div>
      <button type="button" class="btn-sm" id="fw-enable">启用 UFW</button>
    </div>
    <div id="fw-activation-result" class="ops-note" role="status" hidden></div>
    <div class="tab-strip" id="fw-tabs" role="group" aria-label="防火墙分类">
      <button type="button" data-tab="ports">开放端口</button>
      <button type="button" data-tab="listen">本机监听</button>
      <button type="button" data-tab="blocked">黑名单</button>
      <button type="button" data-tab="rules">全部规则</button>
    </div>
    <div id="fw-summary" class="ops-note" role="status"></div>
    <div id="fw-limit" class="ops-bar limit-access" hidden></div>
    <div id="fw-filter" class="ops-filter" hidden></div>
    <div id="fw-body">
      <div class="empty-state">正在读取 ufw 规则…</div>
    </div>
  </div>

</div>
""" + ADMIN_PAGES + APPS_PAGES + TOOLS_PAGES + r"""

<div class="modal-backdrop" id="vlessModal">
  <div class="modal-box" style="width:520px;">
    <h3 id="vlessModalTitle">添加 VLESS-REALITY 节点</h3>
    <form method="post" id="vlessForm" class="async-form">
      <div class="form-grid">
        <div class="full" id="vl-remark-row">
          <label>节点名称</label>
          <input type="text" name="remark" id="vl-remark" autocomplete="off" placeholder="VLESS-REALITY 1">
        </div>
        <div>
          <label>端口</label>
          <input type="number" inputmode="numeric" name="port" id="vl-port" min="1" max="65535" required>
        </div>
        <div id="vl-security-row">
          <label>安全</label>
          <select name="security" id="vl-security" onchange="vlGroup()">
            <option value="reality">REALITY</option>
            <option value="tls">TLS</option>
            <option value="none">无</option>
          </select>
        </div>
        <div class="full">
          <div class="hint" style="margin-top:0;">使用 REALITY 加密。自动放行 TCP 监听端口，UFW 备注包含节点名称和创建者。</div>
        </div>
        <div class="full">
          <label>域名 / SNI</label>
          <div style="display:flex;gap:8px;">
            <input type="text" name="sni" id="vl-sni" autocomplete="off" placeholder="www.amazon.com" style="flex:1;min-width:0;">
            <button type="button" class="btn-sm-reset" onclick="switchSni('vless')" style="flex-shrink:0;margin-top:0;" title="随机切换为另一个预置高可用性域名">换</button>
          </div>
        </div>
        <div class="full" id="vl-dest-row">
          <label>REALITY 目标（dest）</label>
          <input type="text" name="dest" id="vl-dest" autocomplete="off" placeholder="www.amazon.com:443">
        </div>
        <div class="full" id="vl-keys">
          <label>REALITY 密钥</label>
          <div class="mono" id="vl-pub" style="word-break:break-all;background:#fafbfc;padding:7px 9px;border:1px solid #eceff2;border-radius:6px;">—</div>
          <input type="hidden" name="reality_private" id="vl-priv" value="">
          <input type="hidden" name="reality_public" id="vl-pub2" value="">
          <button type="button" class="btn-sm-reset" onclick="genKeys()">生成 / 刷新密钥</button>
          <div class="hint">PrivateKey 写 xray 配置；PublicKey 供客户端分享。</div>
        </div>
      </div>
      <div class="modal-actions" style="margin-top:18px;">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">添加节点</button>
      </div>
    </form>
  </div>
</div>

{% macro validity_fields(prefix, edit=false) %}
  <input type="hidden" name="expected_zone" value="{{ server_zone }}">
  <div class="full">
    <label for="{{ prefix }}-validity">有效期{% if edit %}<span id="quota-current"></span>{% endif %}</label>
    <select name="validity" id="{{ prefix }}-validity">
      {% if edit %}<option value="keep">保持原有效期</option>{% endif %}
      <option value="unlimited">不限时（只限流量）</option>
      {% for months in [1, 3, 6, 12] %}
      <option value="{{ months }}m">{% if edit %}续期 {% endif %}{{ months }} 个月</option>
      {% endfor %}
      <option value="custom">指定到期时间</option>
    </select>
  </div>
  <div class="full" hidden>
    <label for="{{ prefix }}-until">到期时间（{{ server_zone }}）</label>
    <input name="until" id="{{ prefix }}-until" type="datetime-local" disabled required>
  </div>
  <div class="full validity-hint" role="status"></div>
{% endmacro %}
<div class="modal-backdrop" id="tenantModal">
  <div class="modal-box" style="width:490px;" role="dialog" aria-modal="true" aria-labelledby="tenantTitle">
    <h3 id="tenantTitle">创建租户</h3>
    <form method="post" id="tenantForm" class="async-form admin-add-form" action="{{ url_for('panel.admin_add') }}">
      <div id="tenantFields" class="form-grid">
        <div><label for="tenantName">租户名称</label><input id="tenantName" name="name" maxlength="60" required autocomplete="off"></div>
         <div><label for="tenantQuota" id="tenant-quota-label">总流量配额（GB）</label><input id="tenantQuota" name="quota_gb" type="number" step="any" min="0.01" required inputmode="decimal"></div>
        {{ validity_fields('tenant') }}
        <div class="full quota-preview" role="status"></div>
      </div>
      <fieldset class="tenant-options">
        <legend>允许租户创建</legend>
        {% for key, label in protocol_labels.items() %}
        <label><input type="checkbox" name="allowed_protocols" value="{{ key }}">{{ label }}</label>
        {% endfor %}
      </fieldset>
      <div class="form-grid">
        {% for key, label in protocol_labels.items() %}
        <div><label for="limit-{{ key }}">{{ label }} 节点上限</label><input id="limit-{{ key }}" name="limit_{{ key }}" type="number" min="0" max="1000" step="1" value="2" inputmode="numeric" required></div>
        {% endfor %}
      </div>
      <div class="hint">未勾选或上限为 0 时不能新增。暂停仍占名额，删除后可再创建。降低上限不会删除已有节点。</div>
      <div class="modal-actions"><button type="button" class="btn-cancel" onclick="closeModals()">取消</button><button id="tenantSubmit" type="submit" class="btn-sm">创建租户</button></div>
    </form>
  </div>
</div>

{% macro quota_input(id, name, label) %}
  <label for="{{ id }}" id="{{ id }}-label">{{ label }}</label>
  <div class="quota-stepper">
    <input type="number" inputmode="decimal" name="{{ name }}" id="{{ id }}" min="0.01" step="any" required autocomplete="off">
    <div class="quota-steps" role="group" aria-labelledby="{{ id }}-label">
      {% for delta in [-100, -10, 10, 100] %}
      <button type="button" data-quota-step="{{ delta }}" aria-label="{{ '增加' if delta > 0 else '减少' }} {{ delta|abs }} GB">{{ '+' if delta > 0 else '−' }}{{ delta|abs }}</button>
      {% endfor %}
    </div>
  </div>
{% endmacro %}
<div class="modal-backdrop" id="quotaModal">
  <div class="modal-box" style="width:480px;" role="dialog" aria-modal="true" aria-labelledby="quotaModalTitle">
    <h3 id="quotaModalTitle">调整配额</h3>
    <form method="post" id="quotaForm" class="async-form">
      <input type="hidden" name="revision">
      <div class="form-grid">
        {{ validity_fields('quota', true) }}
        <fieldset id="quota-renewal" class="full" hidden disabled>
          <legend>续期流量处理</legend>
          <label><input type="radio" name="renewal" value="reset" checked>流量到期自动重置</label>
          <label><input type="radio" name="renewal" value="immediate">流量立刻重置</label>
          <label><input type="radio" name="renewal" value="date">流量在指定每月重置日和时间重置</label>
          <label id="quota-renewal-keep" hidden><input type="radio" name="renewal" value="keep" disabled>不重置流量（仅调整有效期/配额）</label>
        </fieldset>
        <div id="quota-renewal-at-row" class="full quota-reset-row" hidden>
          <div>
            <label for="quota-renewal-day">每月重置日（短月取月底）</label>
            <select id="quota-renewal-day" name="renewal_day" disabled>
              {% for day in range(1, 32) %}<option value="{{ day }}">{{ day }} 日</option>{% endfor %}
            </select>
          </div>
          <div>
            <label for="quota-renewal-time">重置时间（{{ server_zone }}）</label>
            <input id="quota-renewal-time" name="renewal_time" type="time" step="60" disabled required>
          </div>
        </div>
        <div class="full">{{ quota_input('quota-gb', 'quota_gb', '总流量配额（GB）') }}</div>
        <fieldset id="quota-next" class="full" hidden disabled>
          {{ quota_input('quota-next-gb', 'next_quota_gb', '重置后流量（GB）') }}
          <div id="quota-effective" class="validity-hint"></div>
        </fieldset>
        <div id="quota-existing" class="full tenant-renewal"></div>
        <div class="full quota-preview" role="status"></div>
      </div>
      <div class="modal-actions" style="margin-top:18px;">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">保存</button>
      </div>
    </form>
  </div>
</div>

<div class="modal-backdrop" id="hy2Modal">
  <div class="modal-box" style="width:520px;">
    <h3 id="hy2ModalTitle">添加 Hysteria2 节点</h3>
    <form method="post" id="hy2Form" class="async-form">
      <div class="form-grid">
        <div class="full">
          <label>节点名称</label>
          <input type="text" name="name" id="hy2-name" required autocomplete="off" placeholder="Node2">
        </div>
        <div>
          <label>端口（UDP）</label>
          <input type="number" inputmode="numeric" name="port" id="hy2-port" min="1" max="65535" required>
        </div>
        <div class="full hint">自动放行 UDP 监听端口并备注节点名称和创建者。绑定首位用户后启动服务。</div>
        <div id="hy2-stats-row">
          <label>流量统计端口</label>
          <input type="number" inputmode="numeric" name="stats_port" id="hy2-stats" min="1" max="65535" placeholder="留空自动" autocomplete="off">
          <div class="hint">本机 127.0.0.1 上的独立端口</div>
        </div>
        <div class="full" id="hy2-masq-row">
          <label>伪装网站（masquerade）</label>
          <input type="text" name="masquerade" id="hy2-masq" required autocomplete="off" placeholder="https://www.amazon.com">
        </div>
        <div class="full">
          <label>域名 / SNI（留空自动取伪装网站域名）</label>
          <div style="display:flex;gap:8px;">
            <input type="text" name="sni" id="hy2-sni" autocomplete="off" placeholder="www.amazon.com" style="flex:1;min-width:0;">
            <button type="button" class="btn-sm-reset" onclick="switchSni('hy2')" style="flex-shrink:0;margin-top:0;" title="随机切换为另一个预置高可用性域名">换</button>
          </div>
        </div>
        <div class="full" id="hy2-cert-hint">
          <div class="hint">证书固定用自签 server.crt，客户端需开启「信任自签证书」。用户在节点列表中添加。</div>
        </div>
      </div>
      <div class="modal-actions" style="margin-top:18px;">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">添加节点</button>
      </div>
    </form>
  </div>
</div>

<div class="modal-backdrop" id="addUserModal">
  <div class="modal-box" style="width:480px;">
    <h3>添加用户</h3>
    <form method="post" id="addUserForm" action="" class="async-form">
      <div class="form-grid">
        <div class="full">
          <label>用户名称（唯一）</label>
          <input type="text" name="name" id="au-name" required autocomplete="off" placeholder="user-01">
        </div>
        <div class="full">
          <label for="au-quota-label" id="au-quota-label">总流量配额（GB，留空不限）</label>
          <input type="number" inputmode="decimal" name="quota_gb" id="au-quota" min="0" step="any" placeholder="留空或 0 表示不限流量">
        </div>
        {{ validity_fields('au') }}
        <div class="full quota-preview" role="status"></div>
      </div>
      <div class="full" style="margin-top:14px;">
        <div class="modal-sub-label">添加到以下节点（可多选）</div>
        <div class="node-check-list" id="au-node-list">
        </div>
      </div>
      <div class="hint" id="au-hint">创建后自动生成 VLESS-REALITY UUID / Hysteria2 密码。</div>
      <div class="modal-actions">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">确认添加</button>
      </div>
    </form>
  </div>
</div>

<div class="modal-backdrop" id="pwModal">
  <div class="modal-box" style="width:440px;">
    <h3>修改账号</h3>
    <form class="async-form" method="post" action="{{ url_for('panel.change_password') }}">
      <div class="hint" style="margin-bottom:12px;">当前用户名：<span class="mono">{{ panel_username }}</span></div>
      <div class="full"><label>新用户名（留空则不变）</label><input type="text" name="username" maxlength="64" autocomplete="username" placeholder="输入新的登录用户名"></div>
      <div class="full" style="margin-top:12px;"><label>原密码（必填）</label><input type="password" name="old" required autocomplete="current-password"></div>
      <div class="full" style="margin-top:12px;"><label>新密码（至少 8 位；留空则不变）</label><input type="password" name="new" minlength="8" autocomplete="new-password" placeholder="留空只修改用户名"></div>
      <div class="hint" style="margin-top:8px;">用户名和密码至少修改一项，修改后立即生效。</div>
      <div class="modal-actions">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">保存修改</button>
      </div>
    </form>
  </div>
</div>

<div class="modal-backdrop" id="addNodeModal">
  <div class="modal-box" style="width:520px;">
    <h3 id="addNodeTitle">为用户添加节点</h3>
    <div class="an-sec-head">已绑定节点</div>
    <div class="node-check-list" id="an-bound-list">
    </div>
    <form method="post" id="addNodeForm" action="" class="async-form">
      <div class="an-sec-head" style="margin-top:12px;">可添加节点</div>
      <div class="node-check-list" id="an-node-list">
      </div>
      <div class="modal-actions">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">确认添加</button>
      </div>
    </form>
  </div>
</div>

""" + SUBSCRIPTION_DIALOG + r"""

<div class="modal-backdrop" id="hy2PassModal">
  <div class="modal-box">
    <h3>修改 uuid/密码</h3>
    <form method="post" id="hy2PassForm" class="async-form">
      <div class="form-grid">
        <div class="full">
          <label>用户名</label>
          <div class="mono" id="hp-label" style="background:#fafbfc;padding:8px 10px;border:1px solid #eceff2;border-radius:6px;">—</div>
        </div>
        <div class="full">
          <label>新 UUID / 密码（同步更新已绑定的 Hysteria2 和 VLESS-REALITY 节点）</label>
          <div style="display:flex;gap:8px;">
            <input type="text" name="newpass" id="hp-pass" required autocomplete="off" spellcheck="false" style="flex:1;min-width:0;font-family:'SFMono-Regular',Consolas,monospace;">
            <button type="button" class="btn-sm-reset" onclick="genUuidPass()" style="flex-shrink:0;margin-top:0;" title="自动生成 UUID 格式密码">生成</button>
          </div>
          <div class="hint">点「生成」随机生成 UUID；此值将同时作为该用户的 VLESS-REALITY UUID 与各 Hysteria2 节点密码。修改后原订阅链接将失效。</div>
        </div>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn-cancel" onclick="closeModals()">取消</button>
        <button type="submit" class="btn-sm">确认修改</button>
      </div>
    </form>
  </div>
</div>

<div class="modal-backdrop" id="qrModal">
  <div class="modal-box" style="width:380px;text-align:center;">
    <h3 id="qrTitle" style="text-align:left;">节点二维码</h3>
    <div id="qrBox" style="display:flex;justify-content:center;align-items:center;padding:8px 0;min-height:220px;"></div>
    <div class="mono" id="qrLink" style="font-size:11px;color:#8a929e;word-break:break-all;white-space:pre-wrap;max-height:80px;overflow:auto;text-align:left;background:#fafbfc;padding:8px;border-radius:6px;"></div>
    <div class="modal-actions" style="margin-top:16px;">
      <button type="button" class="btn-cancel" onclick="closeModals()">关闭</button>
    </div>
  </div>
</div>

<script>
let NODES = JSON.parse({{ nodes_json|tojson }});
let HY2 = JSON.parse({{ hy2_json|tojson }});
const APIBASE = '{{ url_for("panel.index") }}';
var svXrayWasRunning = 0;
// Masquerade / REALITY target pool - keep in sync with SITES (app.py) and deploy.sh.
// v1.0.5: 50 targets, all TLS1.3+h2 and reachable from mainland China.
const REALITY_SITES = {{ reality_sites|tojson }};
const LINKED_SNI_ROW = 'vl-sni';
function randomOpenPort(){
  const used = new Set([10085, Number(location.port)]);
  NODES.forEach(n => used.add(Number(n.port)));
  HY2.forEach(h => used.add(Number(h.port)));
  for (let i = 0; i < 200; i++) {
    const p = 11000 + Math.floor(Math.random() * 10000);
    if (!used.has(p)) return p;
  }
  return 20000 + Math.floor(Math.random() * 1000);
}
function randomSite(){ return REALITY_SITES[Math.floor(Math.random() * REALITY_SITES.length)]; }
function switchSni(which){
  const cur = $('vl-sni').value;
  let next = randomSite();
  let guard = 0;
  while (next === cur && guard++ < 20) next = randomSite();
  if (which === 'hy2') {
    $('hy2-sni').value = next;
    if (!$('hy2-masq-row').classList.contains('hidden')) {
      $('hy2-masq').value = 'https://' + next;
    }
  } else {
    $('vl-sni').value = next;
    if (!$('vl-dest-row').classList.contains('hidden')) {
      $('vl-dest').value = next + ':443';
    }
  }
}
function closeModals(){ document.querySelectorAll('.modal-backdrop.open').forEach(el => el.classList.remove('open')); }
function openPwModal(){ var f = document.querySelector('#pwModal form'); if (f) f.reset(); $('pwModal').classList.add('open'); }
function showQR(text, title){
  $('qrTitle').textContent = title || '节点二维码';
  $('qrLink').textContent = text || '';
  const box = $('qrBox');
  box.innerHTML = '';
  try {
    const qr = qrcode(0, 'L');
    qr.addData(text || '');
    qr.make();
    box.innerHTML = qr.createSvgTag({ cellSize: 5, margin: 2 });
  } catch (e) { box.innerHTML = '<div class="empty-state">生成二维码失败</div>'; }
  $('qrModal').classList.add('open');
}
async function showUserQR(name, label){
  try {
    const r = await fetch(APIBASE + 'user/export_link/' + encodeURIComponent(name), { method: 'POST' });
    if (!r.ok) { showToastErr('读取失败：' + (await r.text())); return; }
    // 多节点：每个链接单独一行（换行分隔）
    const txt = (await r.text()).trim().split(/\s+/).filter(Boolean).join('\n');
    showQR(txt, label ? ('二维码 · ' + label) : '节点二维码');
  } catch (e) { showToastErr('读取失败：' + e); }
}
function openAddUserModal(){
  $('addUserForm').reset();
  validityPreview($('addUserForm'));
  const list = $('au-node-list');
  list.innerHTML = '';
  let any = false;
  NODES.forEach(n => {
    any = true;
    const lab = document.createElement('label');
    lab.className = 'node-check-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.name = 'nodes'; cb.value = 'vless:' + n.port; cb.checked = true;
    lab.appendChild(cb);
    lab.appendChild(document.createTextNode(n.seq_name + (n.protected ? '（保留）' : '')));
    list.appendChild(lab);
  });
  HY2.forEach(h => {
    any = true;
    const lab = document.createElement('label');
    lab.className = 'node-check-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.name = 'nodes'; cb.value = 'hy2:' + h.id; cb.checked = true;
    lab.appendChild(cb);
    lab.appendChild(document.createTextNode(h.seq_name + (h.protected ? '（保留）' : '')));
    list.appendChild(lab);
  });
  if (!any) list.innerHTML = '<div class="badge-flow">请先到 <a href="#create-node">创建节点</a> 添加 VLESS-REALITY 或 Hysteria2 节点</div>';
  $('au-hint').hidden = !any;
  $('addUserForm').querySelector('[type=submit]').disabled = !any;
  $('addUserModal').classList.add('open');
}
function vlGroup(){
  const sec = $('vl-security').value;
  if (vlAddMode) {
    $('vl-dest-row').classList.add('hidden');
    $('vl-keys').classList.add('hidden');
    return;
  }
  $('vl-dest-row').classList.toggle('hidden', sec !== 'reality');
  $('vl-keys').classList.toggle('hidden', sec !== 'reality');
}
let vlAddMode = false;
async function genKeys(){
  try {
    const r = await fetch(APIBASE + 'gen_keys', { method: 'POST' });
    const d = await r.json();
    if (d.private && d.public) {
      $('vl-priv').value = d.private;
      $('vl-pub2').value = d.public;
      $('vl-pub').textContent = d.public;
    }
  } catch (e) {}
}
const panelZone = {{ server_zone|default('')|tojson }};
const zoneSuffix = '（' + panelZone + '）';
function quotaPreview(form){
  const hint = form.querySelector('.quota-preview');
  if(form.id === 'tenantForm'){
    const monthly = form.elements.validity.value !== 'unlimited';
    $('tenant-quota-label').textContent = monthly ? '每月流量配额（GB）' : '总流量配额（GB）';
    hint.textContent = monthly ? '所有节点共用月配额。每月按开通日重置，短月取月底，余量不结转。' : '所有节点共用总配额，不按月重置。';
    return;
  }
  if(form.id === 'addUserForm'){
    const monthly = form.elements.validity.value !== 'unlimited';
    $('au-quota-label').textContent = monthly ? '每月流量配额（GB，留空不限）' : '总流量配额（GB，留空不限）';
    hint.textContent = (monthly ? '所有节点共用月配额。每月按开通日重置，短月取月底，余量不结转。' : '所有节点共用总配额，不按月重置。') + ' 留空或 0 表示不限流量。';
    return;
  }
  const {validity,until,quota_gb,renewal} = form.elements;
  const {expiry,expired,resetNote,lastReset,nextReset,renewalDates} = form.dataset;
  const active = expired !== '1' && expiry !== '不限时';
  const monthly = validity.value === 'keep' ? expiry !== '不限时' : validity.value !== 'unlimited';
  const custom = validity.value === 'custom';
  const end = until.value ? until.value.replace('T',' ') + ':00' : '';
  const months = parseInt(validity.value, 10) || 0;
  const extend = months > 0 || (custom && !!end && (!active || end > expiry));
  const renewalChoices = months > 0 || custom;
  const choices = $('quota-renewal');
  choices.hidden = !renewalChoices;
  choices.disabled = !renewalChoices;
  const keepChoice = $('quota-renewal-keep');
  const keepInput = keepChoice.querySelector('input');
  const shortenOnly = active && custom && !extend;
  keepChoice.hidden = !shortenOnly;
  keepInput.disabled = !shortenOnly;
  choices.querySelector('[value="reset"]').disabled = !active || !extend;
  choices.querySelector('[value="date"]').disabled = !active || !extend;
  if(!active) renewal.value = 'immediate';
  else if(shortenOnly && ['reset', 'date'].includes(renewal.value)) renewal.value = 'keep';
  else if(!shortenOnly && renewal.value === 'keep') renewal.value = 'reset';
  const renewalDay = form.elements.renewal_day;
  const renewalTime = form.elements.renewal_time;
  const renewalAtRow = $('quota-renewal-at-row');
  const immediate = renewal.value === 'immediate' && (extend || shortenOnly) && renewalChoices;
  const scheduled = extend && renewal.value === 'date';
  const monthlyRow = monthly && (validity.value !== 'keep' || active);
  renewalAtRow.hidden = !monthlyRow;
  renewalDay.disabled = !monthlyRow;
  renewalTime.disabled = !monthlyRow;
  renewalDay.required = monthlyRow;
  renewalTime.required = monthlyRow;
  const later = extend && !immediate;
  const validityHint = form.querySelector('.validity-hint');
  if(months && later){
    const date = JSON.parse(renewalDates || '{}')[validity.value];
    validityHint.textContent = date ? '续期后到期：' + date + zoneSuffix + '。有效期内每月重置。' : '到期时间超出范围，请指定日期。';
  } else if(immediate){
    validityHint.textContent = (months ? '从保存时起算 ' + months + ' 个月。' : '从保存时起至指定到期时间。');
  }
  const renewalDateText = scheduled && renewalDay.value && renewalTime.value
    ? `每月 ${Number(renewalDay.value)} 日 ${renewalTime.value}${zoneSuffix}` : '指定每月重置日和时间';
  if(scheduled){
    validityHint.textContent += (validityHint.textContent ? ' ' : '') +
      '流量将在 ' + renewalDateText + ' 重置，之后每月按该日期重置。';
  } else if(monthlyRow){
    const rule = renewalDay.value && renewalTime.value
      ? `每月 ${Number(renewalDay.value)} 日 ${renewalTime.value}${zoneSuffix}` : '所选日期和时间';
    validityHint.textContent += (validityHint.textContent ? ' ' : '') +
      (validity.value === 'keep' ? '每月重置日和时间可在此调整，不清零已用流量。'
        : '之后按' + rule + '重置。');
  }
  // All renewal choices use the same input; keep quota-only edits separate.
  const slot = extend ? 'nextGb' : 'currentGb';
  if(form.dataset.slot !== slot){
    if(form.dataset.slot) form.dataset[form.dataset.slot] = quota_gb.value;
    form.dataset.slot = slot;
    quota_gb.value = form.dataset[slot];
  }
  // Keeping the deadline edits the nearest refill, not the renewal plan.
  const editNext = active && validity.value === 'keep' && !!nextReset;
  $('quota-next').hidden = $('quota-next').disabled = !editNext;
  $('quota-gb-label').textContent = scheduled ? '指定日期后每月流量配额（GB）' :
    later ? (nextReset ? '续期后每月流量配额（GB）' : '重置后流量（GB）') :
    editNext ? '本期流量配额（GB）' : monthly ? '每月流量配额（GB）' : '总流量配额（GB）';
  for(const button of form.querySelectorAll('[data-quota-step]')){
    const value = button.closest('.quota-stepper').querySelector('input').valueAsNumber + Number(button.dataset.quotaStep);
    button.disabled = !Number.isFinite(value) || value < 0.01 - 1e-12 || value >= 2**33;
  }
  const cancel = (lastReset || nextReset) && (validity.value === 'unlimited' || (custom && end && end <= (lastReset || nextReset)));
  let warning = '';
  if(immediate && active){
    warning = '原剩余时长不结转。' + (lastReset ? '已安排的预付套餐将取消。' : '');
  } else if(cancel){
    warning = custom ? '此操作将取消新到期时间之后或与之重合的重置安排。' : '改为不限时将取消全部待重置安排。';
  }
  form.dataset.confirm = immediate ? '将立刻清零已用流量，' +
    (custom ? '到期时间按所选日期时间设置。' : '有效期从现在重新起算。') + warning + '确定重置？' :
    warning ? warning + '确定保存？' : '';
  $('quota-existing').textContent = warning || (editNext || immediate ? '' : resetNote);
  const gb = Number(quota_gb.value), used = Number(form.dataset.used || 0);
  const fmt = (n, digits=3) => n.toLocaleString('zh-CN',{useGrouping:false,maximumFractionDigits:digits});
  if(editNext){
    const future = form.elements.next_quota_gb.valueAsNumber;
    $('quota-effective').textContent = nextReset + zoneSuffix + '起' + (future >= 0.01 ? '每月 ' + fmt(future, 9) + ' GB。' : '生效。') + '不影响本期及更晚的预付套餐。';
  }
  if(extend || immediate){
    const start = immediate ? '保存后立即' :
      '本期 ' + form.dataset.originalGb + ' GB，已用 ' + fmt(used) + ' GB，保持不变。' +
      (scheduled ? renewalDateText + ' 起' : expiry + zoneSuffix);
    hint.textContent = start + '清零已用流量' + (gb > 0 ? '，每月可用 ' + fmt(gb, 9) + ' GB。' : '。') + '余量不结转。';
  } else {
    hint.textContent = '已用 ' + fmt(used) + ' GB。' + (gb > 0 ? (gb <= used ? '配额已用尽，节点将停用。' : '剩余约 ' + fmt(gb - used) + ' GB。') : '');
  }
  hint.classList.toggle('depleted', !(extend || immediate) && gb > 0 && gb <= used);
}
function validityPreview(form){
  const {validity,until} = form.elements;
  const custom = !validity.disabled && validity.value === 'custom';
  until.disabled = !custom;
  until.parentElement.hidden = !custom;
  const edit = form.id === 'quotaForm';
  let note = '流量用完或到期即停用，不自动续期。';
  if (validity.value === 'unlimited') note = '不设到期时间，流量用完即停用，不按月重置。';
  else if (validity.value === 'keep') note = '修改流量不会续期。已到期的账号需续期或改为不限时。';
  else if (!custom && !edit) note = '从创建时算起，按自然月计算。' + note;
  else if (edit) note = '有效期内按月重置流量；续期时可选择续期流量处理，也可以直接调整每月重置日和时间。';
  form.querySelector('.validity-hint').textContent = note;
  quotaPreview(form);
}
for (const form of [$('tenantForm'), $('quotaForm'), $('addUserForm')]) {
  form.addEventListener('input', () => quotaPreview(form));
  form.addEventListener('change', () => validityPreview(form));
}
$('quotaForm').addEventListener('click', e => {
  const button = e.target.closest('[data-quota-step]');
  if(!button || button.matches(':disabled')) return;
  const input = button.closest('.quota-stepper').querySelector('input');
  input.value = Number((input.valueAsNumber + Number(button.dataset.quotaStep)).toFixed(9));
  quotaPreview(input.form);
});
async function setTenantNodeStats(input){
  const desired = input.checked;
  input.disabled = true;
  try {
    const data = new FormData();
    data.set('show_node_stats', desired ? '1' : '0');
    const reply = await adminRequest('admin/node_stats/' + input.dataset.id, data);
    showToast(reply.msg, false);
  } catch (e) {
    input.checked = !desired;
    showToastErr(e.message);
  } finally { input.disabled = false; }
}
function openTenantModal(button){
  const form = $('tenantForm');
  form.reset();
  form.action = button ? button.dataset.action : APIBASE + 'admin/add';
  $('tenantTitle').textContent = button ? '创建权限 · ' + button.dataset.name : '创建租户';
  $('tenantSubmit').textContent = button ? '保存权限' : '创建租户';
  $('tenantFields').hidden = !!button;
  $('tenantFields').querySelectorAll('input,select').forEach(el => el.disabled = !!button);
  validityPreview(form);
  const allowed = button ? button.dataset.grants.split(',') : [];
  form.querySelectorAll('[name=allowed_protocols]').forEach(el => el.checked = allowed.includes(el.value));
  for (const key of ['vless','hy2']) form.elements['limit_' + key].value = button ? button.dataset[key] : 2;
  $('tenantModal').classList.add('open');
  form.querySelector('input:enabled').focus();
}
function fillQuotaModal({id, name, gb, used, expiry, expired, revision, resetNote, lastReset, nextReset, nextQuotaGb, renewalDates, renewalGb, resetDay, resetTime}){
  const f = $('quotaForm');
  f.reset();
  $('quota-current').textContent = expiry === '不限时' ? ' · 当前不限时' : ' · 当前到期：' + expiry + zoneSuffix;
  f.elements.revision.value = revision;
  f.elements.next_quota_gb.value = nextQuotaGb || gb;
  Object.assign(f.dataset, {used, expiry, expired, resetNote, lastReset, nextReset, renewalDates:renewalDates || '{}', slot:'', originalGb:gb, currentGb:gb, nextGb:renewalGb || gb});
  const expiryMatch = /^\d{4}-\d{2}-\d{2} (\d{2}:\d{2})/.exec(expiry || '');
  f.elements.renewal_day.value = resetDay || (expiryMatch ? String(Number(expiry.slice(8, 10))) : '1');
  f.elements.renewal_time.value = resetTime || (expiryMatch ? expiryMatch[1] : '');
  return f;
}
function openQuotaModal(data){
  const f = fillQuotaModal(data);
  f.action = APIBASE + 'admin/setquota/' + data.id;
  $('quotaModalTitle').textContent = '调整配额 · ' + data.name;
  f.elements.quota_gb.required = true;
  f.elements.quota_gb.min = '0.01';
  f.elements.quota_gb.placeholder = '';
  f.elements.next_quota_gb.required = true;
  f.elements.next_quota_gb.min = '0.01';
  validityPreview(f);
  $('quotaModal').classList.add('open');
  $('quota-validity').focus();
}
function openUserQuotaModal(data){
  const f = fillQuotaModal(data);
  f.action = APIBASE + 'user/quota/' + encodeURIComponent(data.id || data.name);
  $('quotaModalTitle').textContent = '用户配额 · ' + data.name;
  f.elements.quota_gb.required = false;
  f.elements.quota_gb.min = '0';
  f.elements.quota_gb.placeholder = '留空或 0 表示不限';
  f.elements.next_quota_gb.required = false;
  f.elements.next_quota_gb.min = '0';
  validityPreview(f);
  $('quotaModal').classList.add('open');
  $('quota-validity').focus();
}
function openVlessModal(){
  const f = $('vlessForm');
  f.action = APIBASE + 'inbound/add';
  $('vl-port').disabled = false;
  $('vl-remark').value = 'VLESS-REALITY ' + (NODES.length + 1);
  $('vl-port').value = '';
  $('vl-security').value = 'reality';
  $('vl-sni').value = '';
  $('vl-dest').value = '';
  $('vl-priv').value = '';
  $('vl-pub').textContent = '（保存时自动生成）';
  vlAddMode = true;
  $('vl-security-row').classList.add('hidden');
  $('vl-port').value = randomOpenPort();
  const s = randomSite();
  $('vl-sni').value = s;
  $('vl-dest').value = s + ':443';
  vlGroup();
  $('vlessModal').classList.add('open');
}
function openHy2Modal(){
  const f = $('hy2Form');
  f.action = APIBASE + 'hy2node/add';
  $('hy2-port').disabled = false;
  $('hy2-name').value = 'Hysteria2 ' + (HY2.length + 1);
  $('hy2-port').value = '';
  $('hy2-stats').value = '';
  $('hy2-masq').value = 'https://' + REALITY_SITES[Math.floor(Math.random()*REALITY_SITES.length)];
  $('hy2-sni').value = '';
  $('hy2-masq-row').classList.add('hidden');
  $('hy2-stats-row').classList.add('hidden');
  $('hy2-cert-hint').classList.add('hidden');
  $('hy2-port').value = randomOpenPort();
  const s = randomSite();
  $('hy2-sni').value = s;
  $('hy2-masq').value = 'https://' + s;
  $('hy2Modal').classList.add('open');
}
function openHy2PassModal(name){
  $('hp-label').textContent = name;
  $('hp-pass').value = '';
  $('hy2PassForm').action = APIBASE + 'user/setpass/' + encodeURIComponent(name);
  $('hy2PassModal').classList.add('open');
}
function genUuidPass(){
  const c = (crypto && crypto.randomUUID) ? crypto.randomUUID()
    : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (cc) {
        const r = Math.random() * 16 | 0;
        return (cc === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
      });
  $('hp-pass').value = c;
}
async function viewTenantPanel(button){
  // Open during the click, before the asynchronous grant request, for mobile browsers.
  const tab = window.open('about:blank', '_blank');
  if (!tab) { showToastErr('请允许弹出新标签页后重试'); return; }
  tab.opener = null;
  button.disabled = true;
  try {
    const doc = tab.document;
    doc.title = '正在打开租户面板';
    doc.body.textContent = '正在打开租户面板…';
    const meta = doc.createElement('meta');
    meta.name = 'referrer'; meta.content = 'origin'; doc.head.appendChild(meta);
    const grant = await adminRequest('admin/view/' + encodeURIComponent(button.dataset.viewTenant));
    if (tab.closed || tab.document !== doc) return;
    const form = doc.createElement('form'), ticket = doc.createElement('input');
    form.method = 'POST'; form.action = grant.action; form.autocomplete = 'off';
    ticket.type = 'hidden'; ticket.name = 'ticket'; ticket.value = grant.ticket;
    form.appendChild(ticket); doc.body.appendChild(form); form.submit();
    form.remove();
  } catch (err) {
    tab.close(); showToastErr(err.message || '无法打开租户面板，请重试');
  } finally { button.disabled = false; }
}
function copyText(txt, msg){
  if (!txt) { showToastErr('没有可复制的内容，请检查服务器地址和租户配置'); return; }
  function done(){ try { showToast(msg || '已复制', false); } catch (e) { alert(msg || '已复制'); } }
  function fb(){
    var ta = document.createElement('textarea');
    ta.value = txt; ta.style.position = 'fixed'; ta.style.top = '-1000px';
    document.body.appendChild(ta); ta.focus(); ta.select();
    let copied = false;
    try { copied = document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    if (copied) done();
    else window.prompt('浏览器不允许自动复制，请手动复制：', txt);
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(done).catch(fb);
    } else { fb(); }
  } catch (e) { fb(); }
}
async function exportUserYaml(name){
  try {
    const r = await fetch(APIBASE + 'user/export_yaml/' + encodeURIComponent(name), { method: 'POST' });
    if (!r.ok) { showToastErr('导出失败：' + (await r.text())); return; }
    const txt = await r.text();
    const cnt = txt.split(String.fromCharCode(10)).filter(l => l.trim().startsWith('- name:')).length;
    try { await navigator.clipboard.writeText(txt); }
    catch (e) {
      const ta = document.createElement('textarea');
      ta.value = txt; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); document.body.removeChild(ta);
    }
    showToast('已复制 ' + name + ' 的节点配置（' + cnt + ' 个节点）到剪贴板', false);
  } catch (e) { showToastErr('导出失败：' + e); }
}
async function exportUserLink(name){
  try {
    const r = await fetch(APIBASE + 'user/export_link/' + encodeURIComponent(name), { method: 'POST' });
    if (!r.ok) { showToastErr('导出失败：' + (await r.text())); return; }
    const txt = await r.text();
    const cnt = (txt.match(/vless:\/\//g) || []).length + (txt.match(/hysteria2:\/\//g) || []).length;
    try { await navigator.clipboard.writeText(txt); }
    catch (e) {
      const ta = document.createElement('textarea');
      ta.value = txt; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); document.body.removeChild(ta);
    }
    showToast('已复制 ' + name + ' 的节点链接（' + cnt + ' 条）到剪贴板', false);
  } catch (e) { showToastErr('导出失败：' + e); }
}
function openAddNodeModal(name){
  $('addNodeForm').reset();
  $('addNodeForm').action = APIBASE + 'user/add_node/' + encodeURIComponent(name);
  $('addNodeTitle').textContent = '为 ' + name + ' 管理节点';
  const used = new Set();
  const tr = document.querySelector('#clients-panel tr[data-cid="' + CSS.escape(name) + '"]');
  const bound = $('an-bound-list');
  bound.innerHTML = '';
  const trIsAdmin = tr && tr.dataset.admin === '1';
  if (tr) {
    tr.querySelectorAll('.node-chip').forEach(ch => {
      const kind = ch.dataset.kind, key = ch.dataset.key;
      used.add(kind + ':' + key);
      const label = ch.textContent.replace('×', '').trim();
      const item = document.createElement('div');
      item.className = 'an-bound-item';
      const lbl = document.createElement('span');
      lbl.className = 'lbl';
      const tag = document.createElement('span');
      tag.className = 'tag-' + (kind === 'hy2' ? 'hy2' : 'vless');
      tag.textContent = kind === 'hy2' ? 'Hysteria2' : 'VLESS-REALITY';
      const txt = document.createElement('span');
      txt.textContent = label;
      lbl.appendChild(tag); lbl.appendChild(txt);
      item.appendChild(lbl);
      const prot = trIsAdmin && ch.classList.contains('chip-protected');
      if (prot) {
        const badge = document.createElement('span');
        badge.className = 'tag-hy2';
        badge.textContent = '保留';
        item.appendChild(badge);
      } else {
        const btn = document.createElement('button');
        btn.type = 'button'; btn.className = 'unbind-btn';
        btn.textContent = '解绑';
        btn.onclick = () => {
          if (!confirm('把用户 ' + name + ' 从节点 ' + label + ' 解绑？')) return;
          btn.disabled = true; btn.textContent = '...';
          fetch(APIBASE + 'user/remove_node/' + encodeURIComponent(name) + '/' + kind + '/' + encodeURIComponent(key), { method: 'POST' })
            .then(() => location.reload())
            .catch(() => { btn.disabled = false; btn.textContent = '解绑'; showToastErr('解绑失败'); });
        };
        item.appendChild(btn);
      }
      bound.appendChild(item);
    });
  }
  if (!bound.children.length) { bound.innerHTML = '<div class="an-empty">该用户未绑定节点</div>'; }
  const list = $('an-node-list');
  list.innerHTML = '';
  NODES.forEach(n => {
    if (used.has('vless:' + n.port)) return;
    const lab = document.createElement('label');
    lab.className = 'node-check-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.name = 'nodes'; cb.value = 'vless:' + n.port; cb.checked = true;
    lab.appendChild(cb);
    lab.appendChild(document.createTextNode(n.seq_name + (n.protected ? '（保留）' : '')));
    list.appendChild(lab);
  });
  HY2.forEach(h => {
    if (used.has('hy2:' + h.id)) return;
    const lab = document.createElement('label');
    lab.className = 'node-check-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.name = 'nodes'; cb.value = 'hy2:' + h.id; cb.checked = true;
    lab.appendChild(cb);
    lab.appendChild(document.createTextNode(h.seq_name + (h.protected ? '（保留）' : '')));
    list.appendChild(lab);
  });
  if (!list.children.length) { list.innerHTML = '<div class="an-empty">没有可添加的节点</div>'; }
  $('addNodeModal').classList.add('open');
}
var _toastTimer = null;
var _toastEl = null;
function showToast(msg){
  if (!_toastEl) {
    _toastEl = document.createElement('div');
    _toastEl.id = 'async-toast';
    _toastEl.setAttribute('role','status');
    document.body.appendChild(_toastEl);
  }
  _toastEl.textContent = msg;
  _toastEl.classList.add('show');
  _toastEl.classList.remove('err');
  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(function(){ if (_toastEl) _toastEl.classList.remove('show'); }, 2000);
}
function showToastErr(msg){
  showToast(msg, false);
  if (_toastEl) _toastEl.classList.add('err');
}
function updatePanel(d){
  if (d && d.userPatch) {
    const panel = $('clients-panel');
    const template = document.createElement('template');
    template.innerHTML = d.userPatch.trim();
    const section = template.content.firstElementChild;
    const oldRow = [...panel.querySelectorAll('tr[data-cid]')].find(r => r.dataset.cid === d.name);
    const row = section.querySelector('tr[data-cid]');
    const table = panel.querySelector('table');
    if (!table || !d.count) panel.replaceWith(section);
    else if (row && oldRow) oldRow.replaceWith(row);
    else if (row) table.tBodies[0].append(row);
    else if (oldRow) oldRow.remove();
    $('clients-panel').querySelector('.count').textContent = d.count;
    if (d.hy2Waiting) {
      const waiting = new Set(d.hy2Waiting);
      document.querySelectorAll('#hy2-panel tr[data-hy2-id]:not(.paused)').forEach(row => {
        const tag = row.querySelector('.row-state .tag');
        const empty = waiting.has(row.dataset.hy2Id);
        tag.textContent = empty ? '待绑定用户' : '运行中';
        tag.className = empty ? 'tag status-pause' : 'tag status-run';
      });
    }
    enhanceLists();
    refreshOverview();
    return;
  }
  if (!d || !d.html) return;
  const tmp = document.createElement('div');
  tmp.innerHTML = d.html;
  var src = tmp.querySelector('.wrap');
  var wrap = document.querySelector('.wrap');
  if (wrap && src) {
    wrap.innerHTML = src.innerHTML;
  }
  if (d.nodes) NODES = d.nodes;
  if (d.hy2) HY2 = d.hy2;
  renderSection();
}
function closeOpenModal(){
  var m = document.querySelector('.modal-backdrop.open');
  if (m) m.classList.remove('open');
}
async function asyncPost(form){
  if (form.classList.contains('busy')) return;
  form.classList.add('busy');
  try {
    const body = new FormData(form);
    if (form.id === 'billingForm') {
      // Send an explicit off value, distinct from older interval-only forms.
      body.set('show_tenant_totals', form.elements.show_tenant_totals.checked ? '1' : '0');
    }
    if (/\/user\/(?:add$|delete\/|toggle\/)/.test(new URL(form.action).pathname)) {
      const intent = JSON.stringify([form.action, [...body]]);
      if (form._intent !== intent) {
        form._intent = intent;
        form._requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
      }
      body.set('_request_id', form._requestId);
    }
    const response = await fetch(form.action, {
      method: 'POST', credentials: 'same-origin', headers: adminHeaders, body
    });
    const data = await response.json();
    if (!response.ok) { showToastErr(data.msg || ('HTTP ' + response.status)); return; }
    closeOpenModal();
    updatePanel(data);
    delete form._intent;
    if (data.warning) {
      const note = document.createElement('div');
      note.className = 'flash-msg err'; note.setAttribute('role', 'alert');
      const current = document.querySelector('.wrap > .panel:not([hidden])');
      note.textContent = data.warning;
      if (current) current.prepend(note);
    }
    if (data.warning && !form.classList.contains('admin-add-form')) showToastErr(data.warning);
    else if (data.ok) showToast(data.msg || '操作成功');
    else showToastErr(data.msg || '操作失败');
  } catch (error) {
    showToastErr('未能确认操作结果，请刷新页面核对状态。');
  } finally {
    form.classList.remove('busy');
  }
}
document.addEventListener('submit', function(e){
  var form = e.target;
  if (e.defaultPrevented || !form.classList.contains('async-form')) return;
  if (form.dataset.confirm && !confirm(form.dataset.confirm)) { e.preventDefault(); return; }
  e.preventDefault();
  asyncPost(form);
});
var FW = { ip: '', port: 0, off: false };
function fwEsc(s){
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
// 备注就地编辑：聚焦后浮出 ✓ / ×，Enter=保存，Esc=取消
document.addEventListener('mousedown', function(e){
  var b = e.target.closest && e.target.closest('.fw-cmt-ok, .fw-cmt-cancel');
  if (b) e.preventDefault();
});
document.addEventListener('focusin', function(e){
  var inp = e.target;
  if (!inp.classList || !inp.classList.contains('fw-cmt-input')) return;
  inp.dataset.orig = inp.value;
  inp.closest('.fw-cmt-wrap').classList.add('editing');
});
document.addEventListener('focusout', function(e){
  var inp = e.target;
  if (!inp.classList || !inp.classList.contains('fw-cmt-input')) return;
  setTimeout(function(){
    var wrap = inp.closest('.fw-cmt-wrap');
    if (!wrap || !wrap.classList.contains('editing')) return;
    if (wrap.contains(document.activeElement)) return;
    wrap.classList.remove('editing');
    inp.value = inp.dataset.orig || '';
  }, 130);
});
document.addEventListener('click', function(e){
  var ok = e.target.closest && e.target.closest('.fw-cmt-ok');
  var cancel = e.target.closest && e.target.closest('.fw-cmt-cancel');
  if (!ok && !cancel) return;
  var wrap = (ok || cancel).closest('.fw-cmt-wrap');
  if (!wrap) return;
  var inp = wrap.querySelector('.fw-cmt-input');
  if (!inp) return;
  if (cancel) {
    inp.value = inp.dataset.orig || '';
    wrap.classList.remove('editing');
    return;
  }
  var val = inp.value.trim(), orig = (inp.dataset.orig || '').trim();
  if (val === orig) { wrap.classList.remove('editing'); return; }
  var fd = new FormData();
  fd.append('num', inp.dataset.num);
  fd.append('comment', val);
  fd.append('identity', inp.dataset.identity);
  fetch(APIBASE + 'firewall/comment', { method: 'POST', headers: adminHeaders, credentials: 'same-origin', body: fd })
    .then(function(r){ return r.json(); })
    .then(function(d){
      if (d && d.ok) {
        showToast((d.msg || '备注已更新'), false);
        wrap.classList.remove('editing');
        loadFirewall();
      } else { showToastErr((d && d.msg) || '修改备注失败'); }
    })
    .catch(function(){ showToastErr('连接失败，请重试'); });
});
document.addEventListener('keydown', function(e){
  var inp = e.target;
  if (!inp.classList || !inp.classList.contains('fw-cmt-input')) return;
  if (e.key === 'Enter') {
    e.preventDefault();
    var w = inp.closest('.fw-cmt-wrap');
    if (w) { var b = w.querySelector('.fw-cmt-ok'); if (b) b.click(); }
  } else if (e.key === 'Escape') {
    e.preventDefault();
    var w2 = inp.closest('.fw-cmt-wrap');
    if (w2) { var b2 = w2.querySelector('.fw-cmt-cancel'); if (b2) b2.click(); }
  }
});
function renderRules(rules){
    var html = '';
    if (!rules.length) { html += '<div class="empty-state">暂无 ufw 规则</div>'; }
    else {
      html += '<table class="fw-table"><thead><tr>' +
        '<th style="width:52px;">#</th>' +
        '<th style="width:150px;">端口/协议</th>' +
        '<th style="width:92px;">动作</th>' +
        '<th style="width:330px;">来源</th>' +
        '<th style="width:190px;">备注</th>' +
        '<th style="width:76px;">操作</th>' +
        '</tr></thead><tbody>';
      rules.forEach(function(r){
        var mine = FW.ip && (r.from || '').replace(' (v6)', '') === FW.ip;
        var to = fwEsc(r.to), from = fwEsc(r.from);
        if (r.limit_shared) to += '<small class="limit-route">租户共享端口</small>';
        var editable = r.action === 'ALLOW' && r.direction === 'IN' && /^\d+(\/(tcp|udp))?$/.test(r.to);
        var cmt = r.comment || '';
        const parts = /^HL (.+) · ((?:管理员|租户):.+)$/.exec(cmt);
        const nodeLabel = parts ? '<span class="fw-node-label">' + fwEsc(parts[1]) + '<strong>' + fwEsc(parts[2]) + '</strong></span>' : '';
        var cmtCell = !editable
          ? nodeLabel || '<span class="fw-cmt-na">' + (cmt ? fwEsc(cmt) : '&mdash;') + '</span>'
          : '<span class="fw-cmt-wrap' + (parts ? ' has-node' : '') + '">' + nodeLabel +
              '<input type="text" class="fw-cmt-input" aria-label="编辑防火墙备注" data-identity="' + r.identity + '" data-num="' + r.num + '" maxlength="60" ' +
              'value="' + fwEsc(cmt) + '" data-orig="' + fwEsc(cmt) + '" placeholder="点击添加备注" autocomplete="off">' +
              '<span class="fw-cmt-acts">' +
                '<button type="button" class="fw-cmt-ok" title="保存备注">&#10003;</button>' +
                '<button type="button" class="fw-cmt-cancel" title="取消">&#215;</button>' +
              '</span>' +
            '</span>';
        html += '<tr><td>' + r.num + '</td><td class="mono">' + to + '</td><td>' + fwEsc(r.action + ' ' + r.direction) + '</td>' +
          '<td class="mono fw-src-cell" data-label="来源">' + from + (mine ? ' <span class="tag-hy2">当前IP</span>' : '') + '</td>' +
          '<td class="fw-cmt-cell" data-label="备注">' + cmtCell + '</td>' +
          '<td><button type="button" class="btn-sm-danger" onclick="fwDelete(' + r.num + ')">删除</button></td></tr>';
      });
      html += '</tbody></table>';
    }
    $('fw-body').innerHTML = html;
}
function fwPost(path, body, okMsg){
  fetch(APIBASE + path, { method: 'POST', headers: adminHeaders, credentials: 'same-origin', body: body })
    .then(function(r){ return r.json(); })
    .then(function(d){
      if (d && d.ok) { showToast(okMsg, false); loadFirewall(); }
      else { showToastErr((d && d.msg) || '操作失败'); }
    })
    .catch(function(){ showToastErr('连接失败，请重试'); });
}
function fwDelete(n){
  const rule = FW.rules.find(r => r.num === n);
  if (!rule) return loadFirewall();
  const warning = rule.limit_shared && ['ALLOW','LIMIT'].includes(rule.action) ?
    `这是租户共享端口 ${rule.limit_shared} 的放行规则，删除后可能导致所有租户无法登录。请先确认有其他放行策略。` : '此操作只删除该条规则。';
  if (!confirm(`确定删除 UFW 规则 #${n}？\n${rule.action} ${rule.direction} · ${rule.from} → ${rule.to}\n${warning}`)) return;
  const fd = new FormData();
  fd.append('num', n);
  fd.append('identity', rule.identity);
  if (rule.limit_shared) fd.append('confirm_limit',rule.limit_shared);
  fwPost('firewall/delete', fd, '规则已删除');
}
if (typeof INIT_FLASH !== 'undefined' && INIT_FLASH) {
  if (INIT_FLASH.t === 'err') { showToastErr(INIT_FLASH.m); } else { showToast(INIT_FLASH.m, false); }
}

$('hy2PassForm').onsubmit = function(){ return true; };
$('addUserForm').onsubmit = function(){
  if (!$('au-name').value.trim()) return false;
  const nodes = Array.from(this.querySelectorAll('input[name="nodes"]:checked'));
  if (!nodes.length) { showToastErr('请至少选择一个节点'); return false; }
  this.action = APIBASE + 'user/add';
  return true;
};
$('addNodeForm').onsubmit = function(){
  const nodes = Array.from(this.querySelectorAll('input[name="nodes"]:checked'));
  if (!nodes.length) { showToastErr('请至少选择一个节点'); return false; }
  return true;
};
function fmtB(n){
  n = Number(n) || 0;
  const u = ['B','KB','MB','GB','TB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
}
function $(id){ return document.getElementById(id); }
function setT(id, txt){ const el = $(id); if (el && txt != null) el.textContent = txt; }
async function restartXray(){
  if (!confirm('确定重启 Xray？将短暂影响 VLESS-REALITY 节点。')) return;
  await doRestart('restart_xray', 'Xray');
}
async function restartHy2(){
  if (!confirm('确定重启 hysteria2 进程？')) return;
  await doRestart('restart_hy2', 'hysteria2');
}
async function doRestart(ep, label){
  const box = $('restart-msg');
  try {
    const r = await fetch(APIBASE + ep, { method: 'POST' });
    if (!r.ok) {
      if (box) { box.style.display = ''; box.className = 'flash-msg err'; box.textContent = '重启请求失败（状态 ' + r.status + '），请刷新页面后重试'; }
      return;
    }
    let d = {};
    const txt = await r.text();
    try { d = JSON.parse(txt); } catch (e) {}
    if (box) { box.style.display = ''; box.className = 'flash-msg ' + (d.ok ? 'ok' : 'err'); box.textContent = d.ok ? ('已重启 ' + label + '，几秒后自动恢复') : ('重启失败：' + ((d && (d.err || d.error)) || '未知错误')); }
  } catch (e) {
    if (box) { box.style.display = ''; box.className = 'flash-msg err'; box.textContent = '连接中断：重启已触发，请稍后刷新确认状态'; }
  }
}
function openSubscription(button) {
  const name = button.closest('tr').dataset.cid;
  subscriptionDialog(button, name, fields => adminRequest('user/subscription', {name,...fields}), showToastErr);
}
setInterval(() => { if (!document.hidden && (!$('sys-status').hidden || !$('billing-panel').hidden)) pollStatus(); }, 5000);
</script>
<script>""" + ADMIN_JS + r"""</script>
<script>""" + APPS_JS + r"""</script>
<script>""" + TOOLS_JS + r"""</script>
<script>""" + SUBSCRIPTION_JS + r"""</script>
<script>""" + LISTS_JS + r"""</script>
<script>""" + OVERVIEW_JS + r"""</script>
<script>""" + SIDEBAR_JS + r"""</script>

</body></html>
"""

def login_required(f):
    @functools.wraps(f)
    def wrapper(*a, **kw):
        if not session.get("logged_in"):
            return redirect(url_for("panel.login"))
        last = session.get("last_activity", 0)
        if time.time() - last > 3600 or not _current_login():
            _revoke_delegations()
            session.clear()
            return redirect(url_for("panel.login"))
        session["last_activity"] = time.time()
        return f(*a, **kw)
    return wrapper

def admin_api(f):
    """Host operations require a signed-in admin and same-origin fetch, never plain form posts."""
    @login_required
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        origin = request.host_url.rstrip('/')
        if (request.headers.get('X-HuiLang-Admin') != '1' or
                request.headers.get('Sec-Fetch-Site', 'same-origin') != 'same-origin' or
                request.headers.get('Origin', origin) != origin):
            return jsonify(ok=False, msg='请从主面板重新发起操作'), 403
        try:
            return f(*args, **kwargs)
        except (ValueError, RuntimeError) as exc:
            return jsonify(ok=False, msg=str(exc)), 400
        except (OSError, subprocess.SubprocessError, sqlite3.Error):
            app.logger.exception('Host operation failed')
            return jsonify(ok=False, msg='系统操作失败，请检查服务日志后重试'), 503
    return wrapper


def _admin_data(*, flags=(), allow_items=False):
    data = request.get_json(silent=True)
    if allow_items and isinstance(data, dict) and 'items' in data:
        items = data.pop('items')
        if data.get('kind') != 'disk_cleanup' or data.get('action') != 'add':
            raise ValueError('清理范围仅用于创建磁盘清理任务')
        disk_admin.validate_items(items)
    else:
        items = None
    if not isinstance(data, dict) or not all(
            type(v) is bool if k in flags else type(v) in (str, int) for k, v in data.items()):
        raise ValueError('无效的操作参数')
    if items is not None:
        data['items'] = items
    return data


@panel.route('/timezone/options', methods=['POST'])
@admin_api
def timezone_options():
    return jsonify(ok=True, **timezone_admin.options())


@panel.route('/timezone/preview', methods=['POST'])
@admin_api
def timezone_preview():
    return jsonify(ok=True, **timezone_admin.preview(_admin_data().get('zone')))


_calendar_lock = threading.Lock()


def _check_zone(expected):
    if expected is not None and expected != clock.zone_name():
        raise ValueError('服务器时区已变化，请刷新页面后重新确认时间')


@panel.route('/timezone/change', methods=['POST'])
@admin_api
def timezone_change():
    if not request.is_secure or session.get('logged_in') is not True:
        return jsonify(ok=False, msg='请通过 HTTPS 重新登录管理面板'), 403
    data = _admin_data(flags=('confirm',))

    def prepare():
        panel_tasks.refresh_timezone()
        disk_admin.anchor_history()

    def refresh():
        try:
            panel_tasks.refresh_timezone()
        except (RuntimeError, ValueError, OSError, sqlite3.Error):
            app.logger.exception('Timezone changed; scheduler refresh pending')
            raise RuntimeError('系统时区已修改，任务刷新未完成，请刷新后在计划任务中核对下次执行时间') from None

    with _calendar_lock, _tenant_lock():
        current = timezone_admin.change(data, prepare, refresh)
    app.logger.info('System timezone changed: %s -> %s', data['previous'], current['zone'])
    return jsonify(ok=True, current=current)


@panel.route('/update/check', methods=['POST'])
@admin_api
def update_check():
    data = _admin_data(flags=('refresh',))
    if data.keys() - {'refresh'}:
        raise ValueError('无效的检查参数')
    return jsonify(ok=True, **panel_update.check(data.get('refresh', False)))


@panel.route('/update/seen', methods=['POST'])
@admin_api
def update_seen():
    data = _admin_data()
    if data.keys() != {'version'}:
        raise ValueError('请指定查看的版本')
    panel_update.seen(data['version'])
    return jsonify(ok=True)


@panel.route('/update/start', methods=['POST'])
@admin_api
def update_start():
    data = _admin_data(flags=('confirm',))
    if data.keys() != {'version', 'revision', 'confirm'}:
        raise ValueError('请核对版本并确认更新')
    return jsonify(ok=True, **panel_update.start(**data))


@panel.route('/update/status', methods=['POST'])
@admin_api
def update_status():
    return jsonify(ok=True, **panel_update.status())


@panel.route('/disk/scan', methods=['POST'])
@admin_api
def disk_scan():
    return jsonify(ok=True, **disk_admin.scan())


@panel.route('/disk/policy', methods=['POST'])
@admin_api
def disk_policy():
    disk_admin.save_policy(request.get_json(silent=True))
    return jsonify(ok=True, msg='已保存面板清理策略')


@panel.route('/logs/policy', methods=['POST'])
@admin_api
def log_policy():
    data = _admin_data()
    if set(data) != {'retention_days'} or type(data['retention_days']) is not int:
        raise ValueError('请填写有效的日志保留天数')
    disk_admin.save_log_policy(data)
    return jsonify(ok=True, msg='日志保留时长已保存', **disk_admin.log_policy())


@panel.route('/disk/clean', methods=['POST'])
@admin_api
def disk_clean():
    result = disk_admin.run_manual(request.get_json(silent=True))
    return jsonify(ok=True, result=result, msg=result['message'])


@panel.route('/cert/status', methods=['POST'])
@admin_api
def certificate_status():
    return jsonify(ok=True, **cert_admin.status())


@panel.route('/tasks/list', methods=['POST'])
@admin_api
def tasks_list():
    with _calendar_lock:
        snapshot = panel_tasks.snapshot()
        snapshot['zone'] = clock.zone_name()
    snapshot['timer_active'] = subprocess.run(
        ['systemctl', 'is-active', '--quiet', 'huilang-tasks.timer'], timeout=4).returncode == 0
    snapshot['installed'] = bool(shutil.which('fail2ban-client'))
    return jsonify(ok=True, **snapshot)


@panel.route('/tasks/change', methods=['POST'])
@admin_api
def tasks_change():
    data = _admin_data(flags=('confirm_uninstall',), allow_items=True)
    action = data.pop('action', '')
    with _calendar_lock:
        _check_zone(data.pop('expected_zone', None))
        msg = panel_tasks.change(action, data)
    if action == 'run' or (action == 'add' and data.get('schedule') == 'now'):
        try:
            subprocess.run(['systemctl', 'start', '--no-block', 'huilang-tasks.service'],
                           timeout=5, check=True, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            msg = '已排队，未能立即启动服务。请检查调度器状态，勿重复提交。'
    return jsonify(ok=True, msg=msg)


@panel.route('/fail2ban/status', methods=['POST'])
@admin_api
def fail2ban_status():
    result = fail2ban_admin.status()
    result['locations'] = access_log.locations(
        ip for jail in result.get('jails', []) for ip in jail.get('banned', [])
    )
    result['ban_times'] = fail2ban_admin.ban_times(
        jail.get('name') for jail in result.get('jails', []) if jail.get('banned')
    )
    result['jobs'] = component_jobs.list_jobs(
        kinds=('install_fail2ban', 'uninstall_fail2ban'), limit=12)
    return jsonify(ok=True, **result)


@panel.route('/fail2ban/manage', methods=['POST'])
@admin_api
def fail2ban_manage():
    data = _admin_data()
    if any(not isinstance(value, str) for value in data.values()):
        raise ValueError('无效的操作参数')
    msg = fail2ban_admin.manage(data.get('action', ''), data.get('jail', ''),
                                data.get('ip', ''), request.remote_addr or '')
    return jsonify(ok=True, msg=msg)


@panel.route('/fail2ban/config', methods=['POST'])
@admin_api
def fail2ban_config():
    return jsonify(ok=True, **fail2ban_admin.read_config())


@panel.route('/fail2ban/config/save', methods=['POST'])
@admin_api
def fail2ban_config_save():
    if not request.content_length or request.content_length > 32768:
        raise ValueError('配置为空或过长')
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {'revision', 'defaults', 'sshd'}:
        raise ValueError('配置内容无效，请重新读取')
    return jsonify(ok=True, msg=fail2ban_admin.save_config(data))


@panel.route('/logs/access', methods=['POST'])
@admin_api
def access_logs():
    response = jsonify(ok=True, **access_log.query(_admin_data()))
    response.headers['Cache-Control'] = 'no-store'
    return response

_prev_status = {"t": None, "busy": 0, "total": 0}
_xray_ver_cache = {"t": 0, "v": None}
_xray_run_cache = {"t": 0, "v": None}
_service_cache = {"until": 0, "values": {}}
_service_lock = threading.Lock()
_speed_lock = threading.Lock()
_speed_cache = {'t': None, 'nic': None, 'netIO': None}
_nic_meter = nic_traffic.Meter('/opt/huilang/main/nic-traffic.json')
_speed_archive = speed_history.Archive('/opt/huilang/main/speed.sqlite3', '/opt/huilang/speed-settings.json')
_speed_history = _speed_archive.history('nic')

def _sys_uptime():
    try:
        with open("/proc/uptime") as f:
            return float(f.read().split()[0])
    except Exception:
        return 0.0

def _cpu_jiffies():
    try:
        with open("/proc/stat") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
        idle = parts[3] + parts[4] if len(parts) > 4 else 0
        return sum(parts), idle
    except Exception:
        return 0, 0

def _nic_bytes():
    out = {}
    try:
        with open("/proc/net/dev") as f:
            lines = f.read().splitlines()[2:]
        for line in lines:
            name, data = line.split(":", 1)
            name = name.strip()
            if name == "lo":
                continue
            v = data.split()
            out[name] = (int(v[0]), int(v[8]))
    except (OSError, ValueError, IndexError):
        # A partial interface list would produce a false drop or spike.
        return {}
    return out


def _nic_rates(previous, current, elapsed):
    # Validate individual interfaces before summing: an increase on one can
    # otherwise hide a counter reset on another. Missing data is not zero.
    if previous and current.keys() == previous.keys() and elapsed > 0:
        rx = tx = 0
        for name, (received, sent) in current.items():
            old_rx, old_tx = previous[name]
            if received < old_rx or sent < old_tx:
                break
            rx += received - old_rx
            tx += sent - old_tx
        else:
            return {'up': tx / elapsed, 'down': rx / elapsed}
    return {'up': None, 'down': None}


def _speed_sample(interval=1):
    """Single writer: sample the NICs independently of HTTP and billing."""
    nic = _nic_bytes()
    stamp = int(time.time())
    now = time.monotonic()
    with _speed_lock:
        last = _speed_cache['t']
        elapsed = now - last if last is not None else 0
        previous = _speed_cache['nic'] if .25 <= elapsed <= 2.5 * interval else None
        rates = _nic_rates(previous, nic, elapsed)
        _speed_cache.update(t=now, nic=nic, netIO=rates)
        _nic_meter.sample(nic, stamp)
        _speed_history.append(now, rates['up'], rates['down'])


def _speed_loop():
    while True:
        start = time.monotonic()
        interval = billing.settings()['sample_interval']
        try:
            _speed_sample(interval)
        except Exception:
            app.logger.warning('NIC speed sample unavailable')
        time.sleep(max(.1, interval - (time.monotonic() - start)))


def _network_snapshot(since=None, *, include_history=False, settings=None):
    interval = billing.settings()['sample_interval']
    with _speed_lock:
        now = time.monotonic()
        last = _speed_cache['t']
        age = now - last if last is not None else None
        fresh = age is not None and 0 <= age <= 2.5 * interval
        rates = _speed_cache['netIO'] if fresh else dict(up=None, down=None)
        if include_history:
            return dict(sample_ms=round(last * 1000) if last is not None else None,
                        age_ms=round(age * 1000) if age is not None else None, netIO=rates,
                        **_speed_history.payload(now, since))
        nic = _speed_cache['nic'] if fresh else None
        stamp = int(time.time())
        if settings is not None:
            _nic_meter.change(settings, nic, stamp)
        return dict(netIO=rates, **_nic_meter.snapshot(nic, stamp))


def _proc_count(path):
    try:
        with open(path) as f:
            return max(sum(1 for _ in f) - 1, 0)
    except Exception:
        return 0

def _xray_running():
    now = time.time()
    if _xray_run_cache["t"] and now - _xray_run_cache["t"] < 6:
        return _xray_run_cache["v"]
    try:
        r = subprocess.run(["systemctl", "is-active", XRAY_SERVICE_NAME],
                           capture_output=True, text=True, timeout=3)
        state = r.stdout.strip()
        running = state == 'active' if state in ('active', 'inactive', 'failed') else None
    except (OSError, subprocess.SubprocessError):
        running = None
    _xray_run_cache["t"] = now
    _xray_run_cache["v"] = running
    return running

def _xray_version():
    now = time.time()
    if _xray_ver_cache["t"] and now - _xray_ver_cache["t"] < 300:
        return _xray_ver_cache["v"]
    ver = None
    try:
        r = subprocess.run(["/usr/local/bin/xray", "version"],
                           capture_output=True, text=True, timeout=4)
        head = (r.stdout or r.stderr).splitlines()[0]
        m = re.search(r"(\d+\.\d+\.\d+)", head)
        ver = m.group(1) if m else head.strip()
    except Exception:
        pass
    _xray_ver_cache["t"] = now
    _xray_ver_cache["v"] = ver
    return ver

def _service_states():
    """Shared, bounded read-only probes; no service configuration or log data."""
    with _service_lock:
        if time.monotonic() < _service_cache['until']:
            return _service_cache['values']
        states = dict(hy2='unknown', fail2ban='unknown', ufw='unknown')
        options = dict(capture_output=True, text=True, errors='replace', timeout=2,
                       env=dict(os.environ, LC_ALL='C', SYSTEMD_COLORS='0'))
        try:
            result = subprocess.run(['systemctl', 'list-units', '--all', '--plain', '--no-legend',
                                     '--no-pager', '--full', 'huilang-hysteria@*.service',
                                     'fail2ban.service'], **options)
            if result.returncode == 0:
                units = {'hy2': set(), 'fail2ban': set()}
                for line in result.stdout.splitlines():
                    fields = line.split()
                    if len(fields) < 3:
                        continue
                    if fields[0] == 'fail2ban.service':
                        units['fail2ban'].add(fields[2])
                    elif fields[0].startswith('huilang-hysteria@') and fields[0].endswith('.service'):
                        units['hy2'].add(fields[2])
                for key, binary in [('hy2', '/usr/local/bin/hysteria'), ('fail2ban', 'fail2ban-client')]:
                    # Stopped, unused instances are normal. A failed unit takes priority.
                    if 'failed' in units[key]:
                        states[key] = 'failed'
                    elif 'active' in units[key]:
                        states[key] = 'active'
                    elif not units[key] or units[key] == {'inactive'}:
                        states[key] = 'inactive' if shutil.which(binary) else 'missing'
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            result = subprocess.run(['ufw', 'status'], **options)
            if result.returncode == 0:
                match = re.match(r'^Status: (active|inactive)\s*$', result.stdout, re.MULTILINE)
                if match:
                    states['ufw'] = match.group(1)
        except FileNotFoundError:
            states['ufw'] = 'missing'
        except (OSError, subprocess.SubprocessError):
            pass
        _service_cache.update(until=time.monotonic() + 10, values=states)
        return states


def gather_status():
    """只读采样：服务器资源、连接、速率、双口径总流量及服务状态。"""
    st = {
        "cpu": None,
        "cpuNum": os.cpu_count() or 1,
        "mem": {"used": 0, "total": 0},
        "swap": {"used": 0, "total": 0},
        "disk": {"used": 0, "total": 0},
        "loads": [0.0, 0.0, 0.0],
        "uptime": 0.0,
        "tcpCount": 0,
        "udpCount": 0,
        "totTraffic": {"up": 0, "down": 0},
        "xray": {"running": _xray_running(), "version": _xray_version()},
        "services": _service_states(),
    }

    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                mem[k.strip()] = int(v.strip().split()[0])
        mt = mem.get("MemTotal", 0)
        ma = mem.get("MemAvailable", mt)
        st["mem"] = {"used": max(mt - ma, 0) * 1024, "total": mt * 1024}
        sw_t = mem.get("SwapTotal", 0)
        sw_f = mem.get("SwapFree", sw_t)
        st["swap"] = {"used": max(sw_t - sw_f, 0) * 1024, "total": sw_t * 1024}
    except Exception:
        pass

    volumes = disk_admin.volumes()
    if volumes and '/' in volumes[0]['paths'] and volumes[0]['total']:
        st['disk'] = {k: volumes[0][k] for k in ('used', 'total', 'percent')}
    st['disk_warning'] = '；'.join(v['warning'] for v in volumes if v['warning'])

    try:
        with open("/proc/loadavg") as f:
            st["loads"] = [float(x) for x in f.read().split()[:3]]
    except Exception:
        pass
    st["uptime"] = _sys_uptime()
    st["tcpCount"] = _proc_count("/proc/net/tcp") + _proc_count("/proc/net/tcp6")
    st["udpCount"] = _proc_count("/proc/net/udp") + _proc_count("/proc/net/udp6")

    now = time.monotonic()
    total, idle = _cpu_jiffies()
    busy = total - idle
    if _prev_status["t"] is not None:
        dt = now - _prev_status["t"]
        if dt > 0.001 and total >= _prev_status["total"] and total > _prev_status["total"]:
            db = busy - _prev_status["busy"]
            dtotal = total - _prev_status["total"]
            if dtotal > 0:
                st["cpu"] = max(0.0, min(100.0, db / dtotal * 100.0))

    st.update(_network_snapshot())
    _prev_status.update(t=now, busy=busy, total=total)

    tot = traffic_store.read_totals()
    st["totTraffic"]["up"] = sum(v.get("up", 0) for v in tot.values())
    st["totTraffic"]["down"] = sum(v.get("down", 0) for v in tot.values())
    return st

def human_bytes(n):
    for unit in ["B","KB","MB","GB","TB"]:
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"

def _traffic_view(row, *, include_bytes=False):
    up, down = row.get('up', 0), row.get('down', 0)
    result = dict(up=human_bytes(up), down=human_bytes(down), total=human_bytes(up + down))
    if include_bytes:
        result['total_bytes'] = up + down
    return result


def _usage_of(traffic, name):
    """用户的用量 = vless 计数(name) + hy2 计数(name_hy2)。
    用户可能只有 vless、只有 hy2、或两者都有，有什么就算什么。"""
    name = traffic_store.user_key(name)
    a = traffic.get(name) or {}
    b = traffic.get(name + "_hy2") or {}
    return {"up": int(a.get("up", 0)) + int(b.get("up", 0)),
            "down": int(a.get("down", 0)) + int(b.get("down", 0))}


_USER_QUOTA_FIELDS = (
    "quota_bytes", "expires_at", "quota_next", "quota_day", "quota_zone",
    "quota_time", "quota_resets", "quota_bridge", "expiry_calendar", "meter_epoch",
)


def _user_quota_record(u, traffic=None):
    traffic = traffic if traffic is not None else traffic_store.read_totals()
    usage = _usage_of(traffic if isinstance(traffic, dict) else {}, u.get("name"))
    try:
        quota_bytes = max(0, int(u.get("quota_bytes") or 0))
    except (TypeError, ValueError):
        quota_bytes = 0
    try:
        expires_at = max(0, int(u.get("expires_at") or 0))
    except (TypeError, ValueError):
        expires_at = 0
    rec = {key: u[key] for key in _USER_QUOTA_FIELDS if key in u}
    rec.update(
        quota_bytes=quota_bytes, expires_at=expires_at,
        used_up=int(usage.get("up", 0)), used_down=int(usage.get("down", 0)),
        enabled=not bool(u.get("disabled")),
    )
    return rec


def _user_quota_view(u, traffic=None):
    return billing.admin_usage(_user_quota_record(u, traffic), human_bytes)


def _merge_user_quota_fields(u, rec):
    changed = False
    for key in _USER_QUOTA_FIELDS:
        if key in rec:
            if u.get(key) != rec[key]:
                u[key] = rec[key]
                changed = True
        elif key in u:
            del u[key]
            changed = True
    return changed


def _clear_user_traffic(name):
    key = traffic_store.user_key(name)
    traffic_store.reset_entry(key)
    traffic_store.reset_entry(key + "_hy2")


def _user_quota_blocked(u, traffic=None, now=None):
    rec = _user_quota_record(u, traffic)
    if now is not None:
        try:
            billing.apply_due(rec, now=now)
        except (ValueError, TypeError, OverflowError):
            pass
    return bool(billing.expired(rec) or billing.exhausted(rec))


def load_disabled():
    if not os.path.exists(DISABLED_PATH):
        return []
    try:
        with open(DISABLED_PATH) as f:
            return json.load(f)
    except Exception:
        return []


def load_users():
    if not os.path.exists(USERS_PATH):
        return None
    try:
        with open(USERS_PATH) as f:
            data = json.load(f)
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("users"), list):
        return None
    return data

def save_users(data):
    _c, _o = _xray_json_opts()
    atomic_write_json(USERS_PATH, data, chmod=_c, chown=_o)

def migrate_users():
    """首次运行：从现有 xray config + disabled_clients + hy2_nodes 构建 users.json。
    合并规则：hy2 用户名去掉 _hy2/-hy2 后缀后若等于某 vless email，则并入该用户
    （该用户同时拿到两个协议的绑定），否则 hy2 用户独立成行。"""
    with open(CONFIG_PATH) as f:
        cfg = json.load(f)
    real_nodes = real_node_inbounds(cfg.get("inbounds", []))
    users = {}
    order = []
    for _, ib in real_node_inbounds(cfg.get("inbounds", [])):
        port = ib.get("port")
        for c in ib.get("settings", {}).get("clients", []):
            cid = c.get("id")
            email = c.get("email") or cid
            rec = users.get(email)
            if rec is None:
                rec = {"name": email, "uuid": cid,
                       "flow": c.get("flow") or DEFAULT_FLOW,
                       "password": "", "hy2_name": "", "disabled": False,
                       "bindings": [{"proto": "vless", "node": port}]}
                users[email] = rec
                order.append(email)
                continue
            if not any(b["proto"] == "vless" and b["node"] == port for b in rec["bindings"]):
                rec["bindings"].append({"proto": "vless", "node": port})
    for c in load_disabled():
        cid = c.get("id")
        email = c.get("email") or cid
        rec = users.get(email)
        vless_ports = [{"proto": "vless", "node": ib.get("port")}
                       for _, ib in real_nodes if ib.get("port") is not None]
        if rec is None:
            rec = {"name": email, "uuid": cid,
                   "flow": c.get("flow") or DEFAULT_FLOW,
                   "password": "", "hy2_name": "", "disabled": True,
                   "bindings": [dict(b) for b in vless_ports]}
            users[email] = rec
            order.append(email)
        else:
            rec["disabled"] = True
    for h in load_hy2_nodes():
        hid = h.get("id")
        for u in h.get("users", []):
            uname = u.get("name")
            passwd = u.get("password", "")
            rec = users.get(uname)
            if rec is None:
                base = re.sub(r"[-_]hy2$", "", uname, flags=re.I)
                rec = users.get(base)
            if rec is None:
                rec = {"name": uname, "uuid": str(uuid.uuid4()),
                       "flow": DEFAULT_FLOW, "password": "", "hy2_name": uname,
                       "disabled": False, "bindings": []}
                users[uname] = rec
                order.append(uname)
            if not rec.get("password") and passwd:
                rec["password"] = passwd
            if not rec.get("hy2_name") and uname != rec.get("name"):
                rec["hy2_name"] = uname
            if not any(b["proto"] == "hy2" and b["node"] == hid for b in rec["bindings"]):
                rec["bindings"].append({"proto": "hy2", "node": hid})
    data = {"users": [users[n] for n in order]}
    save_users(data)
    return data

def get_users():
    data = load_users()
    if data is None:
        data = migrate_users()
    return data

def user_flow_raw(user, inbound):
    flow = user.get("flow") or DEFAULT_FLOW
    sec = (inbound.get("streamSettings") or {}).get("security")
    if sec and sec != "reality":
        flow = ""
    return flow

def rebuild_xray_from_users(cfg, users):
    """按 users.json 重建每个 vless 入站的 clients 列表（来源 truth=users）。"""
    changed = False
    for _, ib in real_node_inbounds(cfg.get("inbounds", [])):
        port = ib.get("port")
        clients = []
        for u in users:
            if u.get("disabled") or u.get("quota_blocked"):
                continue
            if not any(b["proto"] == "vless" and str(b["node"]) == str(port) for b in u.get("bindings", [])):
                continue
            clients.append({"id": u.get("uuid"), "email": u.get("name"),
                            "flow": user_flow_raw(u, ib)})
        settings = ib.setdefault("settings", {})
        if settings.get("clients") != clients:
            settings["clients"] = clients
            changed = True
    return changed

def rebuild_hy2_users(nodes, users):
    """重建每个 hy2 节点的 users 列表（来源 truth=users）。返回（内容）变化的节点。"""
    touched = []
    for h in nodes:
        hid = h.get("id")
        new_users = []
        for u in users:
            if u.get("disabled") or u.get("quota_blocked"):
                continue
            if not any(b["proto"] == "hy2" and str(b["node"]) == str(hid) for b in u.get("bindings", [])):
                continue
            hname = u.get("hy2_name") or u.get("name")
            new_users.append({"name": hname, "password": u.get("password") or ""})
        old_users = [{"name": x.get("name"), "password": x.get("password")} for x in h.get("users", [])]
        if old_users != new_users:
            h["users"] = new_users
            touched.append(h)
    return touched

def _node_keys_from_form():
    """解析表单 nodes（value='vless:443' 或 'hy2:hy2-443'），去重。
    vless 的 node 归一化为 int 端口，hy2 保留字符串 id。"""
    out = []
    seen = set()
    active = {('vless', int(ib['port'])) for ib in json.loads(Path(CONFIG_PATH).read_text()).get('inbounds', [])
              if ib.get('protocol') == 'vless'}
    active.update(('hy2', h['id']) for h in load_hy2_nodes())
    for v in request.form.getlist("nodes"):
        if ":" not in v:
            continue
        p, k = v.split(":", 1)
        if p == "vless" and k.isdigit():
            k = int(k)
        key = (p, k)
        if key not in active:
            raise RuntimeError('所选节点不可用，请刷新后重新选择')
        if key not in seen:
            seen.add(key)
            out.append({"proto": p, "node": k})
    return out

def apply_xray_user_delta(cfg, previous):
    """Persist VLESS users, update live handlers and verify their resulting membership."""
    import tempfile
    c, o = _xray_json_opts()
    atomic_write_json(CONFIG_PATH, cfg, chmod=c, chown=o)
    server = "--server=127.0.0.1:10085"
    try:
        for _, ib in real_node_inbounds(cfg.get("inbounds", [])):
            old = previous[ib["port"]]
            new = {u["email"]: u for u in ib["settings"]["clients"]}
            if old == new:
                continue
            tag = ib["tag"]
            removed = [email for email in old if new.get(email) != old[email]]
            added = [u for email, u in new.items() if old.get(email) != u]
            if removed:
                subprocess.run([XRAY_BIN, "api", "rmu", server, "-tag="+tag, "--", *removed],
                               check=True, timeout=5, capture_output=True)
            if added:
                with tempfile.NamedTemporaryFile(mode="w") as f:
                    json.dump({"inbounds":[{"tag":tag, "port":ib["port"], "protocol":"vless",
                                            "settings":{"decryption":"none", "clients":added}}]}, f)
                    f.flush()
                    subprocess.run([XRAY_BIN, "api", "adu", server, f.name],
                                   check=True, timeout=5, capture_output=True)
            result = subprocess.run([XRAY_BIN, "api", "inbounduser", server, "-tag="+tag],
                                    check=True, timeout=5, capture_output=True)
            if {u["email"] for u in json.loads(result.stdout).get("users", [])} != set(new):
                raise ValueError("user list differs")
        return True, None
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        print("HuiLang: VLESS live update failed verification; loading saved config", flush=True)
        return _xray_restart_sync()


def _apply_user_change(users):
    """把 users 同步到 xray + hy2 配置。返回 (ok, err) 含两边的错误信息。"""
    _settle_before_change()
    data = {"users": users}
    save_users(data)
    with open(CONFIG_PATH) as f:
        cfg = json.load(f)
    main_err = None
    previous = {ib["port"]: {u["email"]: u for u in ib["settings"].get("clients", [])}
                for _, ib in real_node_inbounds(cfg.get("inbounds", []))}
    if rebuild_xray_from_users(cfg, users):
        ok, err = apply_xray_user_delta(cfg, previous)
        if not ok:
            main_err = "xray 重启失败：%s" % err
    nodes = load_hy2_nodes()
    touched = rebuild_hy2_users(nodes, users)
    if touched:
        save_hy2_nodes(nodes)
    for h in touched:
        ok2, err2 = apply_hy2_node(h)
        if not ok2:
            if main_err is None:
                main_err = "Hysteria2 节点 %s 服务重启失败：%s" % (h.get("name") or h.get("id"), err2)
            else:
                main_err += "；%s 服务重启失败：%s" % (h.get("name") or h.get("id"), err2)
    if touched:
        warning = _ufw_reconcile()
        try:
            g.node_warning = warning
        except RuntimeError:
            pass
    return main_err is None, main_err

def _prune_user_bindings(users, proto, node):
    changed = False
    for u in users:
        bs = u.get("bindings", [])
        new_bs = [b for b in bs if not (b.get("proto") == proto and str(b.get("node")) == str(node))]
        if len(new_bs) != len(bs):
            u["bindings"] = new_bs
            subscriptions.prune(u)
            changed = True
    return changed

def load_hy2_nodes():
    """v3 格式节点清单（面板可管）。容忍旧格式（无 stats/users 的纯展示条目）：
    每个旧条目视为一个节点，自动补 stats 只读展示，不可 apply。
    新格式字段：id/name/port/protocol/network/sni/dest/auth/enabled/cert/key/masquerade/stats{listen,secret}/users[{name,password}]"""
    if not os.path.exists(HY2_NODES_PATH):
        return []
    try:
        with open(HY2_NODES_PATH) as f:
            data = json.load(f)
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    out = []
    for i, raw in enumerate(data):
        if not isinstance(raw, dict):
            continue
        node = dict(raw)
        node.setdefault("id", "hy2-%d" % (i + 1))
        node.setdefault("name", node.get("name") or "")
        node.setdefault("port", node.get("port", 0))
        node.setdefault("protocol", node.get("protocol", "Hysteria2"))
        node.setdefault("network", node.get("network", "UDP"))
        node.setdefault("sni", node.get("sni", "-"))
        node.setdefault("dest", node.get("dest", "-"))
        node.setdefault("auth", node.get("auth", "-"))
        node.setdefault("enabled", True)
        node.setdefault("cert", node.get("cert") or TLS_CERT_FILE)
        node.setdefault("key", node.get("key") or TLS_KEY_FILE)
        node.setdefault("masquerade", node.get("masquerade", node.get("dest", "https://" + _rand_site())))
        stats = node.get("stats") or {}
        if not stats.get("listen"):
            try:
                stats_port = int(node.get("stats_port") or 10000)
                stats = {"listen": "%s:%d" % (HY2_STATS_HOST, stats_port),
                         "secret": node.get("stats_secret") or secrets.token_hex(16)}
            except Exception:
                stats = {"listen": "%s:9999" % HY2_STATS_HOST, "secret": secrets.token_hex(16)}
        node["stats"] = stats
        users = node.get("users")
        if not isinstance(users, list):
            users = [{"name": node.get("traffic_email") or "hy2-user", "password": node.get("auth_password") or ""}]
        node["users"] = [u for u in users if isinstance(u, dict)]
        out.append(node)
    return out

def save_hy2_nodes(nodes):
    _c, _o = _xray_json_opts()
    atomic_write_json(HY2_NODES_PATH, nodes, chmod=_c, chown=_o)

def load_disabled_inbounds():
    if not os.path.exists(DISABLED_INBOUNDS_PATH):
        return []
    try:
        with open(DISABLED_INBOUNDS_PATH) as f:
            data = json.load(f)
    except Exception:
        return []
    return data if isinstance(data, list) else []

def save_disabled_inbounds(items):
    _c, _o = _xray_json_opts()
    atomic_write_json(DISABLED_INBOUNDS_PATH, items, chmod=_c, chown=_o)

def _yaml_quote(s):
    return json.dumps(str(s), ensure_ascii=False)

def find_xray():
    for p in ("/usr/local/bin/xray", "/usr/bin/xray"):
        if os.path.exists(p):
            return p
    return "xray"

XRAY_BIN = find_xray()

def _public_key_output(text):
    return re.search(r'^[ \t]*(?:Password(?: *\(PublicKey\))?|Public *Key):[ \t]*(\S+)', text, re.I | re.M)


def gen_reality_keys():
    r = subprocess.run([XRAY_BIN, "x25519"], capture_output=True, text=True, timeout=5)
    out = r.stdout or ""
    m1 = re.search(r'^[ \t]*Private *Key:[ \t]*(\S+)', out, re.I | re.M)
    m2 = _public_key_output(out)
    if r.returncode != 0 or not m1 or not m2:
        raise RuntimeError('生成 REALITY 密钥失败，请检查 Xray 安装和版本')
    return m1.group(1), m2.group(1)

def _reality_public_key(private_key):
    """由 REALITY 私钥派生公钥（xray x25519 -i）。失败返回空串。"""
    if not private_key:
        return ""
    try:
        r = subprocess.run([XRAY_BIN, "x25519", "-i", private_key],
                           capture_output=True, text=True, timeout=5)
        out = r.stdout or ""
        m = _public_key_output(out)
        if r.returncode == 0 and m:
            return m.group(1)
    except Exception:
        pass
    return ""

def render_hy2_yaml(node):
    """手写 YAML（不依赖 pyyaml）。auth 统一 userpass，可多用户。

    只输出 name/password 都非空的用户：hysteria 对空的 userpass 条目（甚至整个
    userpass 为空）会直接 FATAL 退出（invalid config: auth.userpass），并被
    systemd 无限重启。调用方需保证 users 非空（见 apply_hy2_node）。"""
    lines = ["listen: :%d" % int(node["port"]), ""]
    lines.append("tls:")
    lines.append("  cert: %s" % node["cert"])
    lines.append("  key: %s" % node["key"])
    lines.append("")
    lines.append("auth:")
    lines.append("  type: userpass")
    lines.append("  userpass:")
    usable = []
    for u in node.get("users", []):
        name = (u.get("name") or "").strip()
        password = u.get("password") or ""
        if name and password:
            usable.append((name, password))
    if not usable:
        # hysteria refuses to start on an empty userpass and systemd (Restart=on-failure,
        # StartLimitIntervalSec=0) would then restart it forever. Keep the file valid
        # with a credential nobody holds; apply_hy2_node() leaves the service stopped
        # while no real user is bound.
        usable = [("_unused", secrets.token_hex(24))]
    for name, password in usable:
        lines.append("    %s: %s" % (_yaml_quote(name), _yaml_quote(password)))
    lines.append("")
    lines.append("masquerade:")
    lines.append("  type: proxy")
    lines.append("  proxy:")
    lines.append("    url: %s" % _yaml_quote(node.get("masquerade", "https://" + _rand_site())))
    lines.append("    rewriteHost: true")
    lines.append("")
    lines.append("trafficStats:")
    lines.append("  listen: %s" % node["stats"]["listen"])
    lines.append("  secret: %s" % _yaml_quote(node["stats"]["secret"]))
    return "\n".join(lines) + "\n"

def write_hy2_unit_if_missing():
    if os.path.exists(HY2_UNIT_PATH):
        return
    unit = """[Unit]
Description=Hysteria2 Server Node (%i)
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria server --config /etc/hysteria/conf.d/%i.yaml
User=hysteria
Group=hysteria
Environment=HYSTERIA_LOG_LEVEL=info
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""
    tmp = HY2_UNIT_PATH + ".tmp"
    with open(tmp, "w") as f:
        f.write(unit)
    os.replace(tmp, HY2_UNIT_PATH)
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)

def apply_hy2_node(node):
    """按节点状态写 conf.d/<id>.yaml 并启动/停止对应 huilang-hysteria@<id>.service。
    返回 (ok, err)。

    没有任何可用用户时 hysteria 无法启动（auth.userpass 为空会 FATAL 并被
    systemd 无限重启），所以这种节点保持停止状态，等有用户绑定后再次调用本函数
    即可自动拉起。"""
    try:
        os.makedirs(HY2_CONF_DIR, exist_ok=True)
        write_hy2_unit_if_missing()
        unit = HY2_UNIT_NAME.format(id=node["id"])
        conf = os.path.join(HY2_CONF_DIR, node["id"] + ".yaml")
        usable = [u for u in (node.get("users") or [])
                  if (u.get("name") or "").strip() and u.get("password")]
        if node.get("enabled") and not usable:
            # Nothing to authenticate: write a valid config anyway (so a later
            # `systemctl start` cannot crash-loop) but keep the unit stopped.
            with open(conf, "w") as f:
                f.write(render_hy2_yaml(node))
            os.chmod(conf, 0o644)
            subprocess.run(["systemctl", "disable", "--now", unit],
                           capture_output=True, timeout=20)
            return True, None
        if node.get("enabled"):
            with open(conf, "w") as f:
                f.write(render_hy2_yaml(node))
            os.chmod(conf, 0o644)
            subprocess.run(["systemctl", "enable", unit],
                           capture_output=True, timeout=15)
            r = subprocess.run(["systemctl", "restart", unit],
                               capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                return False, r.stderr.strip()
        else:
            subprocess.run(["systemctl", "disable", "--now", unit],
                           capture_output=True, text=True, timeout=20)
            if os.path.exists(conf):
                os.remove(conf)
        return True, None
    except Exception as e:
        return False, str(e)

def check_xray_port_conflict(cfg, port, exclude_port=None):
    for ib in cfg.get("inbounds", []):
        if ib.get("protocol", "").lower() in EXCLUDED_PROTOCOLS:
            continue
        if int(ib.get("port", 0)) == int(port) and int(port) != int(exclude_port or -1):
            return ib.get("port")
    return None

def check_hy2_port_conflict(nodes, port, exclude_id=None):
    for n in nodes:
        if n.get("id") == exclude_id:
            continue
        if int(n.get("port", 0)) == int(port):
            return n.get("port")
    return None

UFW_TRACK_PATH = "/opt/huilang/main/ufw_ports.json"

def _ufw_desired():
    """Read authoritative lists strictly: a parse error must never mean delete all."""
    desired, units = {}, {}
    inbounds = json.loads(Path(CONFIG_PATH).read_text())['inbounds']
    hy2 = json.loads(Path(HY2_NODES_PATH).read_text())
    if not isinstance(hy2, list) or not isinstance(inbounds, list):
        raise ValueError('无法确认节点清单')
    for n in inbounds:
        if n.get('ui_creator') and n.get('protocol') == 'vless':
            node_firewall.add_node(desired, 'vless', n)
            units[int(n['port']), 'tcp'] = 'xray.service'
    for n in hy2:
        if (n.get('ui_creator') and n.get('enabled') and
                any((u.get('name') or '').strip() and u.get('password') for u in n.get('users') or [])):
            node_firewall.add_node(desired, 'hy2', n)
            units[int(n['port']), 'udp'] = HY2_UNIT_NAME.format(id=n['id'])
    ready = node_firewall.ready_ports(units)
    return {key: desired[key] for key in ready}, len(ready) < len(desired)


def _serialized_ufw(f):
    @functools.wraps(f)
    def locked(*args, **kwargs):
        with node_firewall.lock():
            return f(*args, **kwargs)
    return locked


def _ufw_reconcile():
    try:
        desired, pending = _ufw_desired()
        tenant_tracker = Path(LIMIT_DATA_DIR) / 'ufw_ports.json'
        paused = os.path.exists(LIMIT_PAUSED_FILE) and tenant_tracker.is_file()
        if not desired and not pending and not paused and not Path(UFW_TRACK_PATH).exists():
            return
        reserved = {22, 80, _panel_port(), int(_limit_panel_port() or 0)}
        reserved.update(int(t.get('panel_port') or 0) for t in _limit_load(strict=os.path.exists(LIMIT_TENANTS_PATH)))
        protected = {(p, 'tcp') for p in reserved}
        with node_firewall.lock():
            state, rules = _ufw_state()
            if state != 'active':
                return 'UFW 未安装或未启用，节点端口未同步。请到「安全 → 防火墙」检查并启用 UFW。'
            if paused:
                node_firewall.withdraw_paused(tenant_tracker, rules, protected)
            node_firewall.reconcile(UFW_TRACK_PATH, desired, node_firewall.change,
                                    actual=node_firewall.observed(rules), protected=protected)
        if pending:
            return '部分节点尚未确认监听，未放行相应端口，稍后自动重试。'
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        app.logger.exception('UFW reconciliation failed')
        return '节点 UFW 未完全同步，请到「安全 → 防火墙」核对：%s' % exc


def _request_firewall_save():
    subprocess.run(["systemctl", "start", "--no-block", "huilang-firewall-save.service"],
                   timeout=5, check=True, capture_output=True)

_def_panel_port = {"v": None}

def _panel_port():
    """探测面板自身监听端口：从 huilang-main.service 的 ExecStart -b 里解析，
    失败回退 14325（dev 用法），结果缓存。"""
    if _def_panel_port["v"]:
        return _def_panel_port["v"]
    try:
        r = subprocess.run(["systemctl", "show", "huilang-main", "-p", "ExecStart"],
                           capture_output=True, text=True, timeout=5)
        m = re.search(r"-b\s+[0-9.:]+:(\d+)", r.stdout or "")
        if m:
            _def_panel_port["v"] = int(m.group(1))
            return _def_panel_port["v"]
    except Exception:
        pass
    _def_panel_port["v"] = 14325
    return _def_panel_port["v"]

def _ufw_state():
    return node_firewall.state()


def _ufw_rules_list():
    state, rules = _ufw_state()
    if state != 'active':
        raise RuntimeError('UFW 未安装或未启用')
    return rules


def _require_current_rule(rules, num):
    # UFW numbers change as rules are deleted/inserted, including by other services.
    target = next((r for r in rules if r['num'] == num), None)
    if not target or request.form.get('identity') != target['identity']:
        raise ValueError('规则已变化，请刷新后重试')
    return target


def _ufw_run(args):
    """执行 ufw 子命令，非零退出抛异常。"""
    try:
        r = subprocess.run(["ufw"] + args, capture_output=True, text=True, timeout=30)
    except Exception as e:
        raise RuntimeError("执行 ufw 失败：%s" % e)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or "").strip() or (r.stdout or "").strip() or "ufw 命令失败")
    _request_firewall_save()
    return r.stdout or ""

def _rule_protects_panel(to, panel_port):
    parts = (to or "").replace(' (v6)', '').split("/")
    if not parts or parts[0] != str(panel_port):
        return False
    if len(parts) == 1:
        return True
    return parts[1] == "tcp"

def _panel_rule_covers(rule, ip, panel_port):
    """该 ALLOW 规则是否覆盖指定 IP 访问面板端口。"""
    if rule.get('direction') != 'IN' or (rule.get("action") or "").upper() != "ALLOW":
        return False
    if not _rule_protects_panel(rule.get("to", ""), panel_port):
        return False
    src = (rule.get("from") or "").strip()
    is_v6 = ":" in ip
    if src == "Anywhere (v6)" or src.startswith("Anywhere (v6) "):
        return is_v6
    if src == "Anywhere" or src.startswith("Anywhere "):
        return not is_v6
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(src.replace(' (v6)', ''), strict=False)
    except ValueError:
        return False

def _panel_access_after_delete(current_ip, panel_port, rules, delete_num):
    """模拟删除编号为 delete_num 的规则后，当前 IP 是否仍能访问面板。
    仅在【被删规则本身是当前 IP 访问面板的规则】且删除后无其他规则兜底时才拒绝。
    删除无关规则（如其它端口的 v6 镜像、未覆盖当前 IP 的规则）始终允许。"""
    ip = (current_ip or "").strip()
    target = next((r for r in rules if r.get("num") == delete_num), None)
    if target is None or not _panel_rule_covers(target, ip, panel_port):
        return True
    for r in rules:
        if r.get("num") == delete_num:
            continue
        if _panel_rule_covers(r, ip, panel_port):
            return True
    return False

def _stream_settings(form):
    security = form.get("security", "reality")
    sni = (form.get("sni") or _rand_site()).strip()
    dest = (form.get("dest") or "").strip() or (sni + ":443")
    stream = {"network": "tcp", "security": "none"}
    if security == "reality":
        priv, pub = gen_reality_keys()
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "show": True,
            "dest": dest,
            "xver": 0,
            "serverNames": [sni],
            "privateKey": priv,
            "shortIds": [secrets.token_hex(8)],
        }
        if pub:
            stream["ui_public_key"] = pub
    elif security == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": sni,
            "alpn": ["h2", "http/1.1"],
            "certificates": [{"certificateFile": TLS_CERT_FILE, "keyFile": TLS_KEY_FILE}],
        }
    return stream

def _apply_inbound_sniffing(inbound, enabled=None):
    if enabled is None:
        enabled = performance.sniffing_enabled()
    if enabled:
        inbound["sniffing"] = {"enabled": True, "destOverride": ["http", "tls"]}
    else:
        inbound.pop("sniffing", None)
    return inbound


def vless_inbound_from_form(form):
    port = int(form.get("port"))
    remark = (form.get("remark") or "").strip()
    inbound = {
        "listen": "0.0.0.0",
        "port": port,
        "protocol": "vless",
        "settings": {
            "clients": [],
            "decryption": "none",
        },
        "streamSettings": _stream_settings(form),
        "tag": "inbound-%d" % port,
        "ui_remark": remark,
    }
    _apply_inbound_sniffing(inbound)
    return inbound

def inbound_is_protected(port):
    return int(port) in PROTECTED_PORTS

# --- config write + debounced xray restart ---------------------------------
# Restarting xray on every UI action would be slow, so restarts are coalesced:
# the first caller claims a flag file and a worker restarts after a short
# debounce, while later callers just refresh the flag. config.json is written
# 0644 so the unprivileged xray process can read it.
def _xray_restart_sync():
    """重启 xray 并确认真的起来了（v1.1.0）。

    旧实现用防抖 flag + 后台线程，一旦 flag 残留或 gunicorn 工作进程重启，
    重启就不会发生，表现为“配置写进去了但没生效”。
    现在改为同步执行并检查 is-active，调用方可直接获得真实结果。
    """
    try:
        subprocess.run(["rm", "-f", "/usr/local/etc/xray/.xray-restart.flag"],
                       capture_output=True, timeout=5)
    except Exception:
        pass
    try:
        r = subprocess.run(["systemctl", "restart", XRAY_SERVICE_NAME],
                           capture_output=True, text=True, timeout=40)
        if r.returncode != 0:
            return False, (r.stderr or r.stdout or "").strip()[:300] or "systemctl restart 失败"
    except Exception as e:
        return False, str(e)
    try:
        st = subprocess.run(["systemctl", "is-active", XRAY_SERVICE_NAME],
                            capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        st = ""
    if st != "active":
        return False, "xray 未处于 active（%s）" % (st or "unknown")
    return True, None


def restart_xray_now():
    return _xray_restart_sync()


def schedule_xray_restart():
    # v1.1.0：保留函数名，内部改为同步重启，避免“配置写了但没重启”。
    return _xray_restart_sync()


def write_config_and_restart(cfg):
    _c, _o = _xray_json_opts()
    atomic_write_json(CONFIG_PATH, cfg, chmod=_c, chown=_o)
    return _xray_restart_sync()


def _main_config_set_sniffing(enabled):
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as exc:
        raise RuntimeError("读取主节点配置失败：%s" % exc) from exc
    changed = False
    for inbound in cfg.get("inbounds", []):
        if str(inbound.get("protocol", "")).lower() != "vless":
            continue
        before = inbound.get("sniffing")
        _apply_inbound_sniffing(inbound, enabled)
        if inbound.get("sniffing") != before:
            changed = True
    if not changed:
        return False
    ok, err = write_config_and_restart(cfg)
    if not ok:
        raise RuntimeError("主节点配置已更新，但 xray 重启失败：%s" % err)
    return True


def _performance_sniffing_status():
    def count(paths):
        total = enabled = 0
        errors = []
        for path in paths:
            try:
                cfg = json.loads(Path(path).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append("%s：%s" % (Path(path).name, exc))
                continue
            inbounds = cfg.get("inbounds", []) if isinstance(cfg, dict) else []
            if not isinstance(inbounds, list):
                continue
            for inbound in inbounds:
                if not isinstance(inbound, dict):
                    continue
                if str(inbound.get("protocol", "")).lower() != "vless":
                    continue
                total += 1
                sniff = inbound.get("sniffing")
                if sniff is True or (
                    isinstance(sniff, dict) and sniff.get("enabled", True) is not False
                ):
                    enabled += 1
        return total, enabled, errors

    main_total, main_enabled, main_errors = count([CONFIG_PATH])
    tenant_dir = Path(LIMIT_DATA_DIR).parent / "xray"
    try:
        tenant_paths = sorted(tenant_dir.glob("*.json"))
    except OSError:
        tenant_paths = []
    tenant_total, tenant_enabled, tenant_errors = count(tenant_paths)
    return {
        "main_total": main_total,
        "main_enabled": main_enabled,
        "tenant_total": tenant_total,
        "tenant_enabled": tenant_enabled,
        "errors": main_errors + tenant_errors,
    }


def _performance_form_state():
    try:
        return performance.form_state(_performance_sniffing_status())
    except Exception:
        return performance.settings()


def _performance_ipv6_status():
    try:
        return performance.ipv6_status()
    except Exception as exc:
        return {
            "kernel_enabled": None,
            "addresses": [],
            "default_route": False,
            "available": False,
            "errors": [str(exc)],
        }


def _vps_ipv6_allowed():
    try:
        if performance.settings().get("ipv6", True) is False:
            return False
        status = performance.ipv6_status()
        return bool(status.get("kernel_enabled") and status.get("available"))
    except Exception:
        return False


def is_real_node(inbound):
    return inbound.get("protocol", "").lower() not in EXCLUDED_PROTOCOLS

def real_node_inbounds(inbounds):
    return [(i, ib) for i, ib in enumerate(inbounds) if is_real_node(ib)]


def _vless_display_name(inbound, vless_ports):
    name = (inbound.get("ui_remark") or "").strip()
    if name:
        return name
    try:
        return "VLESS-REALITY %d" % (vless_ports.index(int(inbound.get("port"))) + 1)
    except (ValueError, TypeError):
        return "VLESS-REALITY 0"


def _existing_node_names(cfg=None):
    """Return display names across VLESS and Hysteria2 nodes for duplicate checks."""
    if cfg is None:
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
    active = real_node_inbounds(cfg.get("inbounds", []))
    disabled = load_disabled_inbounds()
    disabled_vless = [x for x in disabled
                      if is_real_node(x) and x.get("protocol", "").lower() == "vless"]
    vless_ports = sorted(
        [int(x.get("port", 0)) for _, x in active if x.get("protocol") == "vless"]
        + [int(x.get("port", 0)) for x in disabled_vless]
    )
    names = set()
    for _, inbound in active:
        if inbound.get("protocol") == "vless":
            names.add(_vless_display_name(inbound, vless_ports))
    for inbound in disabled_vless:
        names.add(_vless_display_name(inbound, vless_ports))
    for index, node in enumerate(load_hy2_nodes(), 1):
        names.add((node.get("name") or "").strip() or ("hy%d" % index))
    return names


def _fmt_lock_left(sec):
    sec = int(sec)
    h, m = divmod(sec, 3600)
    minutes = m // 60
    if h:
        return "%d 小时 %d 分钟" % (h, minutes)
    return "%d 分钟" % minutes

@panel.route("/login", methods=["GET", "POST"])
# Login is rate-limited per (IP, username): a few bad attempts lock the pair for
# a few hours. Credentials are verified against panel_auth.json (hashed).
def login():
    error = None
    if request.method == "POST":
        ip = request.remote_addr or "?"
        user = (request.form.get("username") or "").strip()
        pw = request.form.get("password") or ""
        if len(user) > 64:
            return render_template_string(LOGIN_HTML, css=UI_CSS, error="用户名或密码错误")
        key = "%s|%s" % (ip, user)
        try:
            left = login_retention.left(LOGIN_LOCK_PATH, key)
            if left > 0:
                error = "该 IP 的账号 %s 已锁定，剩余 %s 自动解锁" % (user, _fmt_lock_left(left))
            else:
                account = _auth()
                if account[0] and user == account[0] and _verify_pw(pw, account[1]) and login_retention.clear(LOGIN_LOCK_PATH, key):
                    session.clear()
                    session["logged_in"] = True
                    session['auth_tag'] = _auth_tag(*account)
                    session['delegate_owner'] = secrets.token_hex(24)
                    session.permanent = True
                    session["last_activity"] = time.time()
                    return redirect(url_for("panel.index"))
                left = login_retention.fail(LOGIN_LOCK_PATH, key, LOGIN_LOCK_FAIL_LIMIT, LOGIN_LOCK_SECONDS)
                error = ("密码错误已达 %d 次，该 IP 的账号 %s 已锁定 6 小时，到时自动解锁" %
                         (LOGIN_LOCK_FAIL_LIMIT, user)) if left else "用户名或密码错误"
        except (OSError, ValueError):
            return render_template_string(LOGIN_HTML, css=UI_CSS, error="登录保护数据暂不可用，请联系管理员"), 503
    return render_template_string(LOGIN_HTML, css=UI_CSS, error=error)

@panel.route("/logout")
def logout():
    _revoke_delegations()
    session.clear()
    return redirect(url_for("panel.login"))

@panel.route("/password", methods=["POST"])
@login_required
def change_password():
    """Update the panel login username and/or password."""
    try:
        old = request.form.get("old") or ""
        new = request.form.get("new") or ""
        new_user = (request.form.get("username") or "").strip()
        account = _auth()
        au = account[0]
        if not au or not _verify_pw(old, account[1]):
            raise RuntimeError("原密码错误")
        if not new_user:
            new_user = au
        changed_user = new_user != au
        changed_pw = bool(new)
        updated = panel_auth.change(AUTH_FILE, account, new_user, new)
        session['auth_tag'] = _auth_tag(*updated)
        _revoke_delegations(all_sessions=True)
        if changed_user and changed_pw:
            msg = "用户名和密码已更新"
        elif changed_user:
            msg = "用户名已更新"
        else:
            msg = "密码已更新"
    except Exception as e:
        return _panel_state("修改账号失败：%s" % e, False)
    return _panel_state(msg, True)

def _gen_unique_uid(users, exclude_name=None):
    """生成与其他所有用户 password 均不冲突的随机 UUID 值。"""
    used = {u.get("password") for u in users if u.get("name") != exclude_name and u.get("password")}
    while True:
        val = str(uuid.uuid4())
        if val not in used:
            return val

def _node_write(fn):
    """Admin user bindings and node mutations write the same configuration files."""
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        import fcntl
        with open(os.path.join(os.path.dirname(USERS_PATH), '.user-change.lock'), 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return fn(*args, **kwargs)
    return wrapped


@_node_write
def _sync_user_quotas(now=None):
    data = get_users()
    users = data["users"]
    traffic = traffic_store.read_totals()
    now = int(time.time()) if now is None else now
    changed = False
    resets = []
    for u in users:
        rec = _user_quota_record(u, traffic)
        if not (rec.get("quota_bytes") or rec.get("expires_at")
                or any(key in rec for key in ("quota_next", "quota_day", "quota_time",
                                              "quota_resets", "expiry_calendar"))):
            if u.pop("quota_blocked", None) is not None:
                changed = True
            continue
        due = billing.apply_due(rec, now=now)
        if due:
            resets.append(u.get("name"))
        blocked = bool(billing.expired(rec) or billing.exhausted(rec))
        if _merge_user_quota_fields(u, rec):
            changed = True
        if bool(u.get("quota_blocked")) != blocked:
            u["quota_blocked"] = blocked
            changed = True
    if changed:
        ok, err = _apply_user_change(users)
        if not ok:
            app.logger.warning("Main user quota apply failed: %s", err)
    for name in resets:
        _clear_user_traffic(name)
    return changed


def _reserve_node(fn):
    # Order is main configuration -> shared tenant lock -> firewall lock. A
    # tenant checks the main reservations under the middle lock via its helper.
    @_node_write
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        with _tenant_lock() if os.path.isdir(LIMIT_DATA_DIR) else contextlib.nullcontext():
            return fn(*args, **kwargs)
    return wrapped


def once_per_user_request(fn):
    run_locked = _node_write(fn)
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        key = request.form.get('_request_id')
        if key is None:
            return run_locked(*args, **kwargs)
        if not re.fullmatch(r'[0-9a-f]{32}', key):
            return jsonify(ok=False, msg="请求标识无效"), 400
        # Reserve before changing user state. A disconnected caller can safely replay this ID.
        with sqlite3.connect(os.path.join(os.path.dirname(USERS_PATH), '.user-requests.sqlite3')) as db:
            db.execute('CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, created REAL NOT NULL)')
            db.execute('DELETE FROM requests WHERE created < ?', (time.time() - 86400,))
            claimed = db.execute('INSERT OR IGNORE INTO requests VALUES (?, ?)', (key, time.time())).rowcount
        if not claimed:
            return _panel_state("已收到相同操作，请刷新核对最终状态。", False)
        return run_locked(*args, **kwargs)
    return wrapped

@panel.route("/user/add", methods=["POST"])
@login_required
@once_per_user_request
def user_add():
    try:
        data = get_users()
        users = data["users"]
        name = (request.form.get("name") or "").strip()
        if not name:
            raise RuntimeError("名称不能为空")
        if any(u.get("name") == name for u in users):
            raise RuntimeError("用户 %s 已存在" % name)
        nodes = _node_keys_from_form()
        if not nodes:
            raise RuntimeError("请至少选择 1 个节点")
        expected_zone = request.form.get("expected_zone", clock.zone_name())
        _check_zone(expected_zone)
        quota_text = (request.form.get("quota_gb") or "").strip()
        quota_bytes = 0 if quota_text in ("", "0") else billing.quota_bytes(quota_text)
        term = billing.validity(request.form.get("validity", "unlimited"), request.form.get("until"))
        uid = _gen_unique_uid(users)
        rec = {"name": name, "uuid": uid, "flow": DEFAULT_FLOW,
               "password": uid, "hy2_name": "", "disabled": False,
               "bindings": [{"proto": b["proto"], "node": b["node"]} for b in nodes]}
        rec["quota_bytes"] = quota_bytes
        billing.set_validity(rec, term)
        users.append(rec)
        ok, err = _apply_user_change(users)
        parts = ["用户 %s 已创建并绑定 %d 个节点"
                 % (name, len(nodes))]
        if any(b["proto"] == "vless" for b in nodes):
            parts.append("VLESS-REALITY UUID：%s" % rec["uuid"])
        if any(b["proto"] == "hy2" for b in nodes):
            parts.append("Hysteria2 密码：%s" % rec["password"])
        if err:
            msg = "\n".join(parts) + "（但 %s）" % err
            return _panel_state(msg, False)
        msg = "\n".join(parts)
    except Exception as e:
        msg = "添加用户失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/add_node/<name>", methods=["POST"])
@login_required
@_node_write
def user_add_node(name):
    try:
        data = get_users()
        users = data["users"]
        rec = next((u for u in users if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        nodes = _node_keys_from_form()
        if not nodes:
            raise RuntimeError("请至少选择 1 个节点")
        existing = {(b.get("proto"), str(b.get("node"))) for b in rec.get("bindings", [])}
        added = 0
        for b in nodes:
            if (b["proto"], str(b["node"])) in existing:
                continue
            rec["bindings"].append({"proto": b["proto"], "node": b["node"]})
            added += 1
        if not added:
            raise RuntimeError("所选节点均已绑定")
        if any(b["proto"] == "hy2" for b in rec.get("bindings", [])) and not rec.get("password"):
            nuid = _gen_unique_uid(users, exclude_name=name)
            rec["uuid"] = nuid
            rec["password"] = nuid
        ok, err = _apply_user_change(users)
        label = rec["hy2_name"] or rec["name"]
        if err:
            msg = "已绑定 %d 个节点，但 %s" % (added, err)
            return _panel_state(msg, False)
        msg = "用户 %s 已添加到 %d 个节点（Hysteria2 用户名 %s）" % (name, added, label)
    except Exception as e:
        msg = "添加节点失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/remove_node/<name>/<proto>/<node>", methods=["POST"])
@login_required
@_node_write
def user_remove_node(name, proto, node):
    try:
        data = get_users()
        users = data["users"]
        rec = next((u for u in users if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        is_admin = name in ADMIN_USERS
        if is_admin and proto == "vless" and inbound_is_protected(int(node)):
            raise RuntimeError("节点 %s 为系统保留，不允许移除 admin 的该绑定" % node)
        if is_admin and proto == "hy2" and node in PROTECTED_HY2_IDS:
            raise RuntimeError("节点 %s 为系统保留，不允许移除 admin 的该绑定" % node)
        before = len(rec.get("bindings", []))
        rec["bindings"] = [b for b in rec.get("bindings", [])
                           if not (b.get("proto") == proto and str(b.get("node")) == str(node))]
        if len(rec["bindings"]) == before:
            raise RuntimeError("该用户未绑定该节点")
        subscriptions.prune(rec)
        ok, err = _apply_user_change(users)
        if err:
            msg = "已移除绑定，但 %s" % err
            return _panel_state(msg, False)
        msg = "用户 %s 已从节点 %s:%s 移除" % (name, TENANT_PROTOCOLS.get(proto, proto), node)
    except Exception as e:
        msg = "移除失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/setpass/<name>", methods=["POST"])
@login_required
@_node_write
def user_setpass(name):
    try:
        data = get_users()
        users = data["users"]
        rec = next((u for u in users if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        newpass = request.form.get("newpass") or ""
        if not newpass:
            raise RuntimeError("新密码不能为空")
        clash = next((u.get("name") for u in users
                      if u.get("name") != name and u.get("password") == newpass), None)
        if clash:
            raise RuntimeError("该密码已被用户 %s 使用，每个用户密码必须唯一" % clash)
        has_vless = any(b.get('proto') == 'vless' for b in rec.get('bindings', []))
        if newpass != rec.get('password') or (has_vless and newpass != rec.get('uuid')):
            rec.pop('subscriptions', None)
        rec["password"] = newpass
        if has_vless:
            rec["uuid"] = newpass
        ok, err = _apply_user_change(users)
        if err:
            msg = "密码已保存，但 %s" % err
            return _panel_state(msg, False)
        msg = ("用户 %s 的 Hysteria2 密码已在全部节点更新" % name
                + ("；VLESS-REALITY UUID 已同步为新密码" if rec["uuid"] == newpass else ""))
    except Exception as e:
        msg = "修改密码失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/toggle/<name>", methods=["POST"])
@login_required
@once_per_user_request
def user_toggle(name):
    try:
        data = get_users()
        users = data["users"]
        rec = next((u for u in users if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        target = request.form.get("disabled")
        if target not in (None, "0", "1"):
            return _panel_state("无效的用户状态", False)
        paused = (not rec.get("disabled")) if target is None else target == "1"
        rec["disabled"] = paused
        view = _user_quota_record(rec, traffic_store.read_totals())
        blocked = bool(billing.expired(view) or billing.exhausted(view))
        rec["quota_blocked"] = blocked
        ok, err = _apply_user_change(users)
        state = ("已在全部节点暂停" if paused else
                 ("已恢复手动暂停，但账号已到期或流量用尽，节点仍不可用"
                  if blocked else "已在全部节点恢复"))
        if err:
            return _panel_state("状态已更改，但 %s" % err, False)
        msg = "用户 %s %s" % (name, state)
    except Exception as e:
        msg = "操作失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/reset_traffic/<name>", methods=["POST"])
@admin_api
@_node_write
def user_reset_traffic(name):
    try:
        data = get_users()
        rec = next((u for u in data["users"] if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        _settle_before_change()
        _clear_user_traffic(name)
        view = _user_quota_record(rec, traffic_store.read_totals())
        blocked = bool(billing.expired(view) or billing.exhausted(view))
        if bool(rec.get("quota_blocked")) != blocked:
            rec["quota_blocked"] = blocked
            ok, err = _apply_user_change(data["users"])
            if not ok:
                return _panel_state("流量已清零，但 %s" % err, False)
        msg = "用户 %s 的流量统计已清零" % name
    except Exception as e:
        msg = "重置失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/delete/<name>", methods=["POST"])
@login_required
@once_per_user_request
def user_delete(name):
    try:
        data = get_users()
        users = data["users"]
        rec = next((u for u in users if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        users.remove(rec)
        ok, err = _apply_user_change(users)
        key = traffic_store.user_key(name)
        traffic_store.remove_entry(key)
        traffic_store.remove_entry(key + "_hy2")
        if err:
            return _panel_state("已删除用户，但 %s" % err, False)
        msg = "用户 %s 已从全部节点删除" % name
    except Exception as e:
        msg = "删除失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True)

@panel.route("/user/export_yaml/<name>", methods=["POST"])
@login_required
def user_export_yaml(name):
    """导出该用户名下所有启用节点（直连落地机地址）为 mihomo/Clash proxies YAML。"""
    try:
        data = get_users()
        rec = next((u for u in data["users"] if u.get("name") == name), None)
        if rec is None:
            return ("未找到用户", 404)
        if rec.get("disabled"):
            return ("用户 %s 已暂停，无可导出节点" % name, 400)
        proxies = [y for y, _ in _user_proxy_entries(rec)]
        if not proxies:
            return ("用户 %s 没有启用的可导出节点" % name, 400)

        return subscriptions.proxy_yaml(proxies), 200, {"Content-Type": "text/plain; charset=utf-8"}
    except Exception as e:
        return ("导出失败：%s" % e, 500)

def _proxy_link(e):
    if e.get("type") == "hysteria2":
        frag = quote(str(e.get("name") or "hysteria2"), safe="")
        q = []
        if e.get("sni"):
            q.append("sni=%s" % quote(str(e["sni"]), safe=""))
        q.append("insecure=1")
        return "hysteria2://%s:%s@%s:%s?%s#%s" % (
            quote(str(e.get("user", "")), safe=""),
            quote(str(e.get("pass", "")), safe=""),
            e.get("server", ""), e.get("port", ""), "&".join(q), frag)
    q = [("encryption", "none")]
    if e.get("flow"):
        q.append(("flow", e["flow"]))
    sec = e.get("security") or ""
    q.append(("type", "tcp"))
    if sec == "reality":
        q.append(("security", "reality"))
        if e.get("sni"):
            q.append(("sni", e["sni"]))
        q.append(("fp", "chrome"))
        if e.get("pub"):
            q.append(("pbk", e["pub"]))
        if e.get("sid"):
            q.append(("sid", e["sid"]))
    elif sec == "tls":
        q.append(("security", "tls"))
        q.append(("fp", "chrome"))
        if e.get("sni"):
            q.append(("sni", e["sni"]))
    qs = "&".join("%s=%s" % (k, quote(str(v), safe="")) for k, v in q)
    frag = quote(str(e.get("name") or "vless"), safe="")
    return "vless://%s@%s:%s?%s#%s" % (quote(str(e.get("uuid", "")), safe=""), e.get("server", ""),
                                       e.get("port", ""), qs, frag)

def _user_proxy_entries(rec, *, metadata_only=False, server=None):
    """收集用户可用节点。仅列出选项时不派生公钥、也不组装凭据。"""
    with open(CONFIG_PATH) as f:
        cfg = json.load(f)
    disabled_inb = load_disabled_inbounds()
    paused_ports = {d.get("port") for d in disabled_inb}
    hy2_nodes_raw = load_hy2_nodes()
    hy2_by_id = {h.get("id"): h for h in hy2_nodes_raw}
    ADDR = server or _server_addr()
    entries = []
    name = rec.get("name") or ""
    # Build the same node display names the panel shows, so that the exported
    # link / YAML / QR carry the same name as the node list (not the user name).
    _real = real_node_inbounds(cfg.get("inbounds", []))
    _dvless = [x for x in disabled_inb if is_real_node(x) and x.get("protocol", "").lower() == "vless"]
    _vless_ports = sorted([x.get("port") for _, x in _real if x.get("protocol") == "vless"]
                          + [x.get("port") for x in _dvless])
    _vless_rank = {p: i + 1 for i, p in enumerate(_vless_ports)}
    _hy2_idx = {h.get("id"): i + 1 for i, h in enumerate(hy2_nodes_raw)}

    for b in rec.get("bindings", []):
        if b.get("proto") == "vless":
            port = b.get("node")
            if int(port) in paused_ports:
                continue
            ib = next((x for x in cfg.get("inbounds", [])
                       if x.get("protocol") in VLESS_PROTOCOLS and int(x.get("port", 0)) == int(port)), None)
            if ib is None:
                continue
            vname = (ib.get("ui_remark") or "").strip() or ("VLESS-REALITY %d" % _vless_rank.get(int(port), 0))
            if metadata_only:
                entries.append(dict(key=subscriptions.binding_key(b), name=vname, port=int(port)))
                continue
            stream = ib.get("streamSettings", {}) or {}
            reality = stream.get("realitySettings") or {}
            sec = stream.get("security")
            network_raw = stream.get("network") or "tcp"
            server_name = (reality.get("serverNames") or [""])[0] or ""
            flow = user_flow_raw(rec, ib)
            # 订阅刷新复用创建节点时已保存的公钥，仅旧节点需要临时派生。
            pub = stream.get('ui_public_key') or _reality_public_key(reality.get('privateKey', ''))
            short_id = (reality.get("shortIds") or [""])[0] or ""
            uid = rec.get("uuid", "")
            if sec == "reality":
                p = {
                    "name": vname,
                    "type": "vless",
                    "server": ADDR,
                    "port": int(port),
                    "uuid": uid,
                    "network": network_raw,
                    "udp": True,
                    "tls": True,
                    "servername": server_name,
                    "client-fingerprint": "chrome",
                }
                if flow:
                    p["flow"] = flow
                p["reality-opts"] = {
                    "public-key": pub,
                    "short-id": short_id,
                }
            else:
                p = {
                    "name": vname,
                    "type": "vless",
                    "server": ADDR,
                    "port": int(port),
                    "uuid": uid,
                    "network": network_raw,
                    "udp": True,
                    "tls": True if sec == "tls" else False,
                }
            entries.append((p, {
                "name": vname, "type": "vless", "server": ADDR,
                "port": int(port), "uuid": uid, "network": network_raw,
                "security": sec or "", "flow": flow, "sni": server_name,
                "pub": pub, "sid": short_id,
            }))
        elif b.get("proto") == "hy2":
            h = hy2_by_id.get(str(b.get("node")))
            if h is None or not h.get("enabled", True):
                continue
            hnode = h.get("name") or ("hy%d" % _hy2_idx.get(h.get("id"), 0))
            if metadata_only:
                entries.append(dict(key=subscriptions.binding_key(b), name=hnode, port=int(h['port'])))
                continue
            hname = rec.get("hy2_name") or rec.get("name") or name
            pw = rec.get("password", "") or ""
            p = {
                "name": hnode,
                "type": "hysteria2",
                "server": ADDR,
                "port": int(h.get("port")),
                "password": "%s:%s" % (hname, pw),
                "sni": h.get("sni", "") or "",
                "skip-cert-verify": True,
            }
            entries.append((p, {
                "name": hnode, "type": "hysteria2", "server": ADDR,
                "port": int(h.get("port")), "user": hname, "pass": pw,
                "sni": h.get("sni", "") or "",
            }))
    return entries

@panel.route('/user/subscription', methods=['POST'])
@admin_api
@_node_write
def user_subscription():
    """Only authenticated administrators can issue or revoke a user's links."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('name'), str):
        raise ValueError('请选择用户')
    store = load_users()
    if store is None:
        raise RuntimeError('无法读取用户列表，请刷新面板后重试')
    user = next((u for u in store['users'] if u['name'] == data['name']), None)
    if not user:
        raise ValueError('未找到用户，请刷新面板')
    action = data.get('action')
    if action == 'revoke':
        subscriptions.revoke(user, data.get('id'))
        save_users(store)
        return jsonify(ok=True, grants=user['subscriptions'])
    if action not in ('list', 'create'):
        raise ValueError('无效的订阅操作')
    view = _user_quota_record(user, traffic_store.read_totals())
    try:
        billing.apply_due(view, now=int(time.time()))
    except (ValueError, TypeError, OverflowError):
        pass
    expired = bool(billing.expired(view))
    exhausted = bool(billing.exhausted(view))
    blocked = expired or exhausted
    reason = ''
    if blocked:
        reason = ('用户已到期且流量已用尽' if expired and exhausted else
                  '用户已到期' if expired else '用户流量已用尽')
    nodes = ([] if user.get('disabled') or blocked
             else _user_proxy_entries(user, metadata_only=True))
    if action == 'list':
        return jsonify(ok=True, nodes=nodes, disabled=bool(user.get('disabled')),
                       blocked=blocked, reason=reason, grants=user.get('subscriptions', []))
    if blocked:
        raise ValueError(reason + '，无法生成订阅')
    if not subscriptions.server_host(_server_addr()):
        raise ValueError('节点服务器地址不可用，请先在 server_ip 中配置有效的 IPv4 或域名')
    grant_id, created = subscriptions.issue(user, data.get('nodes'), {n['key'] for n in nodes})
    if created:
        save_users(store)
    path = url_for('subscription_feed', token=subscriptions.token(app.secret_key, grant_id))
    return jsonify(ok=True, path=path, grants=user['subscriptions'])


@panel.route('/subscription/template', methods=['POST'])
@admin_api
def subscription_template():
    """Read, validate and store the Clash/ACL4SSR template used by subscriptions."""
    data = _admin_data()
    action = data.get('action')
    if action == 'get':
        return jsonify(ok=True, **subscriptions.template_summary(SUBSCRIPTION_TEMPLATE_PATH))
    if action != 'save':
        raise ValueError('无效的订阅模板操作')
    preset_key = str(data.get('preset') or '').strip()
    url = str(data.get('url') or '').strip()
    if preset_key:
        preset = subscriptions.builtin_template(preset_key)
        if not preset or not preset.get('url'):
            raise ValueError('未知的内置模板')
        if preset.get('builtin'):
            content = subscriptions.builtin_template_content(preset_key)
        else:
            content = subscriptions.fetch_template(preset['url'])
        url = preset['url']
    elif url:
        preset = next(
            (item for item in subscriptions.BUILTIN_TEMPLATES
             if item.get('builtin') and item.get('url') == url),
            None,
        )
        content = (subscriptions.builtin_template_content(preset['key'])
                   if preset else subscriptions.fetch_template(url))
    if url:
        parsed = subscriptions.parse_template(content, ['node'])
        if not parsed['groups'] or not parsed['rules']:
            raise ValueError('模板中没有解析到代理组或规则，请检查模板链接')
        subscriptions.save_template_settings(SUBSCRIPTION_TEMPLATE_PATH, url, content)
        message = '订阅模板已保存并应用'
    else:
        subscriptions.save_template_settings(SUBSCRIPTION_TEMPLATE_PATH, '', '')
        message = '订阅模板已清除，恢复使用默认模板「HuiLang模板」'
    return jsonify(ok=True, msg=message, **subscriptions.template_summary(SUBSCRIPTION_TEMPLATE_PATH))


@panel.route('/node-template', methods=['POST'])
@admin_api
def node_template_api():
    """Read or update the shared SNI/masquerade pool used by new nodes."""
    data = _admin_data()
    action = data.get('action')
    if action == 'get':
        return jsonify(ok=True, sites=node_template.sites(NODE_TEMPLATE_PATH),
                       defaults=node_template.DEFAULT_SITES)
    if action != 'save':
        raise ValueError('无效的域名池操作')
    raw = data.get('sites', '')
    if not isinstance(raw, str):
        raise ValueError('无效的域名列表')
    values = [line.strip() for line in raw.splitlines() if line.strip()]
    saved = node_template.save(NODE_TEMPLATE_PATH, values)
    app.logger.info('HUILANG-NODE-TEMPLATE %s %d sites', (session.get('user') or '-'), len(saved))
    message = ('域名池已保存，%d 个域名' % len(saved)) if saved else '域名池已清空，将使用内置默认域名'
    return jsonify(ok=True, msg=message, sites=saved)


# Separate from the secret panel prefix. This read-only endpoint accepts no
# user name, node selector, or admin session as proof of access.
@app.route('/sub/<token>')
def subscription_feed(token):
    grant_id = subscriptions.verified_id(app.secret_key, token)
    fmt = subscriptions.resolve_format(request.args.get('format'), request.headers.get('User-Agent', ''))
    if not grant_id or not fmt:
        return '', 404
    try:
        store = load_users()  # Never migrate or rewrite files on a subscription request.
        user = subscriptions.resolve(store['users'], grant_id) if store else None
        if not user:
            return '', 404
        traffic = traffic_store.read_totals()
        view = _user_quota_record(user, traffic)
        try:
            billing.apply_due(view, now=int(time.time()))
        except (ValueError, TypeError, OverflowError):
            pass
        if billing.expired(view) or billing.exhausted(view):
            return '', 404
        # Never use the anonymous request's Host as a destination for credentials.
        server = subscriptions.server_host(_server_addr())
        if not server:
            return '', 503
        entries = _user_proxy_entries(user, server=server)
        if not entries:
            return '', 404
        if fmt == 'clash':
            body = subscriptions.clash_config(
                [proxy for proxy, _ in entries],
                template=subscriptions.template_text(SUBSCRIPTION_TEMPLATE_PATH),
            )
        else:
            links = '\n'.join(_proxy_link(entry) for _, entry in entries) + '\n'
            body = base64.b64encode(links.encode('utf-8'))
        headers = {
            'Content-Type': 'text/plain; charset=utf-8', 'Vary': 'User-Agent',
            'Subscription-Userinfo': subscriptions.userinfo_header(
                upload=view.get('used_up', 0), download=view.get('used_down', 0),
                total=view.get('quota_bytes', 0), expire=view.get('expires_at', 0),
            ),
        }
        return body, 200, headers
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        # Do not include request paths, grant contents or node secrets in errors.
        return '', 503


@panel.route("/user/export_link/<name>", methods=["POST"])
@login_required
def user_export_link(name):
    """导出该用户名下所有启用节点为客户端标准分享链接（vless:// / hysteria2://）。"""
    try:
        data = get_users()
        rec = next((u for u in data["users"] if u.get("name") == name), None)
        if rec is None:
            return ("未找到用户", 404)
        if rec.get("disabled"):
            return ("用户 %s 已暂停，无可导出链接" % name, 400)
        links = [_proxy_link(e) for _, e in _user_proxy_entries(rec)]
        if not links:
            return ("用户 %s 没有启用的可导出节点" % name, 400)
        return "\n".join(links) + "\n", 200, {"Content-Type": "text/plain; charset=utf-8"}
    except Exception as e:
        return ("导出失败：%s" % e, 500)

@panel.route("/gen_keys", methods=["POST"])
@login_required
def gen_keys():
    priv, pub = gen_reality_keys()
    return jsonify({"private": priv, "public": pub})

def _check_listener(port, *protocols):
    """Don't open a port for a different listener, a paused tenant or a redirected login."""
    tcp = 'tcp' in protocols
    if tcp and (port in (22, 80, _panel_port(), int(_limit_panel_port() or 0), 10085) or 10185 <= port <= 10999):
        raise ValueError('端口 %d 为面板或统计服务保留端口' % port)
    for tenant in _limit_load(strict=os.path.exists(LIMIT_TENANTS_PATH)):
        if tcp and port == int(tenant.get('panel_port') or 0):
            raise ValueError('端口 %d 为租户登录入口' % port)
        for kind, proto in [('vless', 'tcp'), ('hy2', 'udp')]:
            if proto in protocols and any(int(n['port']) == port for n in tenant.get(kind, [])):
                raise ValueError('端口 %d 已分配给租户节点' % port)
    for proto in protocols:
        sock_type = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
        try:
            with socket.socket(socket.AF_INET, sock_type) as sock:
                sock.bind(('0.0.0.0', port))
        except OSError as exc:
            raise ValueError('%s/%d 已被占用或不可用，请更换端口' % (proto.upper(), port)) from exc


@panel.route("/inbound/add", methods=["POST"])
@admin_api
@_reserve_node
def inbound_add():
    try:
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
        port = int(request.form.get("port"))
        if not 1 <= port <= 65535:
            raise RuntimeError("端口必须在 1-65535")
        if request.form.get('security', 'reality') != 'reality':
            raise ValueError('新建 VLESS-REALITY 节点必须使用 REALITY 加密')
        _check_listener(port, 'tcp')
        if check_xray_port_conflict(cfg, port) or any(int(n['port']) == port for n in load_disabled_inbounds()):
            raise RuntimeError("端口 %d 已有同协议入站" % port)
        remark = (request.form.get("remark") or "").strip()
        if remark and remark in _existing_node_names(cfg):
            raise RuntimeError("已有同名节点：%s" % remark)

        inbound = vless_inbound_from_form(request.form)
        if not remark:
            active_ports = [int(ib.get("port", 0)) for ib in cfg.get("inbounds", [])
                            if ib.get("protocol") == "vless"]
            disabled_ports = [int(ib.get("port", 0)) for ib in load_disabled_inbounds()
                              if is_real_node(ib) and ib.get("protocol", "").lower() == "vless"]
            all_ports = sorted(set(active_ports + disabled_ports + [port]))
            default_name = "VLESS-REALITY %d" % (all_ports.index(port) + 1)
            if default_name in _existing_node_names(cfg):
                raise RuntimeError("已有同名节点：%s" % default_name)
        inbound['ui_creator'] = _auth()[0] or '管理员'
        rs = inbound["streamSettings"].get("realitySettings")
        if rs and request.form.get("reality_private"):
            rs["privateKey"] = request.form["reality_private"].strip()
            inbound['streamSettings'].pop('ui_public_key', None)  # 原来自动生成的公钥已不匹配
            if request.form.get("reality_public"):
                inbound["streamSettings"]["ui_public_key"] = request.form["reality_public"].strip()

        cfg.setdefault("inbounds", []).append(inbound)
        ok, err = write_config_and_restart(cfg)
        if not ok:
            raise RuntimeError("配置已写入但 xray 未启动：%s" % err)
        warning = _ufw_reconcile()
        msg = '已添加 VLESS-REALITY 节点（TCP/%d），请到「用户管理」绑定用户' % port
    except Exception as e:
        msg = "添加节点失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True, warning=warning)

@panel.route("/inbound/delete/<int:port>", methods=["POST"])
@admin_api
@_reserve_node
def inbound_delete(port):
    try:
        if inbound_is_protected(port):
            raise RuntimeError("端口 %d 为系统保留，不可删除" % port)
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
        inbounds = cfg.get("inbounds", [])
        idx = next((i for i, ib in enumerate(inbounds)
                    if ib.get('protocol') == 'vless' and ib.get('port') == port), None)
        removed = inbounds.pop(idx) if idx is not None else None

        disabled = load_disabled_inbounds()
        d_idx = next((i for i, d in enumerate(disabled)
                      if d.get("port") == port), None)
        deleted = removed or (disabled[d_idx] if d_idx is not None else {})
        if removed is not None:
            _settle_before_change()
        if d_idx is not None:
            disabled.pop(d_idx)
            save_disabled_inbounds(disabled)

        if removed is None and d_idx is None:
            raise RuntimeError('未找到该节点')
        if removed is not None:
            ok, err = write_config_and_restart(cfg)
            if not ok:
                raise RuntimeError("配置已写入但 xray 未启动：%s" % err)
        data = load_users()
        if data is not None and _prune_user_bindings(data['users'], 'vless', port):
            save_users(data)
        if deleted.get('tag'):
            traffic_store.remove_node('vless:' + deleted['tag'])
        warning = _ufw_reconcile()
        msg = "入站 :%d 已删除%s" % (
            port, ("（含其客户端）" if removed is not None else "（已暂停条目）"))
    except Exception as e:
        msg = "删除入站失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True, warning=warning)

@panel.route("/inbound/toggle/<int:port>", methods=["POST"])
@admin_api
@_reserve_node
def inbound_toggle(port):
    try:
        if inbound_is_protected(port):
            raise RuntimeError("端口 %d 为系统保留，不可暂停" % port)
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
        inbounds = cfg.get("inbounds", [])
        disabled = load_disabled_inbounds()

        idx = next((i for i, ib in enumerate(inbounds)
                    if ib.get('protocol') == 'vless' and ib.get('port') == port), None)
        if idx is not None:
            _settle_before_change()
            inbound = inbounds.pop(idx)
            disabled.append(inbound)
            ok, err = write_config_and_restart(cfg)
            if ok:
                save_disabled_inbounds(disabled)
                warning = _ufw_reconcile()
                msg = "入站 :%d 已暂停，可随时恢复" % port
            else:
                msg = "暂停失败，xray 重启出错：%s" % err
                return _panel_state(msg, False)
        else:
            d_idx = next((i for i, d in enumerate(disabled)
                          if d.get("port") == port), None)
            if d_idx is None:
                raise RuntimeError("未找到该入站 :%d" % port)
            inbound = disabled.pop(d_idx)
            _check_listener(port, 'tcp')
            # An account may have been removed, paused or rotated while this
            # inbound was disabled. Don't reactivate its old client list.
            users = load_users()
            if users is not None:
                rebuild_xray_from_users({'inbounds': [inbound]}, users['users'])
            _apply_inbound_sniffing(inbound)
            inbounds.append(inbound)
            ok, err = write_config_and_restart(cfg)
            if ok:
                save_disabled_inbounds(disabled)
                warning = _ufw_reconcile()
                msg = "入站 :%d 已恢复运行" % port
            else:
                msg = "恢复失败，xray 重启出错：%s" % err
                return _panel_state(msg, False)
    except Exception as e:
        msg = "操作失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True, warning=warning)

def _find_hy2_node(node_id):
    nodes = load_hy2_nodes()
    node = next((n for n in nodes if n.get("id") == node_id), None)
    return nodes, node

def _flash_save_apply(nodes, node, ok_msg):
    save_hy2_nodes(nodes)
    ok, err = apply_hy2_node(node)
    if ok:
        return ok_msg, True
    return "%s 已保存，但服务未启动：%s" % (ok_msg, err), False

@panel.route("/hy2node/add", methods=["POST"])
@admin_api
@_reserve_node
def hy2node_add():
    try:
        name = (request.form.get("name") or "").strip()
        if not name:
            raise RuntimeError("请填写节点名称")
        port = int(request.form.get("port"))
        if not 1 <= port <= 65535:
            raise RuntimeError("端口必须在 1-65535")
        _check_listener(port, 'udp')
        if check_hy2_port_conflict(load_hy2_nodes(), port):
            raise RuntimeError("端口 %d 已被其他 UDP 节点占用" % port)
        if name in _existing_node_names():
            raise RuntimeError("已有同名节点：%s" % name)

        masq = (request.form.get("masquerade") or "").strip()
        sni = (request.form.get("sni") or "").strip()
        if masq and not sni:
            m = re.match(r"https?://([^/:]+)", masq)
            sni = m.group(1) if m else _rand_site()
        if not masq:
            masq = ("https://" + sni) if sni else ("https://" + _rand_site())
        if not sni:
            sni = _rand_site()

        stats_port = request.form.get("stats_port")
        if stats_port:
            stats_port = int(stats_port)
        else:
            nodes_now = load_hy2_nodes()
            used = [int((n.get("stats") or {}).get("listen", "127.0.0.1:0").rsplit(":", 1)[-1] or 0)
                    for n in nodes_now]
            stats_port = max(used + [10000]) + 1

        node = {
            "id": "hy2-%d" % port,
            "ui_creator": _auth()[0] or '管理员',
            "name": name,
            "port": port,
            "protocol": "Hysteria2",
            "network": "UDP",
            "sni": sni,
            "dest": "%s:443" % sni,
            "auth": "信任自签证书",
            "enabled": True,
            "cert": TLS_CERT_FILE,
            "key": TLS_KEY_FILE,
            "masquerade": masq,
            "stats": {"listen": "%s:%d" % (HY2_STATS_HOST, stats_port),
                      "secret": secrets.token_hex(16)},
            "users": [],
        }
        nodes = load_hy2_nodes()
        nodes.append(node)
        save_hy2_nodes(nodes)
        warning = _ufw_reconcile()
        msg = "已添加 Hysteria2 节点 %s（UDP/%d），请到「用户管理」绑定首位用户以启动服务" % (name, port)
    except Exception as e:
        msg = "添加节点失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True, warning=warning)

@panel.route("/hy2node/delete/<node_id>", methods=["POST"])
@admin_api
@_reserve_node
def hy2node_delete(node_id):
    try:
        if node_id in PROTECTED_HY2_IDS:
            raise RuntimeError("主节点 %s 不可删除" % node_id)
        nodes, node = _find_hy2_node(node_id)
        if node is None:
            raise RuntimeError("未找到该节点")
        _settle_before_change()
        nodes.remove(node)
        save_hy2_nodes(nodes)
        node = dict(node)
        node["enabled"] = False
        apply_hy2_node(node)
        data = load_users()
        if data is not None:
            if _prune_user_bindings(data["users"], "hy2", node_id):
                save_users(data)
        traffic_store.remove_node('hy2:' + node_id)
        warning = _ufw_reconcile()
        msg = "Hysteria2 节点 %s 已删除" % (node.get("name") or node.get("id"))
    except Exception as e:
        msg = "删除节点失败：%s" % e
        return _panel_state(msg, False)
    return _panel_state(msg, True, warning=warning)

@panel.route("/hy2node/toggle/<node_id>", methods=["POST"])
@admin_api
@_reserve_node
def hy2node_toggle(node_id):
    try:
        if node_id in PROTECTED_HY2_IDS:
            raise RuntimeError("主节点 %s 不可停止" % node_id)
        nodes, node = _find_hy2_node(node_id)
        if node is None:
            raise RuntimeError("未找到该节点")
        if node.get('enabled', True):
            _settle_before_change()
        node["enabled"] = not node.get("enabled", True)
        msg, ok = _flash_save_apply(nodes, node,
                                    "Hysteria2 节点 %s 已%s" % (node.get("name") or node.get("id"),
                                                              "启动" if node["enabled"] else "停止"))
        warning = _ufw_reconcile()
        return _panel_state(msg, ok, warning=warning)
    except Exception as e:
        return _panel_state("操作失败：%s" % e, False)

def _limit_port_rule(rule, base):
    """Recognise explicit IPv4 input rules including UFW's TCP ranges and multiports."""
    if not base or rule['direction'] != 'IN' or '(v6)' in rule['to'] or '(v6)' in rule['from']:
        return False
    return node_firewall.covers_port(rule['to'], base, 'tcp')


def _limit_access(state, rules, *, routes=False):
    info = limit_firewall.status()
    info['running'] = _limit_on()
    base = info['base']
    info['allowed'] = []
    info['allow_all'] = False
    for rule in rules:
        if _limit_port_rule(rule, base):
            rule['limit_shared'] = base
            if rule['action'] in ('ALLOW', 'LIMIT'):
                info['allowed'].append(rule['from'])
                if (rule['action'] == 'ALLOW' and rule['from'] == 'Anywhere'
                        and rule['to'] in (str(base), f'{base}/tcp')):
                    info['allow_all'] = True
    info['ufw'] = state
    if routes and base:
        # Reading the local NAT rules verifies the mapping, not external reachability.
        info['entries'] = None
        try:
            output = subprocess.run(['iptables', '-w', '2', '-t', 'nat', '-S'],
                                    text=True, capture_output=True, check=True, timeout=4).stdout
            jump = '-A PREROUTING -j HUILANGREDIR' in output.splitlines()
            entries = re.findall(r'^-A HUILANGREDIR -p tcp (?:-m tcp )?--dport (\d+) '
                                 r'-j REDIRECT --to-ports (\d+)$', output, re.M)
            info['entries'] = [int(p) for p, dest in entries if int(dest) == base] if jump else []
        except (OSError, subprocess.SubprocessError):
            info['warning'] = (info['warning'] + ' 无法核对本机入口转发规则').strip()
    return info


@panel.route('/firewall/limit', methods=['POST'])
@admin_api
@_serialized_ufw
def limit_access():
    state, rules = _ufw_state()
    return jsonify(ok=True, limit=_limit_access(state, rules, routes=True), current_ip=request.remote_addr or '')


@panel.route('/firewall/limit/change', methods=['POST'])
@admin_api
def limit_access_change():
    data = _admin_data(flags=('confirm', 'confirm_all', 'start'))
    action, source = data.get('action'), data.get('source', '')
    if (action not in ('enable', 'disable') or not isinstance(source, str) or data.get('confirm') is not True
            or (data.get('start') and action != 'enable')):
        raise ValueError('请确认所有租户的访问范围变更')
    msg = _switch_limit(True if data.get('start') else None, data)
    return jsonify(ok=True, msg=msg)


UFW_NOTICE = Path('/opt/huilang/main/ufw-setup-warning')
LIMIT_SWITCH_LOCK = '/run/huilang-limit-switch.lock'


@panel.route("/firewall/list", methods=["POST"])
@admin_api
def firewall_list():
    state, rules = _ufw_state()
    limit = _limit_access(state, rules)
    try:
        warning = UFW_NOTICE.read_text(encoding='utf-8')[:500] if state != 'active' else ''
    except OSError:
        warning = ''
    blocked = [r.get('from', '') for r in rules
               if r.get('direction') == 'IN' and r.get('action') in ('DENY', 'REJECT')]
    return jsonify(ok=True, state=state, ufw_off=state != 'active', rules=rules, limit=limit,
                   setup_warning=warning, current_ip=request.remote_addr or '', panel_port=_panel_port(),
                   blocked_locations=access_log.locations(blocked))


def _panel_ufw_setup(*, preview, expected=None):
    import fcntl
    # Use the same outer lock as _switch_limit. Starting a tenant can itself
    # trigger a node sync, so never take the UFW lock first.
    with open(LIMIT_SWITCH_LOCK, 'a') as switch:
        fcntl.flock(switch, fcntl.LOCK_EX)
        with node_firewall.lock():
            try:
                port = ufw_setup.live_panel_port(request.environ.get('SERVER_PORT'))
                result = ufw_setup.configure(port, fresh=False, preview=preview, expected=expected)
            except ufw_setup.ERRORS as exc:
                raise RuntimeError(ufw_setup.failure_reason(exc)) from exc
            if not preview:
                try:
                    UFW_NOTICE.unlink(missing_ok=True)
                except OSError:
                    app.logger.warning('Cannot remove previous UFW notice')
            return result


@panel.route('/firewall/enable/preview', methods=['POST'])
@admin_api
def firewall_enable_preview():
    if _admin_data():
        raise ValueError('启用检查不接受自定义参数')
    return jsonify(ok=True, plan=_panel_ufw_setup(preview=True))


@panel.route('/firewall/enable', methods=['POST'])
@admin_api
def firewall_enable():
    data = _admin_data(flags=('confirm',))
    plan = data.get('plan')
    if (set(data) != {'confirm', 'plan'} or data['confirm'] is not True or
            not isinstance(plan, str) or not plan or len(plan) > 4096):
        raise ValueError('请先检查并确认 UFW 放行范围')
    msg = _panel_ufw_setup(preview=False, expected=plan)
    try:
        _request_firewall_save()
    except (OSError, subprocess.SubprocessError):
        msg += ' 即时快照未能启动，请检查防火墙快照服务。'
    return jsonify(ok=True, msg=msg + ' 请另开 SSH 会话验证连接，并核对节点端口。')


@panel.route('/firewall/reconcile', methods=['POST'])
@admin_api
@_reserve_node
def firewall_reconcile():
    warning = _ufw_reconcile()
    requested = _limit_on() and os.path.isdir(LIMIT_DATA_DIR)
    if requested:
        with tempfile.NamedTemporaryFile(dir=LIMIT_DATA_DIR, delete=False) as tmp:
            os.fchmod(tmp.fileno(), 0o660)
        os.replace(tmp.name, os.path.join(LIMIT_DATA_DIR, '.sync-ports'))
    return jsonify(ok=not warning, msg=(warning or '主面板节点规则已核对。') +
                   ('租户节点将在下次采集时核对。' if requested else ''))


@panel.route('/firewall/listeners', methods=['POST'])
@admin_api
def firewall_listeners():
    # Local sockets only. A listening socket is not necessarily reachable from the Internet.
    output = subprocess.run(['ss', '-H', '-lntu'], timeout=5, check=True,
                            text=True, capture_output=True).stdout
    listeners = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ('udp', 'tcp'):
            continue
        address, _, port = fields[4].rpartition(':')
        if port.isdigit():
            listeners.add((int(port), fields[0], address))
    return jsonify(ok=True, listeners=[dict(port=p, proto=proto, address=a)
                                       for p, proto, a in sorted(listeners)])


@panel.route('/firewall/block', methods=['POST'])
@admin_api
@_serialized_ufw
def firewall_block():
    ip = fail2ban_admin.validate_ban_ip(request.form.get('ip', ''), request.remote_addr or '')
    _ufw_rules_list()
    _ufw_run(['insert', '1', 'deny', 'from', ip, 'to', 'any'])
    return jsonify(ok=True, msg='已添加 UFW 黑名单规则')

@panel.route("/firewall/allow", methods=["POST"])
@admin_api
@_serialized_ufw
def firewall_allow():
    try:
        port = (request.form.get("port") or "").strip()
        proto = (request.form.get("proto") or "tcp").strip().lower()
        ip = (request.form.get("ip") or "").strip()
        if ip:
            ip = str(ipaddress.ip_network(ip, strict=False)) if '/' in ip else str(ipaddress.ip_address(ip))
        if proto not in ('tcp', 'udp', 'both'):
            raise ValueError('协议无效')
        if not port:
            raise RuntimeError("请填写端口")
        port = int(port)
        if not 1 <= port <= 65535:
            raise RuntimeError("端口必须在 1-65535")
        _ufw_rules_list()
        args = ["allow"]
        if ip:
            if proto == "both":
                for pr in ("tcp", "udp"):
                    _ufw_run(["allow", "from", ip, "to", "any", "port", str(port), "proto", pr])
                return jsonify({"ok": True, "msg": "已放行 %s → 端口 %s (tcp+udp)" % (ip, port)})
            args += ["from", ip, "to", "any", "port", str(port), "proto", proto]
        else:
            if proto == "both":
                for pr in ("tcp", "udp"):
                    _ufw_run(["allow", "%d/%s" % (port, pr)])
                return jsonify({"ok": True, "msg": "已放行端口 %s (tcp+udp)" % port})
            args.append("%d/%s" % (port, proto))
        _ufw_run(args)
        return jsonify({"ok": True, "msg": "已放行 %s" % ("%s → %s/%s" % (ip, port, proto) if ip else "端口 %s" % port)})
    except Exception as e:
        return jsonify({"ok": False, "msg": "添加规则失败：%s" % e})

@panel.route("/firewall/delete", methods=["POST"])
@admin_api
@_serialized_ufw
def firewall_delete():
    try:
        num = (request.form.get("num") or "").strip()
        if not num.isdigit():
            raise RuntimeError("缺少规则编号")
        num = int(num)
        rules = _ufw_rules_list()
        target = _require_current_rule(rules, num)
        if target['action'] in ('ALLOW', 'LIMIT'):
            base = limit_firewall.status()['base']
            if _limit_port_rule(target, base) and request.form.get('confirm_limit') != str(base):
                raise ValueError('这是租户共享端口的放行规则，删除可能影响所有租户，请刷新后确认')
        current_ip = request.remote_addr or ""
        panel_port = _panel_port()
        if not _panel_access_after_delete(current_ip, panel_port, rules, num):
            raise RuntimeError(
                "已拒绝删除：移除规则 #%d 会导致当前 IP（%s）无法访问面板（端口 %d）。"
                "如确需删除，请先「放行当前 IP 到面板端口」。" % (num, current_ip, panel_port))
        _ufw_run(["--force", "delete", str(num)])
        return jsonify({"ok": True, "msg": "已删除规则 #%d" % num})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)})

@panel.route("/firewall/comment", methods=["POST"])
@admin_api
@_serialized_ufw
def firewall_comment():
    """修改规则备注。ufw 对「端口/协议/来源」相同的规则执行 "Rule updated"，
    会原地替换 comment（v4/v6 一起），因此不会出现端口空窗，也不需要删旧规则。"""
    try:
        num = (request.form.get("num") or "").strip()
        comment = (request.form.get("comment") or "").strip()
        if not num.isdigit():
            raise RuntimeError("缺少规则编号")
        num = int(num)
        # 备注限制：单行、去引号、长度上限（ufw 的 comment 不能含换行）
        comment = re.sub(r"[\r\n\t\"']", "", comment)[:60].strip()
        rules = _ufw_rules_list()
        target = _require_current_rule(rules, num)
        if (target.get("action") or "").upper() != "ALLOW" or target.get("direction") != "IN":
            raise RuntimeError("只能给入站 ALLOW 规则添加备注")
        to = target.get("to") or ""
        src = target.get("from") or ""
        if "(v6)" in to:
            raise RuntimeError("v6 镜像规则不支持备注，请修改对应的 v4 规则")
        parts = to.split("/")
        port = parts[0].strip()
        proto = parts[1].strip() if len(parts) > 1 else ""
        if not port.isdigit():
            raise RuntimeError("该规则不是端口规则，暂不支持备注")
        if comment == (target.get("comment") or ""):
            return jsonify({"ok": True, "msg": "备注未变化"})

        args = ["allow"]
        if src in ("", "Anywhere", "Anywhere (v6)"):
            args.append(port + ("/" + proto if proto else ""))
        else:
            args += ["from", src, "to", "any", "port", port]
            if proto:
                args += ["proto", proto]
        if comment:
            args += ["comment", comment]
        _ufw_run(args)

        # 校验备注确实写进去了（重复规则较多时 ufw 可能只更新其中一条）
        check = _ufw_rules_list() or []
        now = next((r for r in check
                    if r.get("to") == to and (r.get("from") or "") == src
                    and (r.get("action") or "").upper() == "ALLOW"), None)
        if now is None or (now.get("comment") or "") != comment:
            raise RuntimeError("备注未能写入（该规则可能存在重复项）")
        return jsonify({"ok": True, "msg": "备注已更新"})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)})

@panel.route("/status", methods=["POST"])
@login_required
def status():
    return jsonify(dict(gather_status(), clock=timezone_admin.status()))


@panel.route('/status/speed', methods=['POST'])
@admin_api
def status_speed():
    if 'span' in request.args:
        data = _speed_history.window(time.monotonic(), request.args)
    else:
        data = _network_snapshot(request.args.get('since'), include_history=True)
    data['sample_interval'] = billing.settings()['sample_interval']
    data['warning'] = ' '.join(filter(None, (data.get('warning'), _meter_warning)))
    response = jsonify(ok=True, **data)
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@panel.route('/speed/settings', methods=['POST'])
@admin_api
def speed_settings():
    data = _admin_data()
    _speed_archive.change(data)
    message = {'get': '', 'save': '网速监控设置已保存',
               'clear': '已清空网速历史，后台将回收存档空间，计费流量不变。'}[data['action']]
    response = jsonify(ok=True, message=message,
                       **_speed_archive.status(Path(LIMIT_DATA_DIR) / 'speed.sqlite3'))
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@panel.route('/nic/settings', methods=['POST'])
@admin_api
def nic_settings():
    response = jsonify(ok=True, **_network_snapshot(settings=_admin_data()))
    response.headers['Cache-Control'] = 'private, no-store'
    return response


def _hy2_units():
    """主面板管理的 hysteria2 节点单元名（huilang-hysteria@<id>）。"""
    return ["huilang-hysteria@%s" % n.get("id") for n in load_hy2_nodes() if n.get("id")]

@panel.route("/restart_xray", methods=["POST"])
@login_required
def restart_xray():
    try:
        subprocess.Popen(["systemctl", "restart", XRAY_SERVICE_NAME],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return jsonify({"ok": True, "err": ""})
    except Exception as e:
        return jsonify({"ok": False, "err": str(e)})

@panel.route("/restart_hy2", methods=["POST"])
@login_required
def restart_hy2():
    try:
        units = _hy2_units()
        if not units:
            return jsonify({"ok": False, "err": "没有 hysteria2 节点"})
        for u in units:
            subprocess.Popen(["systemctl", "restart", u],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return jsonify({"ok": True, "err": "", "units": units})
    except Exception as e:
        return jsonify({"ok": False, "err": str(e)})

@panel.route("/")
@login_required
def index():
    flash_msg = session.pop("flash_msg", None)
    flash_type = session.pop("flash_type", None)
    html, _ = _render_panel(flash_msg, flash_type)
    return html

def _render_panel(flash_msg, flash_type, patch_name=None):
    panel_username = (_auth()[0] or "")
    intervals = billing.settings()
    try:
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)

        inbounds = cfg.get("inbounds", [])
        real_nodes = real_node_inbounds(inbounds)
        _real_inbounds = [ib for _, ib in real_nodes]
        disabled_all = load_disabled()
        disabled_inb = load_disabled_inbounds()
        paused_ports = {d.get("port") for d in disabled_inb}

        traffic = traffic_store.read_totals()
        per_node = {} if patch_name is not None else traffic_store.read_nodes()

        nodes = []
        nodes_json = []
        disabled_vless = [ib for ib in disabled_inb
                          if is_real_node(ib) and ib.get("protocol", "").lower() == "vless"]
        _vless_ports = sorted(
            [ib.get("port") for _, ib in real_nodes if ib.get("protocol") == "vless"]
            + [ib.get("port") for ib in disabled_vless])
        _vless_rank = {p: i + 1 for i, p in enumerate(_vless_ports)}
        _node_iter = list(real_nodes) + [(-1, ib) for ib in disabled_vless]
        for display_idx, (orig_idx, inbound) in enumerate(_node_iter):
            stream = inbound.get("streamSettings", {}) or {}
            reality = stream.get("realitySettings", {}) or {}
            port = inbound.get("port")
            network_raw = (stream.get("network") or "tcp").lower()
            if reality:
                sec = "reality"
            elif stream.get("tlsSettings"):
                sec = "tls"
            else:
                sec = "none"
            first_client = (inbound.get("settings", {}).get("clients") or [{}])[0] or {}
            nodes.append({
                "idx": display_idx + 1,
                "tag": inbound.get('tag', ''),
                **_traffic_view(per_node.get('vless:' + str(inbound.get('tag', '')), {})),
                "idx0": orig_idx,
                "protocol": inbound.get("protocol", "-").upper(),
                "port": port,
                "network": network_raw.upper(),
                "security": {"reality": "REALITY", "tls": "TLS", "none": "无"}.get(sec, sec),
                "sni": (reality.get("serverNames") or ["-"])[0],
                "dest": reality.get("dest", "-"),
                "remark": inbound.get("ui_remark", "") or "",
                "seq_name": (inbound.get("ui_remark") or "").strip() or ("VLESS-REALITY %d" % _vless_rank.get(port, 0)),
                "status": "paused" if (port in paused_ports or orig_idx < 0) else "running",
                "protected": inbound_is_protected(port),
            })
            if orig_idx < 0:
                continue
            nodes_json.append({
                "port": port,
                "seq_name": nodes[-1]['seq_name'],
                "remark": inbound.get("ui_remark", "") or "",
                "security": sec,
                "network": network_raw,
                "sni": (reality.get("serverNames") or [""])[0] or "",
                "dest": reality.get("dest", "") or "",
                "client_id": first_client.get("id", "") or "",
                "private_key": reality.get("privateKey", "") or "",
                "public_key": stream.get("ui_public_key", "") or "",
                "protected": inbound_is_protected(port),
            })

        hy2_nodes_raw = load_hy2_nodes()
        hy2_nodes = []
        hy2_json = []
        for i, h in enumerate(hy2_nodes_raw):
            stats_listen = (h.get("stats") or {}).get("listen", "") or ""
            stats_port = stats_listen.rsplit(":", 1)[-1] if stats_listen else ""
            protected = h.get("id") in PROTECTED_HY2_IDS
            hy2_nodes.append({
                "id": h.get("id"),
                **_traffic_view(per_node.get('hy2:' + str(h.get('id')), {})),
                "name": h.get("name"),
                "seq_name": h.get("name") or ("hy%d" % (i + 1)),
                "port": h.get("port"),
                "security": (h.get("security") or "tls").upper(),
                "network": (h.get("network") or "UDP").upper(),
                "sni": h.get("sni") or "-",
                "enabled": h.get("enabled", True),
                "awaiting_user": not h.get('users'),
                "protected": protected,
            })
            hy2_json.append({
                "id": h.get("id"),
                "name": h.get("name"),
                "seq_name": h.get("name") or ("hy%d" % (i + 1)),
                "port": h.get("port"),
                "masquerade": h.get("masquerade", ""),
                "sni": h.get("sni", ""),
                "stats_port": stats_port,
                "protected": protected,
                "kind": "hy2",
                "key": h.get("id"),
            })

        data = get_users()
        users_recs = data["users"]
        hy2_by_id = {h.get("id"): h for h in hy2_nodes_raw}
        clients = []
        for u in users_recs:
            uname = u.get("name")
            if patch_name is not None and uname != patch_name:
                continue
            t = _usage_of(traffic, uname)
            try:
                qv = _user_quota_view(u, traffic)
            except Exception:
                qv = {}
            if u.get("disabled"):
                status, status_label = "paused", "已暂停"
            elif qv.get("expired"):
                status, status_label = "expired", "已到期"
            elif qv.get("exhausted"):
                status, status_label = "exhausted", "已用尽"
            else:
                status, status_label = "running", "运行中"
            row = {
                "type": "user", "id": uname, "label": uname,
                **_traffic_view(t, include_bytes=True),
                "status": status, "status_label": status_label,
                "manual_disabled": bool(u.get("disabled")),
                "quota_bytes": int(u.get("quota_bytes") or 0),
                "quota_gb": qv.get("quota_gb", 0),
                "quota_h": qv.get("quota_h", "不限"),
                "used_h": qv.get("used_h", human_bytes(t["up"] + t["down"])),
                "used_gb": qv.get("used_gb", 0),
                "remaining_h": qv.get("remaining_h", "不限"),
                "pct": qv.get("pct", 0),
                "expiry": qv.get("expiry", "不限时"),
                "expired": bool(qv.get("expired")),
                "exhausted": bool(qv.get("exhausted")),
                "reset_note": qv.get("reset_note", ""),
                "last_reset": qv.get("last_reset", ""),
                "next_reset": qv.get("next_reset", ""),
                "next_quota_gb": qv.get("next_quota_gb"),
                "renewal_gb": qv.get("renewal_gb"),
                "renewal_dates": qv.get("renewal_dates") or {},
                "revision": qv.get("revision", ""),
                "reset_day": qv.get("reset_day"),
                "reset_time": qv.get("reset_time"),
                "has_hy2": False,
                "has_vless": False,
                "is_admin": bool(uname in ADMIN_USERS),
                "nodes": [],
            }
            for b in u.get("bindings", []):
                if b.get("proto") == "vless":
                    port = b.get("node")
                    ib = next((x for x in _real_inbounds if int(x.get("port", 0)) == int(port)), None)
                    if ib is None:
                        continue
                    row["has_vless"] = True
                    _vlabel = (ib.get("ui_remark") or "").strip() or ("VLESS-REALITY %d" % _vless_rank.get(int(port), 0))
                    row["nodes"].append({
                        "kind": "vless", "key": port, "port": port,
                        "label": _vlabel,
                        "title": _vlabel + (" · :%d" % port),
                        "protected": inbound_is_protected(port),
                    })
                elif b.get("proto") == "hy2":
                    h = hy2_by_id.get(str(b.get("node")))
                    if h is None:
                        continue
                    row["has_hy2"] = True
                    hname = h.get("name") or h.get("id") or "-"
                    hport = h.get("port")
                    protected = h.get("id") in PROTECTED_HY2_IDS
                    seq = next((x.get("seq_name") for x in hy2_nodes
                                if x.get("id") == h.get("id")), None)
                    row["nodes"].append({
                        "kind": "hy2", "key": h.get("id"), "node_id": h.get("id"),
                        "port": hport,
                        "label": seq or hname,
                        "title": (seq or hname) + (" · :%s" % hport if hport else ""),
                        "protected": protected,
                    })
            clients.append(row)

        if patch_name is not None:
            waiting = [h['id'] for h in hy2_nodes if h['awaiting_user']]
            return render_template_string(USER_PANEL_HTML, clients=clients), len(users_recs), waiting
        html = render_template_string(
            PANEL_HTML, ok=True, error=None, **intervals,
            flash_msg=flash_msg, flash_type=flash_type,
            nodes=nodes,
            hy2_nodes=hy2_nodes,
            nodes_json=json.dumps(nodes_json, ensure_ascii=False),
            hy2_json=json.dumps(hy2_json, ensure_ascii=False),
            clients=clients,
            perf=_performance_form_state(),
            perf_ipv6=_performance_ipv6_status(),
            ip_info=_home_ip_info(),
            tenants=_limit_view(), protocol_labels=TENANT_PROTOCOLS,
            limit_on=_limit_on(),
            last_update=clock.stamp(time.time()), server_zone=clock.zone_name(),
            panel_username=panel_username, version=panel_update.CURRENT,
            reality_sites=node_template.sites(NODE_TEMPLATE_PATH),
        )
        return html, {"nodes": nodes_json, "hy2": hy2_json}
    except Exception as e:
        if patch_name is not None:
            raise
        html = render_template_string(PANEL_HTML, ok=False, error=f"{e}", **intervals, server_zone=clock.zone_name(),
                                      flash_msg=flash_msg, flash_type=flash_type,
                                      nodes=[], hy2_nodes=[], protocol_labels=TENANT_PROTOCOLS,
                                      nodes_json="[]", hy2_json="[]", clients=[], tenants=[],
                                      perf=_performance_form_state(),
                                      perf_ipv6=_performance_ipv6_status(),
                                      ip_info=_home_ip_info(),
                                      panel_username=panel_username, version=panel_update.CURRENT,
                                      reality_sites=node_template.sites(NODE_TEMPLATE_PATH))
        return html, {"nodes": [], "hy2": []}

def _revoke_delegations(*, all_sessions=False):
    owner = session.get('delegate_owner')
    if not owner and not all_sessions:
        return
    try:
        panel_auth.revoke_delegations(LIMIT_TENANTS_PATH, None if all_sessions else owner)
    except (OSError, ValueError, TypeError, AttributeError):
        app.logger.error('Could not revoke tenant delegations; automatic expiry still applies')


@panel.route('/admin/view/<tid>', methods=['POST'])
@admin_api
def admin_view(tid):
    """Issue a single-use, tenant-bound handoff, never a tenant password or session."""
    actor = _auth()[0]
    if session.get('logged_in') is not True or not actor or not request.is_secure:
        return jsonify(ok=False, msg='请通过 HTTPS 重新登录管理面板'), 403
    if not _limit_on():
        raise ValueError('租户服务未启用')
    # Never deliver a credential to a hostname taken from an incoming Host header.
    host = subscriptions.server_host(_server_addr())
    ticket = secrets.token_hex(32)
    owner = session.setdefault('delegate_owner', secrets.token_hex(24))
    def issue(ts):
        if not _current_login():  # A reset may have completed while waiting for the tenant lock.
            raise ValueError('账号已变更，请重新登录')
        t = next((x for x in ts if x.get('id') == tid), None)
        if t is None:
            raise ValueError('租户不存在')
        path = t.get('path', '')
        addr = _limit_login_url(host, t.get('panel_port'), path)
        if not addr or not re.fullmatch(r'[a-zA-Z0-9_-]+', path):
            raise ValueError('请检查服务器地址及租户入口配置')
        target = addr[:-len('login')] + 'manage/'
        now = time.time()
        grants = {k: v for k, v in t.get('admin_grants', {}).items() if v['expires'] > now}
        if len(grants) >= 32:
            raise ValueError('当前打开的授权过多，请退出不用的页面或稍后重试')
        grants[hashlib.sha256(ticket.encode()).hexdigest()] = dict(
            role='admin', kind='ticket', actor=actor, owner=owner, tenant=tid,
            origin=request.host_url.rstrip('/'), target=target, expires=now + 60)
        t['admin_grants'] = grants
        return target + 'enter'
    ok, action = _limit_update(issue)
    if not ok:
        raise ValueError(action)
    app.logger.warning('HUILANG-DELEGATION %s', json.dumps(dict(
        actor=actor, tenant=tid, action='issue', ip=request.remote_addr)))
    return jsonify(ok=True, action=action, ticket=ticket)


@panel.route('/admin/usage', methods=['POST'])
@admin_api
def admin_usage():
    data = _admin_data(flags=('include_bytes',))
    scope = data.get('scope')
    if scope == 'tenants':
        rows = {t['id']: billing.admin_usage(t, human_bytes) for t in _limit_load()}
        return jsonify(ok=True, rows=rows, zone=clock.zone_name())
    elif scope in ('vless', 'hy2'):
        values = traffic_store.read_nodes()
        prefix = scope + ':'
        rows = {key[len(prefix):]: _traffic_view(row) for key, row in values.items() if key.startswith(prefix)}
    elif scope == 'users':
        values = traffic_store.read_totals()
        rows = {u['name']: _traffic_view(_usage_of(values, u['name']), include_bytes=data.get('include_bytes') is True)
                for u in get_users()['users']}
    else:
        raise ValueError('无效的流量视图')
    return jsonify(ok=True, rows=rows)


@panel.route('/admin/billing', methods=['POST'])
@admin_api
def admin_billing():
    flags = request.form.getlist('show_tenant_totals')
    if flags and flags not in (['0'], ['1']):
        raise ValueError('无效的租户流量显示设置')
    show = flags == ['1'] if flags else billing.settings()['show_tenant_totals']
    billing.save(request.form.get('interval'), request.form.get('sample_interval', 1),
                 show_tenant_totals=show)
    return _panel_state('流量统计设置已保存，租户累计上传和下载已%s。' % ('显示' if show else '隐藏'))


@panel.route('/admin/performance', methods=['POST'])
@admin_api
def admin_performance():
    old = performance.settings()

    def pick(name):
        values = request.form.getlist(name)
        if len(values) > 1:
            raise ValueError('无效的性能优化设置')
        return values[0] if values else None

    bbr_raw = pick('bbr')
    if bbr_raw in (None, '0'):
        bbr = False
    elif bbr_raw == '1':
        bbr = True
    else:
        raise ValueError('无效的性能优化设置')

    gogc_raw = pick('gogc')
    if gogc_raw in (None, '0', '50'):
        gogc = 50
    elif gogc_raw == '1':
        gogc = 100
    elif gogc_raw and gogc_raw.isdigit() and int(gogc_raw) in performance.GOGC_VALUES:
        gogc = int(gogc_raw)
    else:
        raise ValueError('无效的性能优化设置')

    sniffing_raw = pick('sniffing_off')
    if sniffing_raw in (None, '0'):
        sniffing_off = False
    elif sniffing_raw == '1':
        sniffing_off = True
    else:
        raise ValueError('无效的性能优化设置')

    ipv6_raw = pick('ipv6')
    if ipv6_raw is None:
        ipv6 = old['ipv6']
    elif ipv6_raw == '0':
        ipv6 = False
    elif ipv6_raw == '1':
        ipv6 = True
    else:
        raise ValueError('无效的性能优化设置')

    new = {'bbr': bbr, 'gogc': gogc, 'sniffing_off': sniffing_off, 'ipv6': ipv6}
    if new == old:
        return _panel_state('性能优化设置未变化')

    attempted = set()
    try:
        performance.save(**new)
        if new['bbr'] != old['bbr']:
            attempted.add('bbr')
            performance.apply_bbr(new['bbr'])
        if new['gogc'] != old['gogc']:
            attempted.add('gogc')
            performance.apply_gogc(new['gogc'])
        if new['sniffing_off'] != old['sniffing_off']:
            attempted.add('sniffing')
            _main_config_set_sniffing(not new['sniffing_off'])
        if 'sniffing' in attempted:
            try:
                _touch_limit_sync_marker()
            except OSError as exc:
                app.logger.warning('Performance sniffing sync marker failed: %s', exc)
        if new['ipv6'] != old['ipv6']:
            attempted.add('ipv6')
            performance.apply_ipv6(new['ipv6'])
            try:
                nginx_sites.refresh_managed_configs()
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError('IPv6 已切换，但刷新 Nginx 监听配置失败：%s' % exc) from exc
    except Exception as exc:
        rollback_errors = []
        try:
            performance.save(**old)
        except Exception as rollback_exc:
            rollback_errors.append('保存设置：%s' % rollback_exc)
        if 'bbr' in attempted:
            try:
                performance.apply_bbr(old['bbr'])
            except Exception as rollback_exc:
                rollback_errors.append('BBR：%s' % rollback_exc)
        if 'gogc' in attempted:
            try:
                performance.apply_gogc(old['gogc'])
            except Exception as rollback_exc:
                rollback_errors.append('GOGC：%s' % rollback_exc)
        if 'sniffing' in attempted:
            try:
                _main_config_set_sniffing(not old['sniffing_off'])
            except Exception as rollback_exc:
                rollback_errors.append('嗅探：%s' % rollback_exc)
            try:
                _touch_limit_sync_marker()
            except OSError as marker_exc:
                app.logger.warning('Performance rollback sync marker failed: %s', marker_exc)
        if 'ipv6' in attempted:
            try:
                performance.apply_ipv6(old['ipv6'])
                nginx_sites.refresh_managed_configs()
            except Exception as rollback_exc:
                rollback_errors.append('IPv6：%s' % rollback_exc)
        suffix = ('；恢复时失败：' + '，'.join(rollback_errors)) if rollback_errors else ''
        raise RuntimeError('性能优化设置应用失败：%s%s' % (exc, suffix)) from exc

    changed = []
    if new['bbr'] != old['bbr']:
        changed.append('BBR ' + ('已开启' if new['bbr'] else '已关闭'))
    if new['gogc'] != old['gogc']:
        changed.append('GOGC ' + (
            '已设为 %d' % new['gogc'] if new['gogc'] != 50 else '已恢复 50'
        ))
    if new['sniffing_off'] != old['sniffing_off']:
        changed.append('嗅探 ' + ('已关闭' if new['sniffing_off'] else '已开启'))
    if new['ipv6'] != old['ipv6']:
        changed.append('IPv6 ' + ('已启用' if new['ipv6'] else '已禁用'))
    message = '性能优化设置已保存'
    if changed:
        message += '：' + '，'.join(changed)
    return _panel_state(message + '。')


@panel.route('/vps/history', methods=['POST'])
@admin_api
def vps_history():
    _admin_data()
    return jsonify(ok=True, ipv6=_vps_ipv6_allowed(), **vps_test.history())


@panel.route('/vps/clear', methods=['POST'])
@admin_api
def vps_clear():
    data = _admin_data()
    kind = data.get('kind')
    if kind not in ('line', 'speed', 'unlock'):
        raise ValueError('无效的历史记录类型')
    vps_test.clear_history(kind)
    return jsonify(ok=True, ipv6=_vps_ipv6_allowed(), **vps_test.history())


@panel.route('/vps/line', methods=['POST'])
@admin_api
def vps_line():
    data = _admin_data()
    action = data.get('action', 'run')
    if action == 'history':
        return jsonify(ok=True, ipv6=_vps_ipv6_allowed(), line=vps_test.history('line'))
    if action != 'run':
        raise ValueError('无效的线路测试操作')
    families = data.get('families', '4,6')
    if not isinstance(families, str):
        families = str(families)
    result = vps_test.run_line(families, _vps_ipv6_allowed())
    return jsonify(ok=True, result=result, line=vps_test.history('line'))


@panel.route('/vps/speed', methods=['POST'])
@admin_api
def vps_speed():
    data = _admin_data()
    if data.get('action', 'run') != 'run':
        raise ValueError('无效的测速操作')
    family = str(data.get('family', '4'))
    result = vps_test.run_speed(family, _vps_ipv6_allowed())
    return jsonify(ok=True, result=result, speed=vps_test.history('speed'))


@panel.route('/vps/unlock', methods=['POST'])
@admin_api
def vps_unlock():
    data = _admin_data()
    if data.get('action', 'run') != 'run':
        raise ValueError('无效的 IP 解锁检测操作')
    family = str(data.get('family', '4'))
    result = vps_test.run_unlock(family, _vps_ipv6_allowed())
    return jsonify(ok=True, result=result, unlock=vps_test.history('unlock'))


@panel.route("/admin/add", methods=["POST"])
@admin_api
def admin_add():
    name = (request.form.get("name") or "").strip()
    allowed = _protocols_from_form()
    limits = _tenant_limits({}, from_form=True)
    if len(name) > 60 or not name.isprintable():
        return _panel_state('请填写 1–60 个可见字符作为租户名称', ok=False)
    q = billing.quota_bytes(request.form.get('quota_gb'))
    expected_zone = request.form.get('expected_zone', clock.zone_name())
    _check_zone(expected_zone)
    term = billing.validity(request.form.get('validity', 'unlimited'), request.form.get('until'))
    if not name:
        return _panel_state('请填写租户名称', ok=False)
    base_port = _limit_panel_port()
    made = {}
    def _mut(ts):
        _check_zone(expected_zone)
        if any(x.get("name") == name for x in ts):
            raise RuntimeError("租户名称已存在")
        pp = _alloc_panel_port(ts, base_port)
        if not pp:
            raise RuntimeError("无可用随机端口")
        tp = "p" + secrets.token_hex(5)
        user = "u" + secrets.token_hex(3)
        pw = _gen_pw(12)
        ts.append({"id": secrets.token_hex(6), "name": name, "path": tp, "user": user, "panel_port": pp,
                   "pass": pw, "allowed_protocols": allowed, "node_limits": limits,
                   "show_node_stats": False,
                   "pass_hash": hashlib.sha256(pw.encode()).hexdigest(),
                   "quota_bytes": q, "used_up": 0, "used_down": 0, "last_up": 0, "last_down": 0,
                   "retired_up": 0, "retired_down": 0,
                   "exhausted": False, "enabled": True, "vless": [], "hy2": [],
                   "created": datetime.datetime.now(clock.zone()).isoformat(timespec="seconds")})
        billing.set_validity(ts[-1], term)
        made.update(port=pp, user=user, pw=pw, tp=tp)
    ok, err = _limit_update(_mut, sync_ports=True)
    if not ok:
        return _panel_state("创建失败：%s" % err, ok=False)
    addr = _limit_login_url(_limit_host(), made['port'], made['tp'])
    return _panel_state("已创建租户 %s\n面板: %s\n账号: %s\n密码: %s（请立即保存）"
                        % (name, addr or '请检查服务器地址', made['user'], made['pw']), warning=err)

@panel.route('/admin/protocols/<tid>', methods=['POST'])
@admin_api
def admin_protocols(tid):
    allowed = _protocols_from_form()
    def update(ts):
        tenant = next((t for t in ts if t.get('id') == tid), None)
        if tenant is None:
            raise ValueError('租户不存在')
        tenant['node_limits'] = _tenant_limits(tenant, from_form=True)
        tenant['allowed_protocols'] = allowed
    ok, err = _limit_update(update)
    return _panel_state('已更新创建权限，已有节点不受影响' if ok else '修改权限失败：%s' % err, ok=ok)


@panel.route('/admin/node_stats/<tid>', methods=['POST'])
@admin_api
def admin_node_stats(tid):
    values = request.form.getlist('show_node_stats')
    if len(values) != 1 or values[0] not in ('0', '1'):
        raise ValueError('无效的节点显示设置')
    show = values[0] == '1'
    def update(ts):
        tenant = next((t for t in ts if t.get('id') == tid), None)
        if tenant is None:
            raise ValueError('租户不存在')
        tenant['show_node_stats'] = show
    ok, err = _limit_update(update)
    return _panel_state(('已开启' if show else '已关闭') + '该租户的节点流量与速率显示' if ok else '修改节点显示失败：%s' % err, ok=ok)


@panel.route("/admin/reset/<tid>", methods=["POST"])
@admin_api
def admin_reset(tid):
    def _mut(ts):
        for t in ts:
            if t.get("id") == tid:
                if not billing.apply_due(t):
                    billing.reset_usage(t)
                return
        raise RuntimeError("未找到该租户")
    ok, err = _limit_update(_mut)
    if ok:
        return _panel_state("已清零该租户的上传和下载用量", ok=True)
    return _panel_state("重置失败：%s" % err, ok=False)

@panel.route("/admin/setquota/<tid>", methods=["POST"])
@admin_api
def admin_setquota(tid):
    q = billing.quota_bytes(request.form.get('quota_gb'))
    next_q = billing.quota_bytes(request.form['next_quota_gb']) if 'next_quota_gb' in request.form else None
    # Older clients and quota-only edits must never extend or clear the deadline.
    expected_zone = request.form.get('expected_zone', clock.zone_name())
    _check_zone(expected_zone)
    mode = request.form.get('validity', 'keep')
    term = None if mode == 'keep' else billing.validity(mode, request.form.get('until'))
    renewal = request.form.get('renewal', 'keep')
    renewal_at = monthly_day = monthly_time = None
    if 'renewal_day' in request.form or 'renewal_time' in request.form:
        monthly_day = request.form.get('renewal_day')
        monthly_time = request.form.get('renewal_time')
    elif renewal == 'date':
        renewal_at = billing.renewal_time(request.form.get('renewal_at'))
    expected = request.form.get('revision')
    def _mut(ts):
        _check_zone(expected_zone)
        for t in ts:
            if t.get("id") == tid:
                return billing.adjust_quota(t, q, term, renewal, expected, next_quota=next_q,
                                            renewal_at=renewal_at, monthly_day=monthly_day,
                                            monthly_time=monthly_time)
        raise RuntimeError("未找到该租户")
    ok, message = _limit_update(_mut)
    if ok:
        return _panel_state(message, ok=True)
    return _panel_state("调整失败：%s" % message, ok=False)


@panel.route("/user/quota/<name>", methods=["POST"])
@admin_api
@_node_write
def user_quota(name):
    try:
        expected_zone = request.form.get("expected_zone", clock.zone_name())
        _check_zone(expected_zone)
        quota_text = (request.form.get("quota_gb") or "").strip()
        q = 0 if quota_text in ("", "0") else billing.quota_bytes(quota_text)
        next_q = None
        if "next_quota_gb" in request.form:
            next_text = (request.form.get("next_quota_gb") or "").strip()
            if next_text not in ("", "0"):
                next_q = billing.quota_bytes(next_text)
        mode = request.form.get("validity", "keep")
        term = None if mode == "keep" else billing.validity(mode, request.form.get("until"))
        renewal = request.form.get("renewal", "keep")
        renewal_at = monthly_day = monthly_time = None
        if "renewal_day" in request.form or "renewal_time" in request.form:
            monthly_day = request.form.get("renewal_day")
            monthly_time = request.form.get("renewal_time")
        elif renewal == "date":
            renewal_at = billing.renewal_time(request.form.get("renewal_at"))
        expected = request.form.get("revision")
        data = get_users()
        rec = next((u for u in data["users"] if u.get("name") == name), None)
        if rec is None:
            raise RuntimeError("未找到用户 %s" % name)
        _check_zone(expected_zone)
        _settle_before_change()
        view = _user_quota_record(rec, traffic_store.read_totals())
        before_epoch = int(view.get("meter_epoch") or 0)
        message = billing.adjust_quota(
            view, q, term, renewal, expected, next_quota=next_q,
            renewal_at=renewal_at, monthly_day=monthly_day, monthly_time=monthly_time,
        )
        reset = int(view.get("meter_epoch") or 0) != before_epoch
        _merge_user_quota_fields(rec, view)
        rec["quota_blocked"] = bool(billing.expired(view) or billing.exhausted(view))
        ok, err = _apply_user_change(data["users"])
        if reset:
            _clear_user_traffic(name)
        if not ok:
            return _panel_state("用户配额已保存，但 %s" % err, False)
        return _panel_state(message, True)
    except Exception as exc:
        return _panel_state("调整失败：%s" % exc, False)


@panel.route("/admin/delete/<tid>", methods=["POST"])
@admin_api
def admin_delete(tid):
    def _mut(ts):
        n = len(ts)
        ts[:] = [t for t in ts if t.get("id") != tid]
        if len(ts) == n:
            raise RuntimeError("未找到该租户")
    ok, err = _limit_update(_mut, sync_ports=True)
    if ok:
        try:
            login_retention.inspect_records(Path(LIMIT_DATA_DIR) / 'login_lock.json', clean=True, removed_tenant=tid)
        except (ValueError, OSError):
            err = '；'.join(filter(None, [err, '历史登录记录未清理，请检查磁盘清理页']))
        return _panel_state("已删除租户，其节点将自动清理。", warning=err)
    return _panel_state("删除失败：%s" % err, ok=False)

@panel.route("/admin/limit_toggle", methods=["POST"])
@admin_api
def admin_limit_toggle():
    if request.form.getlist('on') not in (['1'], ['0']):
        raise ValueError('请明确选择开启或暂停租户服务')
    on = request.form.get("on") == "1"
    if on and request.form.getlist('ufw') not in ([], ['active'], ['inactive']):
        raise ValueError('请刷新后重新确认 UFW 状态')
    msg = _switch_limit(on, expected_ufw=request.form.get('ufw', 'active'))
    if not on:
        warning = _reserve_node(_ufw_reconcile)()
        return jsonify(ok=True, msg=msg + (warning or ''))
    # A failed check must not report a successful service start as a failed switch.
    try:
        access = _limit_access(*_ufw_state())
        return jsonify(ok=True, msg=msg, limit=access)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return jsonify(ok=True, msg='租户服务已开启，暂时无法核对防火墙，请重试检查')


def _panel_state(msg, ok=True, warning=None):
    warning = warning or g.get('node_warning')
    if request.form.get('_request_id') and request.endpoint in ('panel.user_add', 'panel.user_delete', 'panel.user_toggle'):
        name = (request.view_args or {}).get('name') or request.form.get('name', '').strip()
        html, count, waiting = _render_panel(None, None, patch_name=name)
        return jsonify(ok=ok, msg=msg, userPatch=html, name=name, count=count, hy2Waiting=waiting, warning=warning)
    html, js = _render_panel(None, None)
    return jsonify({"ok": ok, "msg": msg, "html": html, "warning": warning,
                    "nodes": js["nodes"], "hy2": js["hy2"]})


def _apps_body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError('无效的请求参数')
    return data


_COMPONENT_JOBS = {
    'nginx': ('install_nginx', 'uninstall_nginx', '安装 Nginx', '卸载 Nginx'),
    'docker': ('install_docker', 'uninstall_docker', '安装 Docker', '卸载 Docker'),
    'fail2ban': ('install_fail2ban', 'uninstall_fail2ban', '安装 Fail2ban', '卸载 Fail2ban'),
}


def _component_action(endpoint, installing):
    data = _apps_body()
    if set(data) != {'component'} or data.get('component') not in _COMPONENT_JOBS:
        raise ValueError('不支持的组件')
    install_kind, uninstall_kind, install_label, uninstall_label = _COMPONENT_JOBS[data['component']]
    label = install_label if installing else uninstall_label
    job = component_jobs.submit(install_kind if installing else uninstall_kind, {})
    active = job['status'] in ('queued', 'running')
    return jsonify(ok=True, job=component_jobs.public_job(job),
                   msg=(label + '任务已开始，请稍候…') if active else '组件任务已结束，请刷新状态')


@panel.route('/components/install', methods=['POST'])
@admin_api
def components_install():
    return _component_action('install', True)


@panel.route('/components/uninstall', methods=['POST'])
@admin_api
def components_uninstall():
    return _component_action('uninstall', False)


@panel.route('/components/job/log', methods=['POST'])
@admin_api
def components_job_log():
    data = _apps_body()
    if set(data) != {'id'}:
        raise ValueError('无效的任务 ID')
    job, log = component_jobs.job_log(data['id'])
    return jsonify(ok=True, job=job, log=log)


@panel.route('/sites/status', methods=['POST'])
@admin_api
def sites_status():
    nginx = nginx_sites.component()
    sites, sites_error = [], ''
    try:
        sites = nginx_sites.load_sites()
    except (RuntimeError, ValueError) as exc:
        sites_error = str(exc)
    certs, certs_error = [], ''
    try:
        certs = site_cert_admin.list_certs()
        domains = sorted(nginx_sites.enabled_domains())
    except (RuntimeError, ValueError) as exc:
        certs_error = str(exc)
        domains = []
    jobs = component_jobs.list_jobs(kinds=('install_nginx', 'uninstall_nginx', 'domain_cert_issue',
                                           'domain_cert_renew'), limit=12)
    return jsonify(ok=True, nginx=nginx, sites=sites, sites_error=sites_error,
                   certs=certs, certs_error=certs_error, domains=domains,
                   firewall=nginx_sites.firewall_summary(),
                   timer=site_cert_admin.timer_status(), acme=site_cert_admin.acme_installed(),
                   jobs=jobs)


@panel.route('/sites/save', methods=['POST'])
@admin_api
def sites_save():
    return jsonify(ok=True, msg=nginx_sites.save_site(_apps_body()))


@panel.route('/sites/delete', methods=['POST'])
@admin_api
def sites_delete():
    data = _apps_body()
    if set(data) != {'id'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=nginx_sites.delete_site(data['id']))


@panel.route('/sites/toggle', methods=['POST'])
@admin_api
def sites_toggle():
    data = _apps_body()
    if set(data) != {'id', 'enabled'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=nginx_sites.toggle_site(data['id'], data['enabled']))


@panel.route('/sites/open-ports', methods=['POST'])
@admin_api
def sites_open_ports():
    if _apps_body():
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=nginx_sites.ensure_web_ports())


@panel.route('/certs/request', methods=['POST'])
@admin_api
def certs_request():
    data = _apps_body()
    if set(data) != {'domains'}:
        raise ValueError('无效的请求参数')
    record = site_cert_admin.request_cert(data['domains'])
    job = component_jobs.submit('domain_cert_issue', {'id': record['id']})
    return jsonify(ok=True, id=record['id'], job=component_jobs.public_job(job),
                   msg='证书申请任务已开始，可在下方查看进度')


@panel.route('/certs/renew', methods=['POST'])
@admin_api
def certs_renew():
    data = _apps_body()
    if set(data) != {'id'}:
        raise ValueError('无效的请求参数')
    if not any(item['id'] == data['id'] for item in site_cert_admin.list_certs()):
        raise ValueError('域名证书不存在')
    job = component_jobs.submit('domain_cert_renew', {'id': data['id']})
    return jsonify(ok=True, job=component_jobs.public_job(job), msg='续期检查任务已开始，可在下方查看进度')


@panel.route('/certs/delete', methods=['POST'])
@admin_api
def certs_delete():
    data = _apps_body()
    if set(data) != {'id'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=site_cert_admin.delete_cert(data['id']))


@panel.route('/docker/status', methods=['POST'])
@admin_api
def docker_status():
    docker = docker_admin.component()
    containers, images, errors = [], [], []
    if docker.get('installed'):
        try:
            containers = docker_admin.containers()
            images = docker_admin.images()
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
    jobs = component_jobs.list_jobs(
        kinds=('install_docker', 'uninstall_docker', 'docker_pull', 'docker_run',
               'docker_compose_up', 'docker_compose_down'),
        limit=12)
    projects = docker_admin.compose_projects()
    for project in projects:
        project['updated'] = clock.stamp(project['updated_at'])
    return jsonify(ok=True, docker=docker, containers=containers, images=images,
                   projects=projects, errors=errors, jobs=jobs)


@panel.route('/docker/container', methods=['POST'])
@admin_api
def docker_container():
    data = _apps_body()
    if set(data) != {'action', 'id'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=docker_admin.container_action(data['action'], data['id']))


@panel.route('/docker/logs', methods=['POST'])
@admin_api
def docker_logs():
    data = _apps_body()
    if not {'id'} <= set(data) <= {'id', 'tail'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, **docker_admin.container_logs(data['id'], data.get('tail', 200)))


@panel.route('/docker/terminal/open', methods=['POST'])
@admin_api
def docker_terminal_open():
    data = _apps_body()
    if set(data) != {'id'}:
        raise ValueError('无效的请求参数')
    session = docker_terminal.open_terminal(data['id'])
    return jsonify(ok=True, session=session)


@panel.route('/docker/terminal/input', methods=['POST'])
@admin_api
def docker_terminal_input():
    data = _apps_body()
    keys = set(data)
    if not {'session', 'text'} <= keys or keys - {'session', 'text', 'enter'}:
        raise ValueError('无效的请求参数')
    if 'enter' in data and type(data['enter']) is not bool:
        raise ValueError('无效的请求参数')
    docker_terminal.terminal_input(data['session'], data['text'], enter=data.get('enter', True))
    return jsonify(ok=True)


@panel.route('/docker/terminal/poll', methods=['POST'])
@admin_api
def docker_terminal_poll():
    data = _apps_body()
    keys = set(data)
    if 'session' not in keys or keys - {'session', 'since'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, **docker_terminal.terminal_poll(data['session'], data.get('since', 0)))


@panel.route('/docker/terminal/close', methods=['POST'])
@admin_api
def docker_terminal_close():
    data = _apps_body()
    if set(data) != {'session'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=docker_terminal.close_terminal(data['session']))


@panel.route('/docker/pull', methods=['POST'])
@admin_api
def docker_pull():
    data = _apps_body()
    if set(data) != {'image'}:
        raise ValueError('无效的请求参数')
    image = docker_admin.validate_image(data['image'])
    job = component_jobs.submit('docker_pull', {'image': image})
    return jsonify(ok=True, job=component_jobs.public_job(job), msg='镜像拉取任务已开始，请稍候…')


@panel.route('/docker/run', methods=['POST'])
@admin_api
def docker_run():
    config = docker_admin.validate_run(_apps_body())
    job = component_jobs.submit('docker_run', config)
    return jsonify(ok=True, job=component_jobs.public_job(job), msg='容器创建任务已开始，请稍候…')


@panel.route('/docker/service', methods=['POST'])
@admin_api
def docker_service():
    data = _apps_body()
    if set(data) != {'action'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=docker_admin.service_action(data['action']))


@panel.route('/docker/compose', methods=['POST'])
@admin_api
def docker_compose():
    data = _apps_body()
    if not {'action', 'name'} <= set(data) <= {'action', 'name', 'content'}:
        raise ValueError('无效的请求参数')
    action, name = data['action'], data['name']
    if action == 'up':
        if 'content' in data:
            msg = docker_admin.save_compose(name, data['content'])
        else:
            docker_admin.compose_read(name)
            msg = '已读取保存的 Compose 文件'
        job = component_jobs.submit('docker_compose_up', {'name': name})
        return jsonify(ok=True, job=component_jobs.public_job(job), msg=msg + '，正在后台部署…')
    if action == 'down':
        if 'content' in data:
            raise ValueError('停止项目时不需要提交 Compose 内容')
        docker_admin.compose_read(name)
        job = component_jobs.submit('docker_compose_down', {'name': name})
        return jsonify(ok=True, job=component_jobs.public_job(job), msg='正在后台停止并移除容器…')
    raise ValueError('不支持的 Compose 操作')


@panel.route('/docker/compose/read', methods=['POST'])
@admin_api
def docker_compose_read():
    data = _apps_body()
    if set(data) != {'name'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, name=data['name'], content=docker_admin.compose_read(data['name']))



@panel.route('/files/list', methods=['POST'])
@admin_api
def files_list():
    data = _apps_body()
    if set(data) != {'path'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, **file_manager.list_dir(data['path']))


@panel.route('/files/tree', methods=['POST'])
@admin_api
def files_tree():
    data = _apps_body()
    if set(data) != {'path'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, **file_manager.list_tree(data['path']))


@panel.route('/files/read', methods=['POST'])
@admin_api
def files_read():
    data = _apps_body()
    if set(data) != {'path'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, **file_manager.read_file(data['path']))


@panel.route('/files/write', methods=['POST'])
@admin_api
def files_write():
    data = _apps_body()
    if not {'path', 'content'} <= set(data) <= {'path', 'content', 'overwrite'}:
        raise ValueError('无效的请求参数')
    overwrite = data.get('overwrite', True)
    if type(overwrite) is not bool:
        raise ValueError('无效的请求参数')
    msg = file_manager.write_file(data['path'], data['content'], overwrite=overwrite)
    return jsonify(ok=True, msg=msg)


@panel.route('/files/mkdir', methods=['POST'])
@admin_api
def files_mkdir():
    data = _apps_body()
    if set(data) != {'path'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=file_manager.make_dir(data['path']))


@panel.route('/files/rename', methods=['POST'])
@admin_api
def files_rename():
    data = _apps_body()
    if set(data) != {'from', 'to'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=file_manager.rename_path(data['from'], data['to']))


@panel.route('/files/delete', methods=['POST'])
@admin_api
def files_delete():
    data = _apps_body()
    if set(data) != {'path'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=file_manager.delete_path(data['path']))


@panel.route('/files/download', methods=['POST'])
@admin_api
def files_download():
    data = _apps_body()
    if set(data) != {'path'}:
        raise ValueError('无效的请求参数')
    path = file_manager.file_for_download(data['path'])
    return send_file(path, as_attachment=True, download_name=os.path.basename(path), max_age=0)


@panel.route('/files/upload', methods=['POST'])
@admin_api
def files_upload():
    files = request.files.getlist('files')
    if not files:
        raise ValueError('请选择要上传的文件')
    if request.content_length and request.content_length > 40 * 1024 * 1024:
        raise ValueError('上传内容过大（最大 32 MB）')
    directory = request.form.get('path', '')
    saved = []
    for upload in files:
        if not upload.filename:
            continue
        saved.append(file_manager.store_upload(directory, upload.filename, upload.stream))
    if not saved:
        raise ValueError('请选择要上传的文件')
    return jsonify(ok=True, msg='已上传 %d 个文件' % len(saved))


@panel.route('/terminal/open', methods=['POST'])
@admin_api
def host_terminal_open():
    if _apps_body():
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, session=host_terminal.open_terminal())


@panel.route('/terminal/input', methods=['POST'])
@admin_api
def host_terminal_input():
    data = _apps_body()
    keys = set(data)
    if not {'session', 'text'} <= keys or keys - {'session', 'text', 'enter'}:
        raise ValueError('无效的请求参数')
    if 'enter' in data and type(data['enter']) is not bool:
        raise ValueError('无效的请求参数')
    host_terminal.terminal_input(data['session'], data['text'], enter=data.get('enter', True))
    return jsonify(ok=True)


@panel.route('/terminal/poll', methods=['POST'])
@admin_api
def host_terminal_poll():
    data = _apps_body()
    keys = set(data)
    if 'session' not in keys or keys - {'session', 'since'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, **host_terminal.terminal_poll(data['session'], data.get('since', 0)))


@panel.route('/terminal/close', methods=['POST'])
@admin_api
def host_terminal_close():
    data = _apps_body()
    if set(data) != {'session'}:
        raise ValueError('无效的请求参数')
    return jsonify(ok=True, msg=host_terminal.close_terminal(data['session']))


@panel.route('/resources/status', methods=['POST'])
@admin_api
def resources_status():
    data = _apps_body()
    if set(data) - {'sort', 'order', 'limit'}:
        raise ValueError('无效的请求参数')
    result = resource_monitor.status(data.get('sort', 'cpu'), data.get('order', 'desc'),
                                     data.get('limit', resource_monitor.LIMIT_DEFAULT))
    return jsonify(ok=True, **result)


app.register_blueprint(panel)

_METER_PATH = '/run/huilang-meter/tenant.json'
_meter_warning = ''


def _settle_before_change():
    """Called under the main configuration lock, before changing any bindings."""
    ports = traffic_store.main_ports()
    if ports:
        rows = nft_meter.read_only()
        traffic_store.settle_ports(ports, {owner: (gen, up, down)
                                          for owner, gen, up, down in rows.values()})


def _tenant_ports():
    if os.path.exists(LIMIT_PAUSED_FILE) or not os.path.isdir(LIMIT_DATA_DIR):
        return {}
    ports = {}
    for t in _limit_load(strict=True):
        # Include the final frame at expiry. The tenant worker persists the
        # hold before shutting listeners down and clears enabled at that point.
        if not t.get('enabled', True) or billing.exhausted(t) or t.get('expired'):
            continue
        for _, kind, _, port, owner in port_usage.tenant_nodes(t):
            key = ('tcp' if kind == 'vless' else 'udp', port)
            if not node_firewall.tenant_port(port) or key in ports:
                raise ValueError('租户节点端口无效或重复')
            ports[key] = owner
    return ports


@_reserve_node
def _port_tick(meter, policy):
    """One privileged read for both panels; never expose main rows to limit."""
    global _meter_warning
    if not os.path.exists(USERS_PATH):
        get_users()  # Migrate pre-users.json installations, never replace a damaged file.
    main = traffic_store.main_ports()
    tenants = _tenant_ports()
    if main.keys() & tenants.keys():
        raise ValueError('主面板与租户的节点端口重复')
    owners = {key: row[0] for key, row in main.items()}
    owners.update(tenants)
    at = time.monotonic()
    rows = nft_meter.snapshot(owners)
    if rows.keys() != owners.keys() or any(rows[key][0] != owner for key, owner in owners.items()):
        raise ValueError('端口计数器归属异常')
    samples = {owner: (gen, up, down) for owner, gen, up, down in rows.values()}
    if len(samples) != len(owners) or not all(map(port_usage.valid_sample, samples.values())):
        raise ValueError('端口计数器不完整')
    live = (at, {owner: samples[owner] for owner in tenants.values()}, False)
    due = meter.due(at, samples, policy['interval'])
    if due:
        traffic_store.settle_ports(main, samples)
    if tenants or meter.had_tenants:
        import grp
        port_usage.publish(_METER_PATH, grp.getgrnam('limitpanel').gr_gid,
                           live, live if due else meter.settled)
    meter.commit(live, samples, due)
    _meter_warning = ('部分主面板端口由多人共用或无法确认用户，仅累计节点流量，未分摊给个人。'
                      if any(row[2] is None for row in main.values()) else '')


def _meter_loop():
    global _meter_warning
    meter = port_usage.Cadence()
    next_user_sync = 0.0
    while True:
        start = time.monotonic()
        policy = billing.settings()
        try:
            _port_tick(meter, policy)
        except Exception:
            if _meter_warning != port_usage.UNAVAILABLE:
                app.logger.exception('Port metering failed; keeping last committed baselines')
            _meter_warning = port_usage.UNAVAILABLE
            if meter.had_tenants:
                try:
                    import grp
                    port_usage.publish(_METER_PATH, grp.getgrnam('limitpanel').gr_gid,
                                       (start, {}, True), meter.settled)
                except (KeyError, OSError):
                    pass  # A stale frame also becomes unavailable on the reader.
        if time.monotonic() >= next_user_sync:
            try:
                _sync_user_quotas()
            except Exception:
                app.logger.exception('Main user quota sync failed')
            next_user_sync = time.monotonic() + 5
        time.sleep(max(.1, policy['sample_interval'] - (time.monotonic() - start)))


# Background traffic collector: only the worker that wins the flock keeps
# running, so traffic is counted exactly once even with several gunicorn workers.
def _start_collector():
    import fcntl
    lockf = open("/usr/local/etc/xray/.collector.lock", "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lockf.close()
        return
    # Reconciliation can block on UFW; never delay traffic metering with it.
    threading.Thread(target=_firewall_loop, daemon=True).start()
    _meter_loop()

def _firewall_loop():
    sync = _reserve_node(_ufw_reconcile)
    while True:
        try:
            sync()
        except Exception:
            app.logger.exception('Background node port check failed')
        time.sleep(60)


_collector = threading.Thread(target=_start_collector, daemon=True)
_collector.start()
_speed_archive.start()
threading.Thread(target=_speed_loop, name='nic-speed', daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=14325)
