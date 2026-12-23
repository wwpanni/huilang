#!/bin/bash
# HuiLang limit (multi-tenant) panel deployer (fresh install or in-place update).
# Creates the non-root `limitpanel` user, the root `huilang-limit-helper`, the panel
# files, a fallback self-signed TLS cert and the systemd units. Idempotent: re-running
# keeps the existing tenants, port and certs.
# See README.md.
set -e

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

BASE=/opt/huilang/limit
DATA=$BASE/data
UNIT_DIR=/etc/systemd/system
FRESH=1
[ -f "$BASE/app.py" ] && FRESH=0
# Never treat a partial repair or an upgrade as permission to broaden access.
NEW_PORT=0
if [ "$FRESH" = 1 ] && [ ! -e "$UNIT_DIR/huilang-limit.service" ] && \
   [ ! -e "$BASE/panel_port" ] && [ ! -e "$DATA/tenants.json" ]; then
    NEW_PORT=1
fi
SITES=(www.amazon.com www.microsoft.com www.bing.com www.apple.com www.cloudflare.com www.wikipedia.org www.samsung.com www.icloud.com)
MASQ="${HUILANG_MASQ:-${SITES[$(( 0x$(openssl rand -hex 2) % ${#SITES[@]} ))]}}"

echo "[*] ensure deps"
command -v gunicorn >/dev/null 2>&1 || pip3 install flask gunicorn >/dev/null 2>&1 || true
python3 -c "import flask" 2>/dev/null || pip3 install flask >/dev/null 2>&1 || true
getent group hysteria >/dev/null 2>&1 || groupadd -r hysteria
id hysteria >/dev/null 2>&1 || useradd -r -g hysteria -s /usr/sbin/nologin hysteria
getent group limitpanel >/dev/null 2>&1 || groupadd -r limitpanel
id limitpanel >/dev/null 2>&1 || useradd -r -g limitpanel -s /usr/sbin/nologin -d "$BASE" limitpanel
usermod -aG hysteria limitpanel 2>/dev/null || true

IP=$(curl -4 -sL --max-time 8 https://api.ipify.org 2>/dev/null | tr -d '[:space:]')

echo "[*] dirs + perms"
mkdir -p "$DATA" "$BASE/xray" "$BASE/hysteria/conf.d"
chown limitpanel:limitpanel "$BASE" "$BASE/xray"
chmod 755 "$BASE" "$BASE/xray"
chown limitpanel:limitpanel "$DATA"
chmod 2770 "$DATA"
# Create as the data owner, including on upgrades from the lockless format.
runuser -u limitpanel -- python3 -I - "$DATA/login_lock.json.lock" <<'LOGIN_LOCK'
import os, stat, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
info = os.fstat(fd)
if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
    raise SystemExit('Unsafe tenant login lock')
os.close(fd)
LOGIN_LOCK
# Preserve the lock inode on updates. Both panel users need to acquire it.
if [ ! -e "$DATA/.tenants.lock" ]; then
    install -m 0660 -o limitpanel -g limitpanel /dev/null "$DATA/.tenants.lock"
fi
chown limitpanel:hysteria "$BASE/hysteria" "$BASE/hysteria/conf.d"
chmod 2750 "$BASE/hysteria" "$BASE/hysteria/conf.d"
# Persist the public IP now so the panel never needs to query an external
# service at runtime. The panel falls back to "SERVER_IP" if this is absent.
if [[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "$IP" > "$BASE/server_ip"
    chown limitpanel:limitpanel "$BASE/server_ip"
    chmod 644 "$BASE/server_ip"
fi

echo "[*] app files"
install -m 0644 "$SCRIPT_DIR/VERSION" "$BASE/VERSION"
install -m 0644 "$SCRIPT_DIR/../web/mobile.css" "$BASE/mobile.css"
install -m 0644 "$SCRIPT_DIR/../web/"{login.html,theme.js,brand.svg,ui.css,tenant.css,tenant.html,tenant.js} "$BASE/"
install -m 0644 "$SCRIPT_DIR/../web/"{speed_chart.js,speed_chart.css} "$BASE/"
install -m 0644 "$SCRIPT_DIR/../lib/"{speed_history.py,speed_store.py} "$BASE/"
install -m 0644 "$SCRIPT_DIR/../lib/node_firewall.py" "$BASE/node_firewall.py"
install -m 0644 "$SCRIPT_DIR/../lib/huilang_time.py" "$BASE/huilang_time.py"
install -m 0644 "$SCRIPT_DIR/../lib/access_log.py" "$BASE/access_log.py"
install -m 0644 "$SCRIPT_DIR/../lib/billing.py" "$BASE/billing.py"
install -m 0644 "$SCRIPT_DIR/../lib/login_retention.py" "$BASE/login_retention.py"
install -m 0644 "$SCRIPT_DIR/../lib/subscriptions.py" "$SCRIPT_DIR/../web/subscriptions.js" "$SCRIPT_DIR/../web/subscriptions.html" "$BASE/"
install -m 0644 "$SCRIPT_DIR/../lib/node_template.py" "$BASE/node_template.py"
install -m 0644 "$SCRIPT_DIR/../lib/performance.py" "$BASE/performance.py"
install -m 0644 "$SCRIPT_DIR/live_speed.py" "$SCRIPT_DIR/../lib/port_usage.py" "$BASE/"
cp "$SCRIPT_DIR/app.py" "$BASE/app.py"
cp "$SCRIPT_DIR/traffic_store.py" "$BASE/traffic_store.py"
cp "$SCRIPT_DIR/base.css" "$BASE/base.css"
chown limitpanel:limitpanel "$BASE/app.py" "$BASE/traffic_store.py" "$BASE/base.css"
chmod 640 "$BASE/app.py" "$BASE/traffic_store.py" "$BASE/base.css"

echo "[*] privileged helper"
install -d -m 755 /usr/local/libexec/huilang
install -m 0600 "$SCRIPT_DIR/../lib/node_firewall.py" /usr/local/libexec/huilang/node_firewall.py
install -m 0600 "$SCRIPT_DIR/../lib/nft_meter.py" /usr/local/libexec/huilang/nft_meter.py
install -m 755 "$SCRIPT_DIR/huilang-limit-helper.py" /usr/local/libexec/huilang/huilang-limit-helper.py

echo "[*] secret key"
if [ ! -f "$BASE/secret_key" ]; then openssl rand -hex 32 > "$BASE/secret_key"; fi
chown limitpanel:limitpanel "$BASE/secret_key"
chmod 600 "$BASE/secret_key"

echo "[*] hysteria self-signed cert"
if [ ! -f "$BASE/hysteria/server.crt" ]; then
    openssl req -x509 -nodes -newkey ec:<(openssl ecparam -name prime256v1) \
        -keyout "$BASE/hysteria/server.key" -out "$BASE/hysteria/server.crt" \
        -subj "/CN=${MASQ}" -days 36500 >/dev/null 2>&1
fi
chown limitpanel:hysteria "$BASE/hysteria/server.key" "$BASE/hysteria/server.crt" 2>/dev/null || true
chmod 640 "$BASE/hysteria/server.key" "$BASE/hysteria/server.crt" 2>/dev/null || true

echo "[*] panel fallback self-signed TLS cert"
if [ ! -f "$BASE/tls.crt" ]; then
    SAN_IP="${IP:-localhost}"
    openssl req -x509 -nodes -newkey rsa:2048 \
        -keyout "$BASE/tls.key" -out "$BASE/tls.crt" \
        -days 3650 -subj "/CN=${SAN_IP}" \
        -addext "subjectAltName=IP:${SAN_IP},DNS:localhost" >/dev/null 2>&1 || \
    openssl req -x509 -nodes -newkey rsa:2048 \
        -keyout "$BASE/tls.key" -out "$BASE/tls.crt" \
        -days 3650 -subj "/CN=${SAN_IP}" >/dev/null 2>&1 || true
fi
chown limitpanel:limitpanel "$BASE/tls.key" "$BASE/tls.crt" 2>/dev/null || true
chmod 600 "$BASE/tls.key" 2>/dev/null || true
chmod 644 "$BASE/tls.crt" 2>/dev/null || true

echo "[*] seed tenants.json"
[ -f "$DATA/tenants.json" ] || echo '{"tenants": []}' > "$DATA/tenants.json"
chown limitpanel:limitpanel "$DATA/tenants.json" 2>/dev/null || true
chmod 660 "$DATA/tenants.json" 2>/dev/null || true

echo "[*] migrate away from the shared huilang-limit-xray config"
# each tenant now gets its own xray process + config (<tid>.json), written by the panel
rm -f "$BASE/xray/config.json" 2>/dev/null || true

echo "[*] panel port"
if [ -f "$UNIT_DIR/huilang-limit.service" ]; then
    PORT=$(grep -oE -- '-b 0\.0\.0\.0:[0-9]+' "$UNIT_DIR/huilang-limit.service" | grep -oE '[0-9]+$')
fi
if [ -z "$PORT" ]; then
    while :; do
        P=$(( 50000 + 0x$(openssl rand -hex 4) % 10001 ))
        if ! ss -ltn 2>/dev/null | awk '{print $4}' | grep -q "[:.]${P}\$"; then PORT=$P; break; fi
    done
fi
echo "    panel port = $PORT"
echo "$PORT" > "$BASE/panel_port"
chown limitpanel:limitpanel "$BASE/panel_port"
chmod 644 "$BASE/panel_port"

echo "[*] systemd units"
sed "s/__PORT__/${PORT}/" "$SCRIPT_DIR/huilang-limit.service" > "$UNIT_DIR/huilang-limit.service"
cp "$SCRIPT_DIR/huilang-limit-xray@.service" "$UNIT_DIR/huilang-limit-xray@.service"
cp "$SCRIPT_DIR/huilang-limit-hysteria@.service" "$UNIT_DIR/huilang-limit-hysteria@.service"
cp "$SCRIPT_DIR/huilang-limit-helper.service" "$UNIT_DIR/huilang-limit-helper.service"
install -m 0644 "$SCRIPT_DIR/huilang-limit-firewall.service" "$UNIT_DIR/huilang-limit-firewall.service"
if [ -f "$UNIT_DIR/huilang-limit-xray.service" ]; then
    systemctl disable --now huilang-limit-xray >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/huilang-limit-xray.service"
fi
systemctl daemon-reload

echo "[*] start services"
systemctl enable huilang-limit-firewall.service
systemctl enable --now huilang-limit-helper >/dev/null 2>&1 || true
systemctl restart huilang-limit-helper
# Master switch: a fresh install starts PAUSED (OFF); an update keeps whatever
# state it had (a paused install stays paused, a running one is restarted).
if [ "$FRESH" -eq 1 ]; then
    echo "[*] fresh install: limit master switch defaults to OFF"
    echo "1" > "$BASE/.paused"
    chmod 644 "$BASE/.paused" 2>/dev/null || true
fi
# The panel now checks persisted quota holds before starting eligible instances.
# Remove any old boot links without interrupting active, in-quota connections.
mapfile -t instances < <(systemctl list-unit-files 'huilang-limit-xray@*' 'huilang-limit-hysteria@*' --state=enabled,enabled-runtime --no-legend --plain | awk '{print $1}')
if (( ${#instances[@]} )); then systemctl disable "${instances[@]}"; fi
if [ -e "$BASE/.paused" ]; then
    systemctl disable --now huilang-limit
    systemctl stop 'huilang-limit-xray@*.service' 'huilang-limit-hysteria@*.service'
    python3 -I /usr/local/libexec/huilang/huilang-limit-helper.py clear
    if [ "$NEW_PORT" = 1 ]; then
        python3 -I -B /opt/huilang/main/ufw_setup.py --install-tenant
    fi
    systemctl start huilang-limit-firewall.service
else
    systemctl enable huilang-limit
    systemctl restart huilang-limit
fi

echo "[*] tighten main panel perms (defense in depth)"
chmod 700 /opt/huilang/main 2>/dev/null || true
chmod 600 /opt/huilang/main/app.py /opt/huilang/main/traffic_store.py /opt/huilang/main/secret_key 2>/dev/null || true
rm -f /usr/local/etc/xray/config.json.bak* 2>/dev/null || true

[ -z "$IP" ] && IP="<SERVER_IP>"

echo ""
echo "=================================================="
echo "  HuiLang 多租户面板部署完成"
echo "=================================================="
echo "  huilang-limit-helper: $(systemctl is-active huilang-limit-helper)"
echo "  租户节点服务按需启动，空租户不会启动节点进程。"
echo "  huilang-limit: $(systemctl is-active huilang-limit)  (port ${PORT}, user limitpanel)"
echo "  租户登录使用主面板中复制的独立入口地址，不要直接访问共享端口 ${PORT}。"
echo "  云安全组请放行链接中的独立 TCP 入口；本机规则见「安全 → 防火墙」。"
echo "=================================================="
