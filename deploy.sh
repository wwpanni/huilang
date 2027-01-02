#!/bin/bash
# HuiLang main-panel deployer (fresh install or in-place update).
# Installs the shared Xray and Hysteria2 engines, certificates, systemd units
# and a web panel with hashed credentials. Nodes are created in the panel only.
# Re-running preserves existing data, port, path and credentials.
# See README.md.
set -e


RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Official Hysteria2 (github.com/apernet/hysteria) pinned release + SHA256 of the Linux binaries.
HYSTERIA_VER="app/v2.13.0"
HY_SHA_AMD64="907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691"
HY_SHA_ARM64="a68a61a84452ca250ce0368202521965ca9cc9d801a404f1dc9008ac6cf677a7"
HY_SHA_ARM="c75aa753fbe1a5263c266244285326ac7fe83617543cea00de2fc4bb79f89db6"

gen_cred() {
    local n="${1:-20}" s=""
    while [ "${#s}" -lt "$n" ]; do
        s="$s$(openssl rand -base64 48 | LC_ALL=C tr -dc 'A-Za-z0-9!@%^*_=+.-')"
    done
    printf '%s' "${s:0:$n}"
}

gen_port() {
    local lo="${1:-10000}" hi="${2:-65000}" r
    r=$(( 0x$(openssl rand -hex 4) ))
    echo $(( lo + r % (hi - lo + 1) ))
}

trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

panel_port_ok() {
    local p="$1"
    [[ "$p" =~ ^[1-9][0-9]*$ ]] || return 1
    [ "$p" -ge 1024 ] && [ "$p" -le 65535 ] || return 1
    case "$p" in
        80|443|9999|10085) return 1 ;;
    esac
    if [ "$p" -ge 10185 ] && [ "$p" -le 10999 ]; then return 1; fi
    return 0
}

port_in_use() {
    ss -ltn 2>/dev/null | awk 'NR>1 {print $4}' | grep -E "[:.]$1\$" >/dev/null
}

# The shared self-signed certificate's CN only; nodes choose their own SNI.
SITES=(
    # big tech, cloud and enterprise software
    www.microsoft.com www.bing.com www.cloudflare.com www.adobe.com www.oracle.com
    www.ibm.com www.cisco.com www.salesforce.com www.sap.com www.atlassian.com
    www.jetbrains.com www.autodesk.com
    # hardware and consumer electronics
    www.intel.com www.nvidia.com www.amd.com www.samsung.com www.sony.com www.lg.com
    www.lenovo.com www.dell.com www.hp.com
    # automotive
    www.tesla.com www.toyota.com www.honda.com www.bmw.com www.mercedes-benz.com
    www.volkswagen.com
    # retail and consumer brands
    www.walmart.com www.target.com www.costco.com www.homedepot.com www.bestbuy.com
    www.ikea.com www.nike.com www.adidas.com
    # travel
    www.booking.com www.airbnb.com www.expedia.com
    # industrial / healthcare
    www.siemens.com www.bosch.com www.philips.com
    # SaaS and developer tools
    www.zoom.us www.mongodb.com www.elastic.co www.gitlab.com www.docker.com
    # payments, marketplaces and gaming
    www.paypal.com www.ebay.com www.stripe.com www.xbox.com
)

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  HuiLang Deploy (Xray + Hysteria2)${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""

if [ "$(id -u)" -ne 0 ]; then
    echo -e "${RED}Error: Must run as root${NC}"
    exit 1
fi

# The interactive prompts and random defaults need openssl (credentials,
# paths, ports) and ss (port availability) before the main apt step below.
export DEBIAN_FRONTEND=noninteractive
if ! command -v openssl >/dev/null 2>&1 || ! command -v ss >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq openssl iproute2 >/dev/null 2>&1 || true
fi

RESET_FW=0
for a in "$@"; do [ "$a" = "--reset-firewall" ] && RESET_FW=1; done

UNIT_DIR=/etc/systemd/system
DEST=/opt/huilang/main
FRESH=1
if [ -f "$DEST/app.py" ] || [ -f "$DEST/panel_auth.json" ] || [ -f "$UNIT_DIR/huilang-main.service" ]; then
    FRESH=0
fi
if [ "$FRESH" -eq 0 ]; then
    echo -e "${YELLOW}[*] Existing installation detected - updating (data preserved)${NC}"
fi

# Credentials are only generated when there is no hashed auth file yet. On a
# fresh install (or a missing auth file) let the operator choose them; Enter
# keeps the random default. Existing installs keep their saved credentials.
AUTH_MISSING=0
[ -f "$DEST/panel_auth.json" ] || AUTH_MISSING=1
PANEL_USER=""
PANEL_PASS=""
if [ "$AUTH_MISSING" -eq 1 ]; then
    if [ -t 0 ]; then
        echo -e "${YELLOW}[*] 面板登录账号（直接回车使用随机值）${NC}"
        while :; do
            printf "  用户名: "
            if ! read -r INPUT_USER; then break; fi
            INPUT_USER="$(trim "$INPUT_USER")"
            if [ -z "$INPUT_USER" ]; then break; fi
            if [ "${#INPUT_USER}" -gt 64 ] || [[ "$INPUT_USER" == *[[:space:]]* ]] || [[ "$INPUT_USER" == *[[:cntrl:]]* ]]; then
                echo "  用户名不能超过 64 个字符，也不能包含空白或控制字符，请重新输入。"
                continue
            fi
            PANEL_USER="$INPUT_USER"
            break
        done
        while :; do
            printf "  密码（至少 8 位，输入时不显示；直接回车随机生成）: "
            if ! read -r -s INPUT_PASS; then printf '\n'; break; fi
            printf '\n'
            if [ -z "$INPUT_PASS" ]; then break; fi
            if [ "${#INPUT_PASS}" -lt 8 ]; then
                echo "  密码至少 8 位，请重新输入。"
                continue
            fi
            PANEL_PASS="$INPUT_PASS"
            break
        done
    fi
    [ -n "$PANEL_USER" ] || PANEL_USER=$(gen_cred 16)
    [ -n "$PANEL_PASS" ] || PANEL_PASS=$(gen_cred 20)
fi

if [ -f "$DEST/url_prefix" ]; then
    PANEL_PATH=$(cat "$DEST/url_prefix")
    echo -e "${YELLOW}[*] Existing panel path: ${PANEL_PATH}${NC}"
else
    PANEL_PATH=""
    if [ -t 0 ]; then
        while :; do
            printf "面板路径（一个路径段，例如 /panel；直接回车随机生成）: "
            if ! read -r INPUT_PATH; then break; fi
            INPUT_PATH="$(trim "$INPUT_PATH")"
            if [ -z "$INPUT_PATH" ]; then break; fi
            INPUT_PATH="${INPUT_PATH#/}"
            if [ "$INPUT_PATH" = sub ] || [ "$INPUT_PATH" = static ]; then
                echo '路径已用于订阅或静态资源，请更换。'
                continue
            fi
            if [ -n "$INPUT_PATH" ] && [ "${#INPUT_PATH}" -le 64 ] && [[ "$INPUT_PATH" =~ ^[A-Za-z0-9._-]+$ ]] && [ "$INPUT_PATH" != "." ] && [ "$INPUT_PATH" != ".." ]; then
                PANEL_PATH="/$INPUT_PATH"
                break
            fi
            echo "路径只能是一个路径段，只能包含字母、数字、点、下划线和短横线，且最长 64 个字符，请重新输入。"
        done
    fi
    if [ -z "$PANEL_PATH" ]; then
        PANEL_PATH="/$(openssl rand -hex 5)"
        echo -e "${YELLOW}[*] Random panel path: ${PANEL_PATH}${NC}"
    else
        echo -e "${YELLOW}[*] Panel path: ${PANEL_PATH}${NC}"
    fi
fi

PANEL_PORT=""
if [ -f "$UNIT_DIR/huilang-main.service" ]; then
    PANEL_PORT=$(grep -oE -- '-b 0\.0\.0\.0:[0-9]+' "$UNIT_DIR/huilang-main.service" | grep -oE '[0-9]+$' | head -n1)
fi
if [ -z "$PANEL_PORT" ]; then
    if [ -t 0 ]; then
        while :; do
            printf "面板端口（1024-65535，直接回车随机生成）: "
            if ! read -r INPUT_PORT; then break; fi
            INPUT_PORT="$(printf '%s' "$INPUT_PORT" | tr -d '[:space:]')"
            if [ -z "$INPUT_PORT" ]; then break; fi
            if panel_port_ok "$INPUT_PORT" && ! port_in_use "$INPUT_PORT"; then
                PANEL_PORT="$INPUT_PORT"
                break
            fi
            echo "端口必须是 1024-65535 之间、未被占用且不是系统保留端口；80、443、9999、10085、10185-10999 保留，请重新输入。"
        done
    fi
    if [ -z "$PANEL_PORT" ]; then
        while :; do
            PANEL_PORT=$(gen_port 10000 65000)
            panel_port_ok "$PANEL_PORT" || continue
            port_in_use "$PANEL_PORT" || break
        done
        echo -e "${YELLOW}[*] Random panel port: ${PANEL_PORT}${NC}"
    else
        echo -e "${YELLOW}[*] Panel port: ${PANEL_PORT}${NC}"
    fi
else
    echo -e "${YELLOW}[*] Existing panel port: ${PANEL_PORT}${NC}"
fi

echo -e "${YELLOW}[*] Detecting server IP...${NC}"
SERVER_IP=""
for url in "https://api.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
  SERVER_IP=$(curl -4 -sL --max-time 8 "$url" 2>/dev/null | tr -d '[:space:]')
  if [ -n "$SERVER_IP" ] && [[ "$SERVER_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    break
  fi
  SERVER_IP=""
done
[ -z "$SERVER_IP" ] && SERVER_IP="YOUR_SERVER_IP"
echo -e "${YELLOW}[*] Server IP: ${SERVER_IP}${NC}"

mkdir -p "$DEST"
if [ ! -f "$DEST/tls.crt" ]; then
    echo -e "${YELLOW}[*] Generating fallback self-signed panel certificate...${NC}"
    openssl req -x509 -nodes -newkey rsa:2048 \
        -keyout "$DEST/tls.key" -out "$DEST/tls.crt" \
        -days 3650 -subj "/CN=${SERVER_IP}" \
        -addext "subjectAltName=IP:${SERVER_IP},DNS:localhost" >/dev/null 2>&1 || \
    openssl req -x509 -nodes -newkey rsa:2048 \
        -keyout "$DEST/tls.key" -out "$DEST/tls.crt" \
        -days 3650 -subj "/CN=${SERVER_IP}" >/dev/null 2>&1 || true
    chmod 600 "$DEST/tls.key" 2>/dev/null || true
    chmod 644 "$DEST/tls.crt" 2>/dev/null || true
fi

echo -e "${YELLOW}[*] Installing dependencies...${NC}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-pip curl unzip ufw openssl socat iproute2 iputils-ping traceroute ca-certificates tzdata >/dev/null 2>&1
# Only the nft CLI is needed. Do not enable nftables.service or load nftables.conf.
command -v nft >/dev/null 2>&1 || apt-get install -y -qq --no-remove --no-install-recommends nftables
if ! /usr/bin/python3 -I -c 'from zoneinfo import ZoneInfo' 2>/dev/null; then
    /usr/bin/python3 -I -c 'from backports.zoneinfo import ZoneInfo' 2>/dev/null || \
        /usr/bin/python3 -m pip install 'backports.zoneinfo==0.2.1'
fi
# Optional offline databases. Never send visitor IPs to a network lookup service.
apt-get install -y -qq --no-remove --no-install-recommends geoip-database python3-geoip >/dev/null 2>&1 || \
    echo '[!] 系统源未提供传统 GeoIP 库，仍可使用本地 GeoLite2 数据库。'
apt-get install -y -qq --no-remove --no-install-recommends python3-maxminddb >/dev/null 2>&1 || \
    echo '[!] 未能安装 MMDB 读取模块，DB-IP 与 GeoLite2 城市库不可用，仍可读取访问日志。'
apt-get install -y -qq --no-remove --no-install-recommends python3-babel iso-codes >/dev/null 2>&1 || \
    echo '[!] 未能安装可选的地区名翻译库，部分归属地可能缺少中文名称。'
pip3 install flask gunicorn --break-system-packages >/dev/null 2>&1 || pip3 install flask gunicorn >/dev/null 2>&1

if [ ! -x /usr/local/bin/hysteria ]; then
echo -e "${YELLOW}[*] Installing Hysteria2 (apernet/hysteria ${HYSTERIA_VER}, checksum-verified)...${NC}"
HYSTERIA_ARCH=$(uname -m)
case "$HYSTERIA_ARCH" in
    x86_64)  HY_ARCH="amd64"; HY_SHA="${HY_SHA_AMD64}" ;;
    aarch64) HY_ARCH="arm64"; HY_SHA="${HY_SHA_ARM64}" ;;
    armv7l)  HY_ARCH="arm";   HY_SHA="${HY_SHA_ARM}" ;;
    *)       echo -e "${RED}Unsupported arch: $HYSTERIA_ARCH${NC}"; exit 1 ;;
esac
HY_URL="https://github.com/apernet/hysteria/releases/download/${HYSTERIA_VER}/hysteria-linux-${HY_ARCH}"
curl --proto '=https' --tlsv1.2 -SfL --retry 3 --retry-delay 2 "$HY_URL" -o /usr/local/bin/hysteria || true
if [ ! -s /usr/local/bin/hysteria ]; then
    echo -e "${RED}[!] Failed to download hysteria.${NC}"; exit 1
fi
HY_ACTUAL=$(sha256sum /usr/local/bin/hysteria | awk '{print $1}')
if [ -z "$HY_SHA" ] || [ "$HY_ACTUAL" != "$HY_SHA" ]; then
    echo -e "${RED}[!] Hysteria checksum mismatch for ${HY_ARCH} (expected '${HY_SHA}', got '${HY_ACTUAL}'). Aborting.${NC}"
    rm -f /usr/local/bin/hysteria
    exit 1
fi
echo -e "${GREEN}[*] Hysteria2 checksum verified (${HY_ARCH}).${NC}"
chmod +x /usr/local/bin/hysteria
fi

getent group hysteria >/dev/null 2>&1 || groupadd -r hysteria
id hysteria >/dev/null 2>&1 || useradd -r -g hysteria -s /bin/false hysteria
getent group xrayconf >/dev/null 2>&1 || groupadd -r xrayconf
getent group hy2main >/dev/null 2>&1 || groupadd -r hy2main
usermod -aG hy2main hysteria 2>/dev/null || true

mkdir -p /etc/hysteria/conf.d
if [ ! -f /etc/hysteria/server.crt ]; then
    MASQ="${HUILANG_MASQ:-${SITES[$(gen_port 0 $(( ${#SITES[@]} - 1 )))]}}"
    echo -e "${YELLOW}[*] Generating Hysteria2 self-signed certificate...${NC}"
    openssl req -x509 -nodes -newkey ec:<(openssl ecparam -name prime256v1) \
        -keyout /etc/hysteria/server.key \
        -out /etc/hysteria/server.crt \
        -subj "/CN=${MASQ}" -days 36500 >/dev/null 2>&1
fi

chown root:hy2main /etc/hysteria /etc/hysteria/conf.d /etc/hysteria/server.{key,crt}
chmod 750 /etc/hysteria /etc/hysteria/conf.d
chmod 640 /etc/hysteria/server.{key,crt}

# Seed the loopback API before the upstream installer can create a placeholder
# config. Never replace an operator's config, even if the panel itself is missing.
init_node_data() {
    local dir="$1"
    mkdir -p "$dir"
    # A missing users.json on older installs is significant: get_users() in
    # app.py must migrate the VLESS clients, disabled clients and HY2 bindings.
    if [ "$FRESH" -eq 1 ] && [ ! -e "$dir/config.json" ] && [ ! -e "$dir/hy2_nodes.json" ] &&
       [ ! -e "$dir/disabled_clients.json" ] && [ ! -e "$dir/disabled_inbounds.json" ] && [ ! -e "$dir/users.json" ]; then
        echo '{"users": []}' > "$dir/users.json"
    fi
    [ -e "$dir/hy2_nodes.json" ] || echo '[]' > "$dir/hy2_nodes.json"
    [ -e "$dir/disabled_clients.json" ] || echo '[]' > "$dir/disabled_clients.json"
    [ -e "$dir/disabled_inbounds.json" ] || echo '[]' > "$dir/disabled_inbounds.json"
    [ -e "$dir/traffic_totals.json" ] || echo '{}' > "$dir/traffic_totals.json"

    if [ ! -e "$dir/config.json" ]; then
        cat > "$dir/config.json" <<'XRAYEOF'
{
  "log": { "loglevel": "warning", "access": "/dev/null" },
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": { "address": "127.0.0.1" },
      "tag": "api"
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "block" },
    { "protocol": "freedom", "tag": "api" }
  ],
  "stats": {},
  "policy": {
    "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true } },
    "system": { "statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true }
  },
  "api": { "tag": "api", "services": ["StatsService", "HandlerService"] },
  "routing": { "rules": [{ "type": "field", "inboundTag": ["api"], "outboundTag": "api" }] }
}
XRAYEOF
    fi
}

init_node_data /usr/local/etc/xray
echo -e "${YELLOW}[*] Installing Xray...${NC}"
if [ ! -x /usr/local/bin/xray ]; then
    bash <(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh) >/dev/null 2>&1
fi

# xray runs as an unprivileged user; keep the config (Reality private key, UUIDs)
# readable only by root and the xrayconf group that xray itself belongs to.
# The upstream installer can leave a 0750 directory that `nobody` cannot traverse.
chmod 755 /usr/local/etc/xray 2>/dev/null || true
chown root:xrayconf /usr/local/etc/xray/*.json 2>/dev/null || true
chmod 640 /usr/local/etc/xray/*.json 2>/dev/null || true

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Credentials live OUTSIDE the code, salted+hashed, in /opt/huilang/main/panel_auth.json.
install -m 0600 "$SCRIPT_DIR/lib/panel_auth.py" "$SCRIPT_DIR/install.sh" "$DEST/"
PANEL_USER="$PANEL_USER" PANEL_PASS="$PANEL_PASS" FRESH="$FRESH" python3 -I -B - "$DEST" <<'PYEOF'
import os, secrets, sys
sys.path.insert(0, sys.argv[1])
import panel_auth
auth = os.path.join(sys.argv[1], 'panel_auth.json')
u = os.environ.get("PANEL_USER") or ""
pw = os.environ.get("PANEL_PASS") or ""
fresh = os.environ.get("FRESH") != "0"
if not os.path.exists(auth):
    if not u:
        u = "u" + secrets.token_hex(8)
    if not pw:
        pw = secrets.token_hex(16)
    panel_auth.change(auth, (None, None, None), u, pw)
    print("[*] Panel credentials written to panel_auth.json (hashed)")
    if not fresh:
        print("[!] panel_auth.json was missing; generated new panel credentials:")
        print("    Username: %s" % u)
        print("    Password: %s" % pw)
else:
    print("[*] Preserving existing panel credentials")
PYEOF

install -m 0644 "$SCRIPT_DIR/web/mobile.css" "$SCRIPT_DIR/web/sidebar.js" "$SCRIPT_DIR/web/admin.js" "$SCRIPT_DIR/web/admin.html" \
    "$SCRIPT_DIR/web/subscriptions.js" "$SCRIPT_DIR/web/subscriptions.html" "$DEST/"
install -m 0644 "$SCRIPT_DIR"/web/{login.html,theme.js,brand.svg,ui.css,console.css,navigation.html,navigation.css} \
    "$SCRIPT_DIR"/web/{overview.html,overview.js,overview.css,lists.js,lists.css,ops.css,speed_chart.js,speed_chart.css} "$DEST/"
install -m 0644 "$SCRIPT_DIR/web/apps.css" "$SCRIPT_DIR/web/apps.js" "$SCRIPT_DIR/web/apps.html" "$DEST/"
install -m 0644 "$SCRIPT_DIR/web/tools.css" "$SCRIPT_DIR/web/tools.js" "$SCRIPT_DIR/web/tools.html" "$DEST/"
install -m 0600 "$SCRIPT_DIR"/lib/{speed_history.py,speed_store.py,nic_traffic.py,nft_meter.py,port_usage.py} "$DEST/"
install -m 0600 "$SCRIPT_DIR/limit/VERSION" "$SCRIPT_DIR/lib/panel_update.py" "$DEST/"
install -m 0600 "$SCRIPT_DIR/lib/huilang_time.py" "$SCRIPT_DIR/lib/timezone_admin.py" "$SCRIPT_DIR/lib/geo_update.py" "$DEST/"
install -m 0600 "$SCRIPT_DIR/lib/geo_cn.py" "$SCRIPT_DIR/data/cn_areas.csv" "$SCRIPT_DIR/data/AreaCity-LICENSE.txt" "$DEST/"
install -m 0600 "$SCRIPT_DIR/lib/geo_world.py" "$SCRIPT_DIR/data/geo_world.csv" "$SCRIPT_DIR/data/Unicode-LICENSE.txt" "$DEST/"
install -m 0600 "$SCRIPT_DIR/lib/cert_admin.py" "$DEST/"
install -d -m 0700 "$DEST/tls"
install -m 0700 "$SCRIPT_DIR/tls/setup.sh" "$SCRIPT_DIR/tls/apply-cert.sh" "$DEST/tls/"
install -m 0600 "$SCRIPT_DIR/tls/huilang-cert-renew.service" "$SCRIPT_DIR/tls/huilang-cert-renew.timer" "$DEST/tls/"
install -m 0600 "$SCRIPT_DIR/lib/fail2ban_admin.py" "$SCRIPT_DIR/lib/panel_tasks.py" \
    "$SCRIPT_DIR/lib/disk_admin.py" "$SCRIPT_DIR/lib/login_retention.py" \
    "$SCRIPT_DIR/lib/access_log.py" "$SCRIPT_DIR/lib/limit_firewall.py" "$SCRIPT_DIR/lib/node_firewall.py" "$SCRIPT_DIR/lib/ufw_setup.py" \
    "$SCRIPT_DIR/lib/subscriptions.py" "$SCRIPT_DIR/lib/billing.py" "$SCRIPT_DIR/lib/node_template.py" \
    "$SCRIPT_DIR/lib/performance.py" "$SCRIPT_DIR/lib/vps_test.py" "$DEST/"
install -m 0600 "$SCRIPT_DIR/lib/component_jobs.py" "$SCRIPT_DIR/lib/nginx_sites.py" \
    "$SCRIPT_DIR/lib/site_cert_admin.py" "$SCRIPT_DIR/lib/docker_admin.py" \
    "$SCRIPT_DIR/lib/docker_terminal.py" "$DEST/"
install -m 0600 "$SCRIPT_DIR/lib/file_manager.py" "$SCRIPT_DIR/lib/host_terminal.py" \
    "$SCRIPT_DIR/lib/resource_monitor.py" "$DEST/"
# Legacy interval remains the billing period; missing sample_interval means 1 s.
# Neither the policy nor the two private history databases are replaced on upgrade.
if [ ! -e /opt/huilang/billing.json ]; then
    python3 -I - "$DEST" <<'BILLING_INIT'
import sys
sys.path.insert(0, sys.argv[1])
import billing
billing.save(5)
BILLING_INIT
fi
install -m 0644 "$SCRIPT_DIR/systemd/huilang-tasks.service" "$SCRIPT_DIR/systemd/huilang-tasks.timer" \
    "$SCRIPT_DIR/systemd/huilang-geo.service" "$SCRIPT_DIR/systemd/huilang-geo.timer" \
    "$SCRIPT_DIR/systemd/huilang-update.service" \
    "$SCRIPT_DIR/systemd/huilang-apps.service" \
    "$SCRIPT_DIR/systemd/huilang-domain-cert.service" "$SCRIPT_DIR/systemd/huilang-domain-cert.timer" \
    /etc/systemd/system/
# Keep certificate logs in a private directory even on hosts where syslog
# owns /var/log. Never follow an existing symlink or take over someone else's files.
python3 -I - <<'CERT_LOG_DIR'
import os, stat
path = '/var/log/huilang'
try:
    os.mkdir(path, 0o700)
except FileExistsError:
    pass
fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
try:
    info = os.fstat(fd)
    if info.st_uid or info.st_mode & 0o022 or os.path.realpath(path) != path:
        raise SystemExit('Unsafe certificate log directory: ' + path)
    os.fchmod(fd, 0o700)
finally:
    os.close(fd)
CERT_LOG_DIR
install -m 0644 "$SCRIPT_DIR/systemd/huilang-maintenance.service" "$SCRIPT_DIR/systemd/huilang-maintenance.timer" /etc/systemd/system/
cp "$SCRIPT_DIR/app.py" /opt/huilang/main/app.py
cp "$SCRIPT_DIR/lib/traffic_store.py" /opt/huilang/main/traffic_store.py
chmod 600 /opt/huilang/main/panel_auth.json 2>/dev/null || true
echo "${PANEL_PATH}" > /opt/huilang/main/url_prefix
chmod 600 /opt/huilang/main/url_prefix

echo -e "${YELLOW}[*] Configuring systemd services...${NC}"

cat > /etc/systemd/system/xray.service << 'XSVCEOF'
[Unit]
Description=Xray Service
Documentation=https://github.com/xtls
After=network.target nss-lookup.target
StartLimitIntervalSec=0

[Service]
User=nobody
Group=nogroup
SupplementaryGroups=xrayconf
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Environment=GOGC=50
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory=xray
RuntimeDirectoryMode=0755
ProtectSystem=strict
ReadOnlyPaths=/usr/local/etc/xray
ReadWritePaths=/var/log/xray
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RemoveIPC=yes
UMask=0077
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
XSVCEOF

cat > /etc/systemd/system/huilang-main.service << XVSVCEOF
[Unit]
Description=HuiLang main panel
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=/opt/huilang/main
RuntimeDirectory=huilang-meter
RuntimeDirectoryMode=0755
StandardError=journal
Environment=HOME=/opt/huilang/main
Environment=MALLOC_ARENA_MAX=2
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/local/bin/gunicorn --chdir /opt/huilang/main -w 1 --threads 2 --timeout 60 --keep-alive 30 -b 0.0.0.0:${PANEL_PORT} --certfile /opt/huilang/main/tls.crt --keyfile /opt/huilang/main/tls.key app:app
Restart=always
RestartSec=3
User=root
CPUWeight=50
IOWeight=50
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RemoveIPC=yes
UMask=0077
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
XVSVCEOF

cat > /etc/systemd/system/huilang-hysteria@.service << 'HSVCEOF'
[Unit]
Description=HuiLang Hysteria2 Server Node (%i)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria server --config /etc/hysteria/conf.d/%i.yaml
User=hysteria
Group=hysteria
SupplementaryGroups=hy2main
Environment=HYSTERIA_LOG_LEVEL=warn
Environment=GOGC=50
Restart=on-failure
RestartSec=2
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ReadOnlyPaths=/etc/hysteria
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RemoveIPC=yes
UMask=0077
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
HSVCEOF

# Prepare management access before enabling UFW. Node ports are reconciled
# separately after their services start. Ordinary upgrades never reset UFW.
if [ "$FRESH" = 1 ] || [ "$RESET_FW" = 1 ]; then
    echo -e "${YELLOW}[*] 正在核对 SSH、主面板和租户入口，准备启用 UFW…${NC}"
fi
python3 -I -B "$SCRIPT_DIR/lib/ufw_setup.py" "$PANEL_PORT" "$FRESH" "$RESET_FW"

echo -e "${YELLOW}[*] Starting services...${NC}"
systemctl daemon-reload
# Stop the old writer before migrating configuration and the traffic ledger.
if [ "$FRESH" -eq 0 ]; then
    systemctl stop huilang-main
    if [ ! -e "$DEST/traffic_totals.pre-billing.json" ]; then
        install -m 0600 /usr/local/etc/xray/traffic_totals.json "$DEST/traffic_totals.pre-billing.json"
    fi
fi
python3 - /usr/local/etc/xray <<'XRAY_SYNC'
import json, re, sys
from pathlib import Path

root = Path(sys.argv[1])
cfg_path = root / 'config.json'
original = cfg_path.read_text()
cfg = json.loads(original)
inbounds = cfg.get('inbounds', [])
api = cfg.get('api', {})
listeners = [ib for ib in inbounds if ib.get('tag') == api.get('tag')]
if (len(listeners) == 1 and listeners[0].get('listen') == '127.0.0.1'
        and listeners[0].get('port') == 10085 and api.get('tag') and
        all(rule.get('inboundTag') == [api['tag']] for rule in cfg.get('routing', {}).get('rules', [])
            if rule.get('outboundTag') == api['tag'])):
    services = api.setdefault('services', [])
    for name in ('HandlerService', 'StatsService'):
        if name not in services:
            services.append(name)
    cfg.setdefault('stats', {})
    policy = cfg.setdefault('policy', {})
    policy.setdefault('system', {}).update(statsInboundUplink=True, statsInboundDownlink=True)
    policy.setdefault('levels', {}).setdefault('0', {}).update(statsUserUplink=True, statsUserDownlink=True)
    tags = {ib.get('tag') for ib in inbounds}
    for ib in inbounds:
        if ib.get('protocol') == 'vless' and not ib.get('tag'):
            tag = 'huilang-vless-' + str(ib['port'])
            while tag in tags:
                tag += '-v'
            tags.add(tag)
            ib['tag'] = tag
# Retire only listeners generated by this panel. Preserve the old inventory
# for rollback, the loopback API, and unrelated or manually changed listeners.
legacy = root / 'fwd.json'
if legacy.is_file():
    rules = json.loads(legacy.read_text())
    managed = {}
    for i, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            continue
        ident = re.sub(r'[^A-Za-z0-9_.@-]', '-', str(rule.get('id', 'fwd-%d' % i)))
        for proto in ('tcp', 'udp'):
            managed['fwd-' + ident + '-' + proto] = (rule, proto)

    def retired(ib):
        tag = ib.get('tag')
        if tag not in managed or ib.get('protocol') != 'dokodemo-door' or ib.get('listen') != '0.0.0.0':
            return False
        rule, proto = managed[tag]
        opts = ib.get('settings', {})
        return (str(ib.get('port')) == str(rule.get('listen_port')) and opts.get('network') == proto
                and opts.get('address') == rule.get('target_ip') and str(opts.get('port')) == str(rule.get('target_port')))

    cfg['inbounds'] = [ib for ib in inbounds if not retired(ib)]
    if len(cfg['inbounds']) != len(inbounds):
        print('[*] 已停用旧版托管的端口转发，原规则清单已保留。请核对手动规则及云安全组。')
if cfg != json.loads(original):
    cfg_path.write_text(json.dumps(cfg))
XRAY_SYNC
systemctl enable xray huilang-main >/dev/null 2>&1 || true
# Restart also starts an inactive service, and picks up updated unit files.
systemctl restart xray >/dev/null 2>&1 || true
if [ -f "$DEST/ufw_ports.json" ]; then
    python3 -I - "$DEST" <<'RETIRE_UFW' || echo '[!] 旧版中转规则未完全清理，请在「安全 → 防火墙」核对。'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import node_firewall
with node_firewall.lock():
    node_firewall.retire_forwards(Path(sys.argv[1]) / 'ufw_ports.json')
RETIRE_UFW
fi
systemctl restart huilang-main >/dev/null 2>&1 || true
systemctl enable --now huilang-tasks.timer
systemctl enable --now huilang-maintenance.timer
systemctl enable --now huilang-geo.timer && systemctl start --no-block huilang-geo.service || \
    echo '[!] 离线城市库更新未能启动，不影响面板使用。'

for i in 1 2 3 4 5 6 7 8; do
    if systemctl is-active --quiet xray && systemctl is-active --quiet huilang-main; then
        break
    fi
    sleep 1
done

echo "${SERVER_IP}" > /opt/huilang/main/server_ip
chmod 644 /opt/huilang/main/server_ip
install -m 0755 "$SCRIPT_DIR/lib/panel_cli.py" /usr/local/bin/huilang

# Maintenance is scoped to HuiLang. Leave existing host log limits, archived
# journals, package caches and packages owned by other services untouched.
systemctl disable --now tuned >/dev/null 2>&1 || true

echo ""
echo -e "${GREEN}========================================${NC}"
if [ "$FRESH" -eq 1 ]; then echo -e "${GREEN}  Deploy Complete!${NC}"; else echo -e "${GREEN}  Update Complete!${NC}"; fi
echo -e "${GREEN}========================================${NC}"
echo ""

XRAY_STATUS=$(systemctl is-active xray || true)
VIEWER_STATUS=$(systemctl is-active huilang-main || true)

echo -e "  Xray:             ${XRAY_STATUS}"
echo -e "  HuiLang panel:    ${VIEWER_STATUS}"
echo -e "  Hysteria2:        已安装公共引擎，由面板按节点管理实例。"
echo ""

echo -e "${GREEN}--- 节点配置 ---${NC}"
if [ "$FRESH" -eq 1 ]; then
    echo "  本次未创建默认节点或代理用户。请登录主面板，按需添加节点，再创建并绑定用户。"
else
    echo "  已保留原有节点和用户配置，不补建默认节点。"
fi
echo ""

echo -e "${GREEN}--- HuiLang Web Panel ($(<"$DEST/VERSION")) ---${NC}"
echo -e "  URL:        ${YELLOW}https://${SERVER_IP}:${PANEL_PORT}${PANEL_PATH}/login${NC}"
if [ "$AUTH_MISSING" -eq 1 ]; then
    printf '  Username:   %s\n' "$PANEL_USER"
    printf '  Password:   %s\n' "$PANEL_PASS"
else
    echo -e "  Username/Password: 保持不变（见首次安装记录；可在面板内修改）"
fi
echo -e "  Panel Port: ${PANEL_PORT}"
echo -e "  Panel Path: ${PANEL_PATH}"
echo -e "  ${YELLOW}安全提示：请在面板『防火墙』中核对 ${PANEL_PORT}/tcp 的访问范围，建议仅放行你的固定 IP。${NC}"
echo ""
