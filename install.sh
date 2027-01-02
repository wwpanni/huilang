#!/bin/bash
# HuiLang one-line installer / updater.
# Downloads the repo, runs deploy.sh (main panel) and limit/deploy-limit.sh,
# including the local `huilang` SSH menu. Re-running the same command updates in
# place (existing nodes/users/tenants/port/path/credentials are kept).
# See README.md.
set -e

REPO="wwpanni/huilang"
BRANCH="main"
RAW="https://raw.githubusercontent.com/${REPO}/${BRANCH}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  HuiLang installer / updater${NC}"
echo -e "${GREEN}========================================${NC}"

if [ "$(id -u)" -ne 0 ]; then
    echo -e "${RED}Error: must run as root (use: sudo -i)${NC}"
    exit 1
fi

if [ "$1" = uninstall ]; then
    echo '警告：卸载会停止服务，删除 HuiLang 面板、租户和节点数据、Xray/Hysteria 配置与二进制、性能/防火墙配置及 huilang 命令，不可撤销。更新版本不需要卸载。'
    if [ ! -t 0 ] || ! read -r -p '确认已备份并卸载 HuiLang？输入大写 UNINSTALL 继续，其他输入取消：' answer || [ "$answer" != UNINSTALL ]; then
        echo '已取消卸载。'
        exit 1
    fi
fi

# Serialize CLI and panel installs, including uninstall. Never schedule an automatic upgrade.
exec 8>/run/huilang-install.lock
flock -n 8 || { echo '已有安装、更新或卸载在执行，请稍后重试。'; exit 1; }
if [ "$1" != '--from-release' ] && [[ "$(systemctl show -p ActiveState --value huilang-update.service 2>/dev/null)" =~ ^(activating|active|deactivating)$ ]]; then
    echo '面板正在执行在线更新，请等待完成。'
    exit 1
fi
if [[ "$(systemctl show -p ActiveState --value huilang-apps.service 2>/dev/null)" =~ ^(activating|active|deactivating)$ ]]; then
    echo '组件安装、卸载或证书任务正在执行，请等待完成后重试。'
    exit 1
fi

if [ "$1" = "uninstall" ]; then
    echo -e "${YELLOW}[*] Uninstalling HuiLang...${NC}"
    systemctl disable --now huilang-tasks.timer >/dev/null 2>&1 || true
    if [[ "$(systemctl show -p ActiveState --value huilang-tasks.service)" =~ ^(activating|active|deactivating)$ ]]; then
        echo '计划任务仍在执行，请等待完成后重试卸载。'
        systemctl enable --now huilang-tasks.timer
        exit 1
    fi
    if [[ "$(systemctl show -p ActiveState --value huilang-apps.service 2>/dev/null)" =~ ^(activating|active|deactivating)$ ]]; then
        echo '组件安装、证书或 Docker 任务仍在执行，请等待完成后重试卸载。'
        systemctl enable --now huilang-tasks.timer
        exit 1
    fi
    if [ -f /opt/huilang/main/limit_firewall.py ]; then
        # Stop the shared listener before restoring any previous UFW access policy.
        systemctl stop huilang-limit.service >/dev/null 2>&1 || true
        systemctl disable --now huilang-limit-firewall.service >/dev/null 2>&1 || true
        if systemctl is-active --quiet huilang-limit.service || ! python3 -I /opt/huilang/main/limit_firewall.py remove; then
            echo '无法安全撤销租户专用策略，已中止卸载。请核对租户服务和 UFW 托管规则。'
            systemctl enable --now huilang-tasks.timer
            exit 1
        fi
    fi
    systemctl disable --now huilang-maintenance.timer >/dev/null 2>&1 || true
    systemctl stop huilang-maintenance.service >/dev/null 2>&1 || true
    systemctl disable --now huilang-geo.timer >/dev/null 2>&1 || true
    systemctl stop huilang-geo.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/huilang-geo.{service,timer}
    rm -rf /var/lib/huilang-geo
    rm -f /etc/systemd/system/huilang-maintenance.{service,timer}
    rm -f /etc/systemd/system/huilang-tasks.{service,timer}
    rm -f /etc/systemd/system/huilang-update.service
    systemctl disable --now huilang-domain-cert.timer >/dev/null 2>&1 || true
    systemctl stop huilang-domain-cert.service huilang-apps.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/huilang-apps.service /etc/systemd/system/huilang-domain-cert.{service,timer}
    systemctl disable --now huilang-firewall-save.timer huilang-firewall.service || true
    systemctl disable --now huilang-cert-renew.timer >/dev/null 2>&1 || true
    systemctl stop huilang-cert-renew.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/huilang-firewall{,-save}.service /etc/systemd/system/huilang-firewall-save.timer
    rm -f /etc/systemd/system/huilang-cert-renew.service /etc/systemd/system/huilang-cert-renew.timer
    systemctl disable --now huilang-main xray huilang-limit huilang-limit-xray huilang-limit-helper >/dev/null 2>&1 || true
    if [ -f /opt/huilang/main/nft_meter.py ]; then
        if systemctl is-active --quiet huilang-main || ! python3 -I /opt/huilang/main/nft_meter.py remove; then
            echo '[!] 未能确认独立端口计数表已移除。请核对 inet huilang_meter，勿清空系统规则。'
        fi
    fi
    mapfile -t instances < <(systemctl list-unit-files 'huilang-hysteria@*' 'huilang-limit-xray@*' 'huilang-limit-hysteria@*' --state=enabled,enabled-runtime --no-legend --plain | awk '{print $1}')
    if (( ${#instances[@]} )); then systemctl disable --now "${instances[@]}"; fi
    systemctl stop 'huilang-hysteria@*.service' 'huilang-limit-xray@*.service' 'huilang-limit-hysteria@*.service' || true
    if [ -f /opt/huilang/main/node_firewall.py ]; then
        python3 -I - <<'FW_CLEAN' || echo '[!] 节点防火墙规则未完全清理，请核对 UFW。'
import sys
from pathlib import Path
sys.path.insert(0, '/opt/huilang/main')
try:
    import node_firewall
except Exception as exc:
    print('警告：无法加载节点防火墙模块：%s' % exc)
    raise SystemExit(0)
for name, tenant in (('/opt/huilang/main/ufw_ports.json', False),
                     ('/opt/huilang/limit/data/ufw_ports.json', True)):
    path = Path(name)
    if not path.is_file():
        continue
    try:
        def apply(action, port, proto, comment, _tenant=tenant):
            return node_firewall.change(action, port, proto, comment, tenant=_tenant)
        with node_firewall.lock():
            node_firewall.reconcile(path, {}, apply)
    except Exception as exc:
        print('警告：清理 %s 记录的 UFW 规则失败：%s' % (name, exc))
FW_CLEAN
    fi
    if [ -f /opt/huilang/main/performance.py ]; then
        python3 -I - <<'PERF_CLEAN' || echo '[!] 性能设置未完全恢复，请重启后核对 IPv6/BBR。'
import sys
sys.path.insert(0, '/opt/huilang/main')
try:
    import performance
except Exception as exc:
    print('警告：无法加载性能模块：%s' % exc)
    raise SystemExit(0)
try:
    snapshot = getattr(performance, 'IPV6_STATE', None)
    if performance.SYSCTL_IPV6_FILE.exists() or (snapshot is not None and snapshot.exists()):
        performance.apply_ipv6(True)
except Exception as exc:
    print('警告：恢复 IPv6 失败：%s' % exc)
try:
    if performance.SYSCTL_FILE.exists():
        performance.apply_bbr(False)
except Exception as exc:
    print('警告：恢复 BBR 失败：%s' % exc)
PERF_CLEAN
    fi
    rm -rf /usr/local/libexec/huilang
    rm -f /etc/systemd/system/xray.service.d/10-huilang-gogc.conf \
        /etc/systemd/system/huilang-hysteria@.service.d/10-huilang-gogc.conf \
        /etc/systemd/system/huilang-limit-xray@.service.d/10-huilang-gogc.conf \
        /etc/systemd/system/huilang-limit-hysteria@.service.d/10-huilang-gogc.conf
    rmdir /etc/systemd/system/xray.service.d /etc/systemd/system/huilang-hysteria@.service.d \
        /etc/systemd/system/huilang-limit-xray@.service.d /etc/systemd/system/huilang-limit-hysteria@.service.d 2>/dev/null || true
    rm -f /etc/systemd/system/{xray,xray@,huilang-main,huilang-hysteria@,huilang-limit,huilang-limit-xray,huilang-limit-xray@,huilang-limit-hysteria@,huilang-limit-helper,huilang-limit-firewall}.service
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f /etc/systemd/journald.conf.d/99-huilang-retention.conf
    rm -f /etc/sysctl.d/99-huilang-performance.conf /etc/sysctl.d/99-huilang-ipv6.conf
    rm -f /etc/nginx/conf.d/00-huilang-managed.conf
    rm -rf /etc/nginx/huilang.d /var/www/huilang-acme
    if command -v nginx >/dev/null 2>&1; then
        nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1 || true
    fi
    rm -rf /usr/local/etc/xray /etc/hysteria /usr/local/share/xray
    rm -f /usr/local/bin/xray /usr/local/bin/hysteria
    rm -rf /var/lib/huilang-firewall /var/log/huilang
    rm -rf /opt/huilang
    rm -f /usr/local/bin/huilang
    rm -rf /run/huilang-meter
    rm -f /run/huilang-*
    echo -e "${GREEN}[*] HuiLang 已彻底卸载（包括面板/节点数据、Xray/Hysteria 配置与二进制、防火墙快照和 huilang 命令）。${NC}"
    echo -e "${GREEN}[*] 未卸载 UFW、Fail2ban、Nginx、Docker 等系统软件包及系统账号；Nginx 托管配置已清理，Docker 容器不会被停止或删除。${NC}"
    exit 0
fi

# Optional version: `install.sh v1.0.0` installs that tag; no argument = latest (main).
REF_KIND="heads"; REF_NAME="$BRANCH"
case "$1" in
    v[0-9]*) REF_KIND="tags"; REF_NAME="$1" ;;
esac

export DEBIAN_FRONTEND=noninteractive
if [ "$1" = '--from-release' ]; then
    # The worker already checked the GitHub Release ZIP. Use it, not a second download.
    SRC="$(cd "$(dirname "$0")" && pwd -P)"
    [[ "$2" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$3" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
    [ "$(<"$SRC/limit/VERSION")" = "$2" ] && [ "$(</opt/huilang/main/VERSION)" = "$3" ] || exit 1
else
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq curl tar ca-certificates >/dev/null 2>&1 || true

    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT

    echo -e "${YELLOW}[*] Downloading HuiLang (${REPO}@${REF_NAME})...${NC}"
    curl -fsSL "https://github.com/${REPO}/archive/refs/${REF_KIND}/${REF_NAME}.tar.gz" -o "$TMP/huilang.tar.gz"
    tar -xzf "$TMP/huilang.tar.gz" -C "$TMP"
    SRC="$(find "$TMP" -maxdepth 1 -type d -name 'huilang-*' | head -n1)"
fi
[ -n "$SRC" ] && [ -f "$SRC/deploy.sh" ] || { echo -e "${RED}Download/extract failed${NC}"; exit 1; }

# New releases group files under web/, lib/, systemd/ and data/; older tags
# (and rollbacks via `huilang vX.Y.Z`) keep them flat. Accept either layout.
_src_has() {
    [ -s "$SRC/$1" ] || [ -s "$SRC/${1##*/}" ]
}
_src_file() {
    if [ -s "$SRC/$1" ]; then printf '%s\n' "$SRC/$1"; else printf '%s\n' "$SRC/${1##*/}"; fi
}
_need() {
    _src_has "$1" || { echo "Incomplete release: $1"; exit 1; }
}

# Check new release assets before touching the running services; older tags predate the scheduler.
if grep -q '^import speed_history$' "$SRC/app.py"; then
    for file in lib/speed_history.py web/speed_chart.js web/speed_chart.css; do
        _need "$file"
    done
    if grep -q '^import speed_store$' "$(_src_file lib/speed_history.py)" && ! _src_has lib/speed_store.py; then
        echo 'Incomplete release: speed_store.py'; exit 1
    fi
fi
if grep -q '^import nic_traffic$' "$SRC/app.py" && ! _src_has lib/nic_traffic.py; then
    echo 'Incomplete release: nic_traffic.py'; exit 1
fi
if grep -q '^import nft_meter$' "$SRC/app.py"; then
    for file in lib/port_usage.py lib/nft_meter.py limit/live_speed.py; do
        _need "$file"
    done
elif grep -q '^import live_speed$' "$SRC/limit/app.py"; then
    for file in limit/live_speed.py limit/speed_sources.py; do
        _need "$file"
    done
fi
if grep -q '^UI_CSS =' "$SRC/app.py"; then
    for file in web/login.html web/brand.svg web/theme.js web/ui.css web/console.css web/navigation.html web/navigation.css \
            web/overview.html web/overview.js web/overview.css web/lists.js web/lists.css web/ops.css web/tenant.html web/tenant.js web/tenant.css; do
        _need "$file"
    done
fi
if _src_has systemd/huilang-tasks.timer; then
    for file in web/mobile.css web/sidebar.js web/admin.html web/admin.js lib/panel_tasks.py lib/fail2ban_admin.py systemd/huilang-tasks.service; do
        _need "$file"
    done
fi
if grep -q '^import panel_update$' "$SRC/app.py"; then
    for file in lib/panel_update.py systemd/huilang-update.service limit/VERSION; do
        _need "$file"
    done
fi
if grep -q '^import panel_auth$' "$SRC/app.py"; then
    for file in lib/panel_auth.py lib/panel_cli.py install.sh; do
        _need "$file"
    done
fi
if grep -q '^import node_firewall$' "$SRC/app.py" && ! _src_has lib/node_firewall.py; then
    echo 'Incomplete release: node_firewall.py'; exit 1
fi
if grep -q 'ufw_setup\.py' "$SRC/deploy.sh" && ! _src_has lib/ufw_setup.py; then
    echo 'Incomplete release: ufw_setup.py'; exit 1
fi
if grep -q '^Requires=huilang-limit-firewall.service' "$SRC/limit/huilang-limit.service" && [ ! -s "$SRC/limit/huilang-limit-firewall.service" ]; then
    echo 'Incomplete release: limit/huilang-limit-firewall.service'; exit 1
fi
if grep -q '^import billing$' "$SRC/app.py" && ! _src_has lib/billing.py; then
    echo 'Incomplete release: billing.py'; exit 1
fi
if grep -q '^import timezone_admin$' "$SRC/app.py"; then
    for file in lib/huilang_time.py lib/timezone_admin.py lib/geo_update.py systemd/huilang-geo.service systemd/huilang-geo.timer; do
        _need "$file"
    done
fi
if grep -q '^import geo_cn$' "$(_src_file lib/geo_update.py)" 2>/dev/null; then
    for file in lib/geo_cn.py data/cn_areas.csv data/AreaCity-LICENSE.txt; do
        _need "$file"
    done
fi
if grep -q 'geo_world\.py' "$SRC/deploy.sh"; then
    for file in lib/geo_world.py data/geo_world.csv data/Unicode-LICENSE.txt; do
        _need "$file"
    done
fi
if grep -q '^import disk_admin$' "$SRC/app.py"; then
    for file in lib/disk_admin.py lib/login_retention.py systemd/huilang-maintenance.service systemd/huilang-maintenance.timer; do
        _need "$file"
    done
fi
if grep -q '^import access_log$' "$SRC/app.py"; then
    for file in lib/access_log.py lib/limit_firewall.py; do
        _need "$file"
    done
fi
if grep -q '^import subscriptions$' "$SRC/app.py"; then
    for file in lib/subscriptions.py web/subscriptions.js; do
        _need "$file"
    done
fi
if grep -q '^import node_template$' "$SRC/app.py"; then
    _need lib/node_template.py
fi
if grep -q '^import performance$' "$SRC/app.py"; then
    _need lib/performance.py
fi
if grep -q '^import vps_test$' "$SRC/app.py"; then
    _need lib/vps_test.py
fi
if grep -q '^import component_jobs$' "$SRC/app.py"; then
    for file in lib/component_jobs.py lib/nginx_sites.py lib/site_cert_admin.py lib/docker_admin.py \
            lib/docker_terminal.py lib/file_manager.py lib/host_terminal.py \
            lib/resource_monitor.py \
            web/apps.html web/apps.js web/apps.css web/tools.html web/tools.js web/tools.css \
            systemd/huilang-apps.service \
            systemd/huilang-domain-cert.service systemd/huilang-domain-cert.timer; do
        _need "$file"
    done
fi
if grep -q '^SUBSCRIPTION_DIALOG =' "$SRC/app.py" && ! _src_has web/subscriptions.html; then
    echo 'Incomplete release: subscriptions.html'; exit 1
fi
if grep -q '^import cert_admin$' "$SRC/app.py"; then
    for file in lib/cert_admin.py tls/setup.sh tls/apply-cert.sh tls/huilang-cert-renew.{service,timer}; do
        _need "$file"
    done
fi

bash "$SRC/recovery/install.sh" --preflight
CERT_MODE=install
if [ -f /opt/huilang/main/app.py ]; then
    echo -e "${YELLOW}[*] Existing install found -> updating (your data is preserved)${NC}"
    # Do not request certificates or re-enable a disabled timer on upgrade.
    CERT_MODE=upgrade
else
    echo -e "${YELLOW}[*] Fresh install${NC}"
    echo '申请及续期需要公网 IPv4 和可从公网访问的 TCP 80，云安全组请自行放行。'
    echo '已启用 UFW 时会尝试放行 80/tcp；跳过后可在「计划任务」中申请。'
    if [ -z "${HUILANG_AUTO_CERT:-}" ] && [ -t 0 ]; then
        while true; do
            read -r -p "是否申请 Let's Encrypt IP 证书？[Y/N]（默认 Y，直接回车即可）：" answer || answer=''
            case "${answer,,}" in
                y|yes|'') HUILANG_AUTO_CERT=1; break ;;
                n|no) HUILANG_AUTO_CERT=0; break ;;
                *) echo '请输入 y 或 n，直接回车默认申请。' ;;
            esac
        done
    fi
    export HUILANG_AUTO_CERT="${HUILANG_AUTO_CERT:-1}"
fi

echo -e "${YELLOW}[*] [1/3] Main panel (xray + hysteria2 + web)${NC}"
bash "$SRC/deploy.sh"

echo -e "${YELLOW}[*] [2/3] Limit multi-tenant panel${NC}"
bash "$SRC/limit/deploy-limit.sh"

echo -e "${YELLOW}[*] [3/3] Panel HTTPS certificate${NC}"
if [ -f "$SRC/lib/cert_admin.py" ]; then
    bash "$SRC/tls/setup.sh" "$CERT_MODE" || echo '[!] 证书配置未完成，安装将继续。请到「计划任务」查看状态并重试。'
elif [ "$CERT_MODE" = install ]; then
    bash "$SRC/tls/setup.sh" || true
fi
bash "$SRC/recovery/install.sh"

if [ ! -f "$SRC/lib/panel_cli.py" ]; then
    # Only legacy tags need the old shortcut. Current deploy.sh installs the menu.
    cat > /usr/local/bin/huilang <<EOF
#!/bin/bash
exec bash <(curl -fsSL ${RAW}/install.sh) "\$@"
EOF
    chmod +x /usr/local/bin/huilang
fi

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  Done.${NC}"
echo -e "${GREEN}========================================${NC}"
if [ -f "$SRC/lib/panel_cli.py" ]; then
    echo -e "  SSH 管理菜单：${YELLOW}huilang${NC}（查看地址、修改账号或路径、更新、卸载）"
else
    echo -e "  旧版更新命令：${YELLOW}huilang${NC}"
fi
echo ""
