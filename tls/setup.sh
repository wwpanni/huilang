#!/bin/bash
# Shared entry point for the interactive installer, unprompted upgrades and
# manual retries. Never run ACME on upgrade or when first-install opted out.
set -euo pipefail
MAIN=/opt/huilang/main
SRC="$(cd "$(dirname "$0")" && pwd -P)"
mode="${1:-install}"
case "$mode" in
    install|upgrade) ;;
    *) echo '无效的证书安装方式' >&2; exit 1 ;;
esac

# Prepare both units even after a skip so the admin can opt in without a
# repository checkout. Replacing a unit file does not enable or start it.
install -m 644 "$SRC"/huilang-cert-renew.{service,timer} /etc/systemd/system/
install -d -m 755 /usr/local/libexec/huilang
install -m 755 "$SRC/apply-cert.sh" /usr/local/libexec/huilang/apply-cert.sh
systemctl daemon-reload
if [[ "$mode" == upgrade ]]; then
    echo '[*] 保留现有 HTTPS 证书和自动续期设置。'
    exit 0
fi
if [[ "${HUILANG_AUTO_CERT:-1}" == 0 ]]; then
    echo '[*] 已跳过 IP 证书，保留当前证书。可在「计划任务」中申请。'
    exit 0
fi

echo "[*] 正在配置 Let's Encrypt IP 证书…"
exec /usr/bin/python3 -E -s "$MAIN/cert_admin.py" install
