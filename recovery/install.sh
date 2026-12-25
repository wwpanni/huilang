#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if systemctl is-enabled --quiet nftables.service 2>/dev/null || systemctl is-active --quiet nftables.service 2>/dev/null; then
    echo "Native nftables detected. Leave existing policy under its owner." >&2
    exit 1
fi
if [ "${1:-}" = --preflight ]; then
    if [ -f /opt/huilang/main/app.py ]; then
        # Reject incompatible existing policies before changing either panel.
        python3 -B -c 'import firewall as fw; fw.validate(fw.capture())'
    fi
    exit 0
fi
install -d -m 755 /usr/local/libexec/huilang
install -m 755 firewall.py /usr/local/libexec/huilang/firewall.py
# Installation records the live policy. Never run a restore on this boot.
python3 -I /usr/local/libexec/huilang/firewall.py arm
install -m 644 huilang-firewall*.service huilang-firewall-save.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now huilang-firewall.service huilang-firewall-save.timer
python3 -I /usr/local/libexec/huilang/firewall.py verify
