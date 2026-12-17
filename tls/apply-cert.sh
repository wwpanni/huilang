#!/bin/bash
# Install the newly issued panel certificate for both HuiLang panels and
# reload their TLS listeners. Called by acme.sh after issuance and renewal.
set -euo pipefail

MAIN=/opt/huilang/main
LIMIT=/opt/huilang/limit

# The main panel is served by gunicorn as root; the tenant panel runs as the
# non-root limitpanel user and needs its own readable copies.
[ -s "$MAIN/tls.crt" ] && [ -s "$MAIN/tls.key" ] || {
    echo "missing certificate files in $MAIN" >&2
    exit 1
}

chmod 644 "$MAIN/tls.crt"
chmod 600 "$MAIN/tls.key"

if id limitpanel >/dev/null 2>&1 && [ -d "$LIMIT" ]; then
    install -m 644 -o limitpanel -g limitpanel "$MAIN/tls.crt" "$LIMIT/tls.crt"
    install -m 600 -o limitpanel -g limitpanel "$MAIN/tls.key" "$LIMIT/tls.key"
fi

# try-restart only reloads services that are currently running; a paused
# Limit panel stays paused.
systemctl try-restart huilang-main.service >/dev/null 2>&1 || true
systemctl try-restart huilang-limit.service >/dev/null 2>&1 || true
