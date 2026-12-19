#!/bin/bash
# Install the newly issued panel certificate for both HuiLang panels and
# reload their TLS listeners. Called only after validation or on rollback.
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
    install -T -m 644 -o limitpanel -g limitpanel "$MAIN/tls.crt" "$LIMIT/tls.crt"
    install -T -m 600 -o limitpanel -g limitpanel "$MAIN/tls.key" "$LIMIT/tls.key"
fi

# Try-restart keeps a deliberately stopped service stopped. If a restart
# itself failed, rollback must also recover it with the previous key pair.
for service in huilang-main.service huilang-limit.service; do
    if [[ "$service" == huilang-limit.service && -e "$LIMIT/.paused" ]]; then continue; fi
    if [[ "${1:-}" == rollback ]] && systemctl is-failed --quiet "$service"; then
        systemctl restart "$service"
    else
        systemctl try-restart "$service"
    fi
done
