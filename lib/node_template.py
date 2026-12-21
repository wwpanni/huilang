"""Shared SNI / masquerade domain pool for new nodes.

The main panel owns this template; the tenant panel reads it.  A missing,
corrupt or empty file falls back to the built-in pool so the "换" button never
breaks.  The pool only affects NEW nodes - saved nodes are never rewritten.
"""

import ipaddress
import json
import os
import re
import secrets
import tempfile
from pathlib import Path

DEFAULT_PATH = '/opt/huilang/node-template.json'
MAX_DOMAINS = 500
MAX_BYTES = 64 * 1024

# 50 long-lived global brands answering TLS 1.3 + h2, not blocked in mainland
# China.  Same list the panels used before the template existed.
DEFAULT_SITES = [
    "www.microsoft.com", "www.bing.com", "www.cloudflare.com", "www.adobe.com",
    "www.oracle.com", "www.ibm.com", "www.cisco.com", "www.salesforce.com",
    "www.sap.com", "www.atlassian.com", "www.jetbrains.com", "www.autodesk.com",
    "www.intel.com", "www.nvidia.com", "www.amd.com", "www.samsung.com",
    "www.sony.com", "www.lg.com", "www.lenovo.com", "www.dell.com", "www.hp.com",
    "www.tesla.com", "www.toyota.com", "www.honda.com", "www.bmw.com",
    "www.mercedes-benz.com", "www.volkswagen.com",
    "www.walmart.com", "www.target.com", "www.costco.com", "www.homedepot.com",
    "www.bestbuy.com", "www.ikea.com", "www.nike.com", "www.adidas.com",
    "www.booking.com", "www.airbnb.com", "www.expedia.com",
    "www.siemens.com", "www.bosch.com", "www.philips.com",
    "www.zoom.us", "www.mongodb.com", "www.elastic.co", "www.gitlab.com",
    "www.docker.com", "www.paypal.com", "www.ebay.com", "www.stripe.com",
    "www.xbox.com",
]

_LABEL = re.compile(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?')


def valid_domain(value):
    """A usable public domain - never an IP, localhost or installer placeholder."""
    if not isinstance(value, str):
        return False
    value = value.strip()
    if not value or len(value) > 253 or '*' in value or '/' in value or ':' in value:
        return False
    if value.lower() in ('localhost',) or value.endswith('.local') or value.endswith('.internal'):
        return False
    try:
        ipaddress.ip_address(value)
        return False  # bare IP, not a domain
    except ValueError:
        pass
    labels = value.split('.')
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        return False
    return True


def _clean(values):
    seen, result = set(), []
    for value in values:
        if not isinstance(value, str):
            continue
        value = value.strip()
        if valid_domain(value) and value.lower() not in seen:
            seen.add(value.lower())
            result.append(value)
    return result


def load(path=DEFAULT_PATH):
    """Return the saved domain list, or the built-in pool on any problem."""
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return list(DEFAULT_SITES)
    if not isinstance(data, dict):
        return list(DEFAULT_SITES)
    sites = _clean(data.get('sites', []))
    return sites[:MAX_DOMAINS] or list(DEFAULT_SITES)


def save(path, values):
    """Validate and atomically store the pool.  An empty list means 'use default'."""
    if not isinstance(values, (list, tuple)):
        raise ValueError('无效的域名列表')
    cleaned = _clean(values)
    if len(cleaned) > MAX_DOMAINS:
        raise ValueError('域名数量不能超过 %d 个' % MAX_DOMAINS)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({'sites': cleaned}, ensure_ascii=False, indent=2)
    if len(payload.encode('utf-8')) > MAX_BYTES:
        raise ValueError('域名列表过大')
    fd, temp = tempfile.mkstemp(prefix='.node-template.', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(payload)
        os.chmod(temp, 0o644)  # tenant panel (limitpanel user) reads this too
        os.replace(temp, path)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    return cleaned


def sites(path=DEFAULT_PATH):
    return load(path)


def rand_site(path=DEFAULT_PATH):
    return secrets.choice(load(path))
