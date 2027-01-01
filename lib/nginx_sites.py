"""Managed Nginx reverse proxy for HuiLang.

Nginx is installed on demand from the panel.  HuiLang never edits the distro's
main nginx.conf; it owns /etc/nginx/conf.d/00-huilang-managed.conf and
/etc/nginx/huilang.d/*.conf only.  Every save validates with `nginx -t` and
reloads; a rejected configuration is rolled back to the previous files.
"""
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import component_jobs
import node_firewall
import site_cert_admin
from component_jobs import JobError, clean_output

BASE = Path('/opt/huilang/main')
STATE = BASE / 'apps'
SITES_FILE = STATE / 'nginx-sites.json'
CONF_DIR = Path('/etc/nginx/huilang.d')
INCLUDE_FILE = Path('/etc/nginx/conf.d/00-huilang-managed.conf')
WEBROOT = Path('/var/www/huilang-acme')
NGINX_CONF = Path('/etc/nginx/nginx.conf')

INCLUDE_TEXT = '''# Managed by HuiLang. Manual edits are overwritten.
map $http_upgrade $huilang_connection_upgrade {
    default upgrade;
    ''      close;
}
include /etc/nginx/huilang.d/*.conf;
'''

_SITE_ID = re.compile(r'^[a-f0-9]{12}$')
_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_HOSTNAME = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def _run(args, timeout=10, env=None):
    if component_jobs.current_job_id():
        return component_jobs.run_logged(args, timeout=timeout, env=env)
    environment = dict(os.environ, LC_ALL='C')
    if env:
        environment.update(env)
    return subprocess.run(list(args), capture_output=True, text=True, errors='replace',
                          timeout=timeout, env=environment)


def _installed_packages(names):
    found = []
    for name in names:
        try:
            probe = _run(['dpkg-query', '-W', '-f=${db:Status-Status}', name], timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0 and probe.stdout.strip() == 'installed':
            found.append(name)
    return found


def _package_owner(binary):
    try:
        probe = _run(['dpkg-query', '-S', binary], timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ''
    if probe.returncode:
        return ''
    line = (probe.stdout or '').strip().splitlines()
    if not line:
        return ''
    owner = line[0].split(':', 1)[0].strip()
    return owner if re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,63}', owner) else ''


def _systemctl(args, timeout=10):
    try:
        return _run(['systemctl'] + list(args), timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def _systemctl_active(unit):
    result = _systemctl(['is-active', '--quiet', unit], timeout=5)
    return bool(result is not None and result.returncode == 0)


def _systemctl_enabled(unit):
    result = _systemctl(['is-enabled', '--quiet', unit], timeout=5)
    return bool(result is not None and result.returncode == 0)


def _tail(result, fallback):
    if result is None:
        return fallback
    text = clean_output((result.stderr or '') + '\n' + (result.stdout or ''), 600)
    return text or fallback


def _atomic_text(path, text, mode):
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    tmp = path.with_name('.tmp-' + path.name + '-' + secrets.token_hex(4))
    fd = os.open(os.fspath(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(text)
        os.replace(os.fspath(tmp), os.fspath(path))
        os.chmod(os.fspath(path), mode)
    except BaseException:
        try:
            os.unlink(os.fspath(tmp))
        except OSError:
            pass
        raise


def _ipv6_enabled():
    try:
        if Path('/proc/sys/net/ipv6/conf/all/disable_ipv6').read_text().strip() != '0':
            return False
    except OSError:
        return False
    return socket.has_ipv6


def _server_ip():
    try:
        value = (BASE / 'server_ip').read_text(encoding='utf-8').strip()
        address = ipaddress.ip_address(value)
        if address.version == 4:
            return str(address)
    except (OSError, ValueError):
        pass
    return ''


def render_acme_ip(ip):
    listen6 = '\n    listen [::]:80;' if _ipv6_enabled() else ''
    return ('# Managed by HuiLang: HTTP-01 validation for the panel IP certificate.\n'
            'server {\n'
            '    listen 80;' + listen6 + '\n'
            '    server_name ' + ip + ';\n\n'
            '    location ^~ /.well-known/acme-challenge/ {\n'
            '        root ' + str(WEBROOT) + ';\n'
            '        default_type text/plain;\n'
            '        try_files $uri =404;\n'
            '    }\n\n'
            '    location / {\n'
            '        return 404;\n'
            '    }\n'
            '}\n')


def _listener_names(port):
    try:
        result = _run(['ss', '-H', '-ltnp', 'sport = :%d' % port], timeout=5)
    except (OSError, subprocess.SubprocessError):
        return [], False
    if result.returncode:
        return [], False
    text = (result.stdout or '') + (result.stderr or '')
    names = sorted(set(re.findall(r'\(\("([^"]+)"', text)))
    return names, bool(text.strip())


def _foreign_listener(port):
    """Return a short owner label when a non-Nginx process listens on TCP port."""
    names, listening = _listener_names(port)
    if not listening:
        return ''
    if names and all(name == 'nginx' for name in names):
        return ''
    if not names:
        return '其他进程'
    return '、'.join(names)


def component():
    """Cheap read-only Nginx detection used by the status endpoint."""
    result = dict(installed=False, version='', active=False, enabled=False, managed=False)
    binary = shutil.which('nginx')
    if not binary:
        return result
    result['installed'] = True
    result['managed'] = INCLUDE_FILE.is_file() and CONF_DIR.is_dir()
    result['active'] = _systemctl_active('nginx')
    result['enabled'] = _systemctl_enabled('nginx')
    try:
        probe = _run([binary, '-v'], timeout=5)
        match = re.search(r'nginx/([0-9][0-9A-Za-z.\-]*)', (probe.stderr or '') + (probe.stdout or ''))
        if match:
            result['version'] = match.group(1)[:32]
    except (OSError, subprocess.SubprocessError):
        pass
    return result


def load_sites():
    try:
        text = SITES_FILE.read_text(encoding='utf-8')
    except FileNotFoundError:
        return []
    except OSError:
        raise RuntimeError('无法读取反向代理站点清单，请检查文件权限') from None
    try:
        data = json.loads(text)
    except ValueError:
        raise RuntimeError('反向代理站点清单已损坏') from None
    if not isinstance(data, list) or len(data) > 2000:
        raise RuntimeError('反向代理站点清单格式异常')
    sites = []
    for item in data:
        if not isinstance(item, dict):
            raise RuntimeError('反向代理站点清单格式异常')
        site_id, name, domains = item.get('id'), item.get('name'), item.get('domains')
        upstream = item.get('upstream')
        if (not isinstance(site_id, str) or not _SITE_ID.match(site_id)
                or not isinstance(name, str) or not name
                or not isinstance(domains, list) or not domains
                or not all(isinstance(d, str) and d for d in domains)
                or not isinstance(upstream, str) or not upstream
                or type(item.get('websocket', False)) is not bool
                or type(item.get('ssl', False)) is not bool
                or type(item.get('enabled', True)) is not bool
                or type(item.get('auto_cert', False)) is not bool
                or not isinstance(item.get('cert_id', ''), str)):
            raise RuntimeError('反向代理站点清单格式异常')
        sites.append(dict(id=site_id, name=name, domains=list(domains), upstream=upstream,
                          websocket=bool(item.get('websocket', False)),
                          ssl=bool(item.get('ssl', False)),
                          auto_cert=bool(item.get('auto_cert', False)),
                          cert_id=str(item.get('cert_id') or ''),
                          enabled=bool(item.get('enabled', True))))
    if len({site['id'] for site in sites}) != len(sites):
        raise RuntimeError('反向代理站点清单包含重复记录')
    return sites


def list_sites():
    return load_sites()


def _save_sites(sites):
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    _atomic_text(SITES_FILE, json.dumps(sites, ensure_ascii=False, indent=2), 0o600)


def validate_upstream(value):
    if not isinstance(value, str):
        raise ValueError('请填写上游地址')
    raw = value.strip()
    if not raw or len(raw) > 255:
        raise ValueError('上游地址格式不正确')
    if any(ch in raw for ch in ' \t\r\n;{}\'"\\#$`'):
        raise ValueError('上游地址格式不正确')
    try:
        parsed = urlsplit(raw if '://' in raw else 'http://' + raw)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError('上游地址格式不正确') from None
    if parsed.scheme not in ('http', 'https'):
        raise ValueError('上游只支持 http:// 或 https://')
    if not host or parsed.username or parsed.password:
        raise ValueError('上游地址格式不正确')
    if parsed.path not in ('', '/') or parsed.query or parsed.fragment:
        raise ValueError('上游地址只能包含协议、主机和端口')
    if port is None:
        port = 443 if parsed.scheme == 'https' else 80
    if not 1 <= port <= 65535:
        raise ValueError('上游端口超出范围')
    host_only = host.strip('[]').lower()
    try:
        ipaddress.ip_address(host_only)
        host_text = '[' + host_only + ']' if ':' in host_only else host_only
    except ValueError:
        if not _HOSTNAME.match(host_only):
            raise ValueError('上游主机格式不正确') from None
        host_text = host_only
    default = 443 if parsed.scheme == 'https' else 80
    suffix = '' if port == default else ':%d' % port
    return parsed.scheme + '://' + host_text + suffix


def _certificate_record(cert_id, certs=None):
    certs = site_cert_admin.list_certs() if certs is None else certs
    for record in certs:
        if record['id'] == cert_id:
            return record
    return None


def validate_site(data, sites=None, certs=None):
    if not isinstance(data, dict):
        raise ValueError('无效的站点参数')
    allowed = {'id', 'name', 'domains', 'upstream', 'websocket', 'ssl', 'cert_id', 'enabled', 'auto_cert'}
    if data.keys() - allowed:
        raise ValueError('无效的站点参数')
    sites = load_sites() if sites is None else sites
    site_id = data.get('id') or ''
    if site_id:
        if not isinstance(site_id, str) or not _SITE_ID.match(site_id):
            raise ValueError('无效的站点 ID')
        if not any(site['id'] == site_id for site in sites):
            raise ValueError('站点不存在')
    else:
        site_id = secrets.token_hex(6)
        while any(site['id'] == site_id for site in sites):
            site_id = secrets.token_hex(6)
    name = data.get('name')
    if not isinstance(name, str):
        raise ValueError('请填写站点名称')
    name = name.strip()
    if not 1 <= len(name) <= 60 or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValueError('站点名称需为 1-60 个字符，不能包含控制字符')
    domains = site_cert_admin.validate_domains(data.get('domains'))
    for other in sites:
        if other['id'] == site_id:
            continue
        for domain in domains:
            if domain in other['domains']:
                raise ValueError('域名 %s 已被站点「%s」使用' % (domain, other['name']))
    upstream = validate_upstream(data.get('upstream'))
    websocket = data.get('websocket', False)
    ssl_on = data.get('ssl', False)
    enabled = data.get('enabled', True)
    auto_cert = data.get('auto_cert', False)
    if (type(websocket) is not bool or type(ssl_on) is not bool or type(enabled) is not bool
            or type(auto_cert) is not bool):
        raise ValueError('无效的站点开关参数')
    if auto_cert and not ssl_on:
        raise ValueError('自动申请证书需要先启用 HTTPS')
    cert_id = data.get('cert_id') or ''
    if ssl_on:
        if not isinstance(cert_id, str) or (cert_id and not _SITE_ID.match(cert_id)):
            raise ValueError('无效的证书 ID')
        if auto_cert:
            # 证书由保存流程按域名复用或新建，签发前允许暂时为空。
            if cert_id and _certificate_record(cert_id, certs) is None:
                cert_id = ''
        else:
            if not cert_id:
                raise ValueError('启用 HTTPS 前请选择域名证书')
            record = _certificate_record(cert_id, certs)
            if record is None:
                raise ValueError('所选域名证书不存在')
            if not record.get('files_ready'):
                raise ValueError('所选证书尚未签发，请等待后台任务完成')
            if not record.get('valid'):
                raise ValueError('所选证书尚未生效或已过期')
            missing = [domain for domain in domains if domain not in (record.get('cert_domains') or [])]
            if missing:
                raise ValueError('证书不包含域名：%s' % '、'.join(missing))
    else:
        cert_id = ''
        auto_cert = False
    return dict(id=site_id, name=name, domains=domains, upstream=upstream, websocket=websocket,
                ssl=ssl_on, auto_cert=auto_cert, cert_id=cert_id, enabled=enabled)


def render_site(site, cert_paths=None):
    """Render one site config. Values were validated before reaching here."""
    listen6 = '\n    listen [::]:80;' if _ipv6_enabled() else ''
    ssl_listen6 = '\n    listen [::]:443 ssl;' if _ipv6_enabled() else ''
    names = ' '.join(site['domains'])
    proxy = [
        '    location / {',
        '        proxy_pass %s;' % site['upstream'],
        '        proxy_http_version 1.1;',
        '        proxy_set_header Host $host;',
        '        proxy_set_header X-Real-IP $remote_addr;',
        '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
        '        proxy_set_header X-Forwarded-Proto $scheme;',
    ]
    if site.get('websocket'):
        proxy.extend(['        proxy_set_header Upgrade $http_upgrade;',
                      '        proxy_set_header Connection $huilang_connection_upgrade;'])
    proxy.extend(['        proxy_read_timeout 60s;', '        proxy_send_timeout 60s;', '    }'])
    chunks = [
        '# Managed by HuiLang (site %s). Manual edits are overwritten.' % site['id'],
        'server {',
        '    listen 80;' + listen6,
        '    server_name %s;' % names,
        '',
        '    location ^~ /.well-known/acme-challenge/ {',
        '        root /var/www/huilang-acme;',
        '        default_type text/plain;',
        '        try_files $uri =404;',
        '    }',
        '',
    ]
    if site.get('ssl'):
        chunks.extend(['    location / {', '        return 301 https://$host$request_uri;', '    }', '}', '',
                       'server {', '    listen 443 ssl;' + ssl_listen6, '    server_name %s;' % names,
                       '    ssl_certificate "%s";' % cert_paths[0],
                       '    ssl_certificate_key "%s";' % cert_paths[1],
                       '    ssl_protocols TLSv1.2 TLSv1.3;',
                       '    ssl_session_cache shared:HuiLangSSL:10m;',
                       '    ssl_session_timeout 10m;', ''])
        chunks.extend(proxy)
        chunks.append('}')
    else:
        chunks.extend(proxy)
        chunks.append('}')
    return '\n'.join(chunks) + '\n'


def _snapshot():
    files = {}
    try:
        for path in CONF_DIR.glob('*.conf'):
            if path.is_file():
                files[path.name] = path.read_text(encoding='utf-8')
    except OSError:
        raise RuntimeError('无法读取现有 Nginx 托管配置') from None
    include = None
    try:
        include = INCLUDE_FILE.read_text(encoding='utf-8')
    except FileNotFoundError:
        include = None
    except OSError:
        raise RuntimeError('无法读取 Nginx 托管配置入口') from None
    return files, include


def _restore(snapshot):
    files, include = snapshot
    try:
        if CONF_DIR.is_dir():
            for path in list(CONF_DIR.glob('*.conf')):
                if path.name not in files and path.is_file():
                    path.unlink()
        for name, text in files.items():
            _atomic_text(CONF_DIR / name, text, 0o644)
        if include is None:
            try:
                INCLUDE_FILE.unlink()
            except FileNotFoundError:
                pass
        else:
            _atomic_text(INCLUDE_FILE, include, 0o644)
    except OSError:
        pass


def _write_configs(sites):
    wanted = {}
    for site in sites:
        if not site.get('enabled', True):
            continue
        cert_paths = None
        if site.get('ssl'):
            cert_paths = site_cert_admin.certificate_files(site.get('cert_id') or '')
            if site.get('auto_cert'):
                ready = False
                if cert_paths is not None:
                    info = site_cert_admin._cert_info(cert_paths[0])
                    ready = (info.get('installed') and info.get('valid')
                             and all(d in info.get('domains', []) for d in site['domains']))
                if not ready:
                    # 自动证书还在申请/续期：先按 HTTP 站点生效，签发后再切到 HTTPS。
                    site = dict(site, ssl=False)
                    cert_paths = None
            elif cert_paths is None:
                raise RuntimeError('站点「%s」绑定的域名证书文件不存在' % site.get('name'))
        wanted[site['id'] + '.conf'] = render_site(site, cert_paths)
    ip = _server_ip()
    if ip:
        wanted['_acme-ip.conf'] = render_acme_ip(ip)
    CONF_DIR.mkdir(parents=True, mode=0o755, exist_ok=True)
    INCLUDE_FILE.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    _atomic_text(INCLUDE_FILE, INCLUDE_TEXT, 0o644)
    for path in list(CONF_DIR.glob('*.conf')):
        if path.name not in wanted and path.is_file():
            path.unlink()
    for name, text in wanted.items():
        _atomic_text(CONF_DIR / name, text, 0o644)


def ensure_acme_ip_config(ip):
    """Make sure Nginx serves /.well-known/acme-challenge/ for the panel IP."""
    try:
        wanted = render_acme_ip(ip)
    except (TypeError, ValueError):
        raise RuntimeError('服务器 IPv4 地址无效') from None
    path = CONF_DIR / '_acme-ip.conf'
    try:
        if path.is_file() and path.read_text(encoding='utf-8') == wanted:
            return
    except OSError:
        pass
    ok, message = _apply_configs(load_sites())
    if not ok:
        raise RuntimeError(message or 'Nginx 配置检查失败')


def _nginx_test():
    binary = shutil.which('nginx')
    if not binary:
        return False, '未安装 Nginx'
    try:
        result = _run([binary, '-t'], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False, '无法执行 nginx -t'
    if result.returncode:
        return False, _tail(result, 'Nginx 配置检查失败')
    return True, ''


def reload_nginx():
    """Validate config, then reload (or start) Nginx. Returns (ok, message)."""
    ok, message = _nginx_test()
    if not ok:
        return False, message
    if _systemctl_active('nginx'):
        result = _systemctl(['reload', 'nginx'], timeout=20)
        if result is None or result.returncode:
            return False, _tail(result, 'Nginx 重载失败')
    else:
        result = _systemctl(['start', 'nginx'], timeout=30)
        if result is None or result.returncode:
            return False, _tail(result, 'Nginx 启动失败')
        for _ in range(15):
            if _systemctl_active('nginx'):
                break
            time.sleep(0.3)
    if not _systemctl_active('nginx'):
        return False, 'Nginx 未处于运行状态，请检查 systemctl status nginx'
    return True, ''


def _apply_configs(sites):
    snapshot = _snapshot()
    try:
        _write_configs(sites)
    except OSError:
        _restore(snapshot)
        return False, '无法写入 Nginx 站点配置，请检查权限'
    ok, message = _nginx_test()
    if not ok:
        _restore(snapshot)
        return False, message
    ok, message = reload_nginx()
    if not ok:
        _restore(snapshot)
        try:
            reload_nginx()
        except (OSError, subprocess.SubprocessError):
            pass
        return False, message
    return True, ''


def _require_managed():
    if not shutil.which('nginx'):
        raise ValueError('请先安装 Nginx')
    if not INCLUDE_FILE.is_file() or not CONF_DIR.is_dir():
        raise ValueError('Nginx 尚未接入 HuiLang 托管配置，请先点击「安装 Nginx」或「接入托管配置」')


def enabled_domains():
    return {domain for site in load_sites() if site.get('enabled', True) for domain in site['domains']}


def _cert_usable(record, domains):
    return (bool(record.get('files_ready')) and bool(record.get('valid'))
            and all(d in (record.get('cert_domains') or []) for d in domains))


def _resolve_auto_cert(site, certs):
    """Pick an existing certificate or create a record for automatic issuance.

    Returns (record, needs_issue). Never raises for an existing-contents problem:
    callers decide whether a new order is needed.
    """
    domains = site['domains']
    domain_set = set(domains)
    own = next((record for record in certs if record['id'] == site.get('cert_id')), None)
    if own and all(d in (own.get('cert_domains') or own.get('domains') or []) for d in domains):
        return own, not _cert_usable(own, domains)
    exact = next((record for record in certs if set(record.get('domains') or []) == domain_set), None)
    if exact is not None:
        return exact, not _cert_usable(exact, domains)
    covering = next((record for record in certs if _cert_usable(record, domains)), None)
    if covering is not None:
        return covering, False
    return site_cert_admin.request_cert(domains, allow_overlap=True), True


def _check_https_port(sites):
    if any(site.get('enabled', True) and site.get('ssl') for site in sites):
        owner = _foreign_listener(443)
        if owner:
            raise RuntimeError('TCP 443 已被 %s 占用，无法为站点启用 HTTPS；'
                               '请先更换节点端口或停止该程序' % owner)


def save_site(data):
    _require_managed()
    sites = load_sites()
    site = validate_site(data, sites=sites)
    auto_issue = None
    auto_pending = False
    if site.get('auto_cert'):
        record, needs_issue = _resolve_auto_cert(site, site_cert_admin.list_certs())
        site['cert_id'] = record['id']
        auto_pending = not (record.get('files_ready') and record.get('valid')
                            and all(d in (record.get('cert_domains') or []) for d in site['domains']))
        if needs_issue:
            auto_issue = ('domain_cert_renew' if record.get('files_ready') else 'domain_cert_issue',
                          record['id'])
    previous = list(sites)
    if any(item['id'] == site['id'] for item in sites):
        sites = [site if item['id'] == site['id'] else item for item in sites]
    else:
        sites.append(site)
    _check_https_port(sites)
    ok, message = _apply_configs(sites)
    if not ok:
        raise RuntimeError('Nginx 配置检查失败，已恢复原配置：%s' % message)
    try:
        _save_sites(sites)
    except OSError:
        try:
            _apply_configs(previous)
        except (RuntimeError, OSError, subprocess.SubprocessError):
            pass
        raise RuntimeError('站点配置已应用但保存失败，已恢复原配置') from None
    if auto_issue is not None:
        kind, cert_id = auto_issue
        try:
            import component_jobs
            component_jobs.submit(kind, {'id': cert_id, 'site_id': site['id']})
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            return '站点已保存，但证书自动申请任务启动失败：%s；请在域名证书页重试' % exc
        if kind == 'domain_cert_issue':
            return '站点已保存，已提交域名证书自动申请任务，签发成功后自动启用 HTTPS'
        return '站点已保存，已提交域名证书续期任务，续期成功后自动启用 HTTPS'
    if site.get('auto_cert') and auto_pending:
        return '站点已保存，等待域名证书签发后自动启用 HTTPS'
    if site.get('auto_cert'):
        return '站点已保存并已启用 HTTPS'
    return '站点已保存'


def apply_auto_certificate(site_id, cert_id):
    """After an auto-issued certificate is published, switch the site to HTTPS."""
    if not isinstance(site_id, str) or not _SITE_ID.match(site_id):
        return ''
    if not isinstance(cert_id, str) or not cert_id:
        return ''
    sites = load_sites()
    site = next((item for item in sites if item['id'] == site_id), None)
    if site is None:
        return '对应站点已不存在，证书已保存，可在站点中手动绑定'
    if not site.get('ssl') or not site.get('auto_cert') or site.get('cert_id') != cert_id:
        return ''
    record = _certificate_record(cert_id, site_cert_admin.list_certs())
    if not _cert_usable(record or {}, site['domains']):
        return '证书尚未可用于站点「%s」，暂未启用 HTTPS' % site['name']
    ok, message = _apply_configs(sites)
    if not ok:
        return '站点「%s」的 HTTPS 自动启用失败：%s' % (site['name'], message)
    return '站点「%s」已自动启用 HTTPS' % site['name']


def delete_site(site_id):
    _require_managed()
    if not isinstance(site_id, str) or not _SITE_ID.match(site_id):
        raise ValueError('无效的站点 ID')
    sites = load_sites()
    previous = list(sites)
    remaining = [site for site in sites if site['id'] != site_id]
    if len(remaining) == len(sites):
        raise ValueError('站点不存在')
    ok, message = _apply_configs(remaining)
    if not ok:
        raise RuntimeError('Nginx 配置检查失败，已恢复原配置：%s' % message)
    try:
        _save_sites(remaining)
    except OSError:
        try:
            _apply_configs(previous)
        except (RuntimeError, OSError, subprocess.SubprocessError):
            pass
        raise RuntimeError('删除配置已应用但保存失败，已恢复原配置') from None
    return '站点已删除'


def toggle_site(site_id, enabled):
    _require_managed()
    if not isinstance(site_id, str) or not _SITE_ID.match(site_id):
        raise ValueError('无效的站点 ID')
    if type(enabled) is not bool:
        raise ValueError('无效的站点开关参数')
    sites = load_sites()
    previous = [dict(site) for site in sites]
    found = False
    for site in sites:
        if site['id'] == site_id:
            site['enabled'] = enabled
            found = True
            break
    if not found:
        raise ValueError('站点不存在')
    _check_https_port(sites)
    ok, message = _apply_configs(sites)
    if not ok:
        raise RuntimeError('Nginx 配置检查失败，已恢复原配置：%s' % message)
    try:
        _save_sites(sites)
    except OSError:
        try:
            _apply_configs(previous)
        except (RuntimeError, OSError, subprocess.SubprocessError):
            pass
        raise RuntimeError('站点状态已应用但保存失败，已恢复原配置') from None
    return '站点已启用' if enabled else '站点已停用'


WEB_PORT_COMMENTS = {80: 'HuiLang Nginx 80/tcp', 443: 'HuiLang Nginx 443/tcp'}


def _port_policy(rules, port, family):
    covered = [rule for rule in rules
               if rule['direction'] == 'IN'
               and (('(v6)' in rule['to']) == (family == 6))
               and node_firewall.covers_port(rule['to'], port, 'tcp')]
    if not covered:
        return 'closed'
    open_label = 'Anywhere (v6)' if family == 6 else 'Anywhere'
    for rule in covered:
        if rule['action'] == 'ALLOW' and rule['from'] == open_label and ' on ' not in rule['to']:
            return 'open'
    return 'restricted'


def firewall_summary():
    try:
        with node_firewall.lock():
            state, rules = node_firewall.state()
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return dict(state='unknown', ports={'80': 'unknown', '443': 'unknown'}, warning='无法读取 UFW 状态')
    ports = {str(port): _port_policy(rules, port, 4) for port in (80, 443)}
    return dict(state=state, ports=ports, warning='')


def ensure_web_ports():
    """Open TCP 80/443 in UFW when active and not already restricted by a manual rule."""
    with node_firewall.lock():
        state, rules = node_firewall.state()
        if state == 'inactive':
            return 'UFW 未启用，未修改防火墙规则。'
        if state != 'active':
            return '未安装 UFW，未修改防火墙规则。'
        families = [(4, '0.0.0.0/0')]
        if _ipv6_enabled():
            families.append((6, '::/0'))
        opened, warnings = [], []
        for port in (80, 443):
            for family, source in families:
                policy = _port_policy(rules, port, family)
                if policy == 'open':
                    continue
                if policy == 'restricted':
                    warnings.append('%d/tcp 已有来源限制，未自动改写' % port)
                    continue
                comment = WEB_PORT_COMMENTS[port]
                try:
                    result = subprocess.run(['ufw', 'allow', 'proto', 'tcp', 'from', source,
                                             'to', 'any', 'port', str(port),
                                             'comment', comment],
                                            capture_output=True, text=True, errors='replace', timeout=12)
                except (OSError, subprocess.SubprocessError):
                    raise RuntimeError('未能放行 UFW 端口 %d' % port) from None
                if result.returncode:
                    raise RuntimeError('未能放行 UFW 端口 %d：%s' % (port, _tail(result, 'ufw 命令失败')))
                opened.append('%d/tcp%s（备注 %s）' % (port, '，IPv6' if family == 6 else '', comment))
        if opened:
            message = '已放行 UFW 端口：' + '、'.join(opened)
            if warnings:
                message += '；' + '；'.join(warnings)
            return message + '。'
        if warnings:
            return 'UFW 已启用；' + '；'.join(warnings) + '。'
        return 'UFW 已启用，80 / 443 已放行。'


def refresh_managed_configs():
    """Regenerate managed configs (e.g. after the IPv6 toggle) and reload Nginx."""
    info = component()
    if not (info.get('installed') and info.get('active') and info.get('managed')):
        return False
    ok, message = _apply_configs(load_sites())
    if not ok:
        raise RuntimeError(message or 'Nginx 配置检查失败')
    return True


def install_nginx():
    """Install (or adopt) Nginx and enable the HuiLang managed config. Runs in a job."""
    binary = shutil.which('nginx')
    already = bool(binary)
    if not binary:
        component_jobs.report('正在更新系统软件源…', 10)
        try:
            _run(['apt-get', 'update', '-qq'], timeout=150,
                 env={'DEBIAN_FRONTEND': 'noninteractive'})
        except (OSError, subprocess.SubprocessError):
            raise JobError('无法执行系统软件包更新，请检查网络与软件源') from None
        component_jobs.report('正在安装 Nginx 软件包…', 30)
        try:
            result = _run(['apt-get', 'install', '-y', '-qq', '--no-remove',
                           '-o', 'Dpkg::Options::=--force-confold', 'nginx'], timeout=600,
                          env={'DEBIAN_FRONTEND': 'noninteractive'})
        except subprocess.TimeoutExpired:
            raise JobError('Nginx 安装超时，请稍后重试') from None
        except OSError:
            raise JobError('无法执行系统软件包安装') from None
        if result.returncode and not shutil.which('nginx'):
            raise JobError('Nginx 安装失败，请检查系统软件源与网络',
                           clean_output((result.stderr or '') + '\n' + (result.stdout or ''), 2500))
        binary = shutil.which('nginx')
        if not binary:
            raise JobError('Nginx 安装完成但未找到可执行文件')
    else:
        component_jobs.report('检测到已有 Nginx，准备接入托管配置…', 30)
    component_jobs.report('正在校验 Nginx 主配置…', 65)
    try:
        text = NGINX_CONF.read_text(encoding='utf-8', errors='replace')
    except OSError:
        raise JobError('未找到 /etc/nginx/nginx.conf，无法托管 Nginx') from None
    if 'conf.d/*.conf' not in re.sub(r'\s+', '', text):
        raise JobError('系统 Nginx 配置未引入 /etc/nginx/conf.d/*.conf，'
                       '请先在 http 块中手动引入后再试')
    try:
        CONF_DIR.mkdir(parents=True, mode=0o755, exist_ok=True)
        INCLUDE_FILE.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
        (WEBROOT / '.well-known' / 'acme-challenge').mkdir(parents=True, mode=0o755, exist_ok=True)
    except OSError:
        raise JobError('无法创建 Nginx 托管目录，请检查权限') from None
    for port in (80, 443):
        owner = _foreign_listener(port)
        if owner:
            raise JobError('TCP %d 已被 %s 占用，请先更换节点端口或停止该程序后再安装 Nginx' % (port, owner))
    component_jobs.report('正在启动 Nginx 并加载站点配置…', 82)
    result = _systemctl(['enable', '--now', 'nginx'], timeout=40)
    if result is None or result.returncode:
        raise JobError('Nginx 启动失败，请检查 systemctl status nginx', _tail(result, ''))
    sites = load_sites()
    ok, message = _apply_configs(sites)
    if not ok:
        raise JobError('Nginx 配置未通过检查：%s' % message)
    component_jobs.report('正在检查并放行防火墙端口…', 94)
    try:
        firewall = ensure_web_ports()
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        firewall = '防火墙未自动放行（%s），请在安全中心核对 80/443。' % exc
    base = '已检测到系统 Nginx，已接入 HuiLang 托管配置并启用' if already else 'Nginx 已安装并启动'
    return base + '。' + firewall


def uninstall_nginx():
    """Stop and remove Nginx (apt-managed), keeping HuiLang site and cert records."""
    if not shutil.which('nginx'):
        raise JobError('未检测到 Nginx，无需卸载')
    component_jobs.report('正在停止并禁用 Nginx 服务…', 10)
    _systemctl(['disable', '--now', 'nginx'], timeout=40)
    component_jobs.report('正在移除 HuiLang 托管配置…', 30)
    try:
        if INCLUDE_FILE.exists():
            INCLUDE_FILE.unlink()
        if CONF_DIR.is_dir():
            shutil.rmtree(CONF_DIR)
        shutil.rmtree(WEBROOT, ignore_errors=True)
    except OSError as exc:
        raise JobError('移除 Nginx 托管配置失败：%s' % exc) from None
    component_jobs.report('正在卸载 Nginx 软件包…', 50)
    candidates = ['nginx', 'nginx-common', 'nginx-core', 'nginx-full', 'nginx-light', 'nginx-extras']
    packages = _installed_packages(candidates)
    if packages:
        try:
            result = _run(['apt-get', '-y', '-qq', '--no-remove',
                           '-o', 'Dpkg::Options::=--force-confold', 'remove', *packages], timeout=600,
                          env={'DEBIAN_FRONTEND': 'noninteractive'})
        except subprocess.TimeoutExpired:
            raise JobError('Nginx 卸载超时，请稍后重试') from None
        except OSError:
            raise JobError('无法执行系统软件包卸载') from None
        if result.returncode and shutil.which('nginx'):
            raise JobError('Nginx 软件包卸载失败，请检查系统软件源与 dpkg 状态',
                           clean_output((result.stderr or '') + '\n' + (result.stdout or ''), 2500))
    binary = shutil.which('nginx')
    if binary:
        owner = _package_owner(binary)
        extras = [owner] if owner and owner not in packages else []
        if extras:
            try:
                result = _run(['apt-get', '-y', '-qq', '--no-remove',
                               '-o', 'Dpkg::Options::=--force-confold', 'remove', *extras],
                              timeout=600, env={'DEBIAN_FRONTEND': 'noninteractive'})
            except (OSError, subprocess.SubprocessError):
                result = None
            if result is not None and not result.returncode:
                packages = packages + extras
    if shutil.which('nginx'):
        raise JobError('Nginx 仍未移除，请检查 /usr/sbin/nginx 的软件包归属')
    component_jobs.report('清理完成', 96)
    return '已卸载 Nginx，HuiLang 站点与证书记录已保留'
