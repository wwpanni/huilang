"""Read-only certificate information for the web app; mutation only in a fixed worker.

The installer, task queue and systemd timer share one certificate lock. Never run
acme.sh --cron on a host that may also have unrelated certificates. A separate
IP certificate directory keeps old install/reload hooks out of this workflow.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time

import huilang_time as clock
import node_firewall

MAIN = Path('/opt/huilang/main')
ACME = Path('/root/.acme.sh/acme.sh')
LOG = Path('/var/log/huilang/huilang-cert-issue.log')
TIMER = 'huilang-cert-renew.timer'
SERVICE = 'huilang-cert-renew.service'
ACME_URL = 'https://raw.githubusercontent.com/acmesh-official/acme.sh/3.1.8/acme.sh'
ACME_SHA256 = 'b605e8d65db2002d4c54d1f065d67c3317b7758cf1fe2ebb61bbefc5635d2c7b'
ACTIONS = {'cert_issue': '申请证书', 'cert_renew': '续期检查', 'cert_enable': '开启自动续期', 'install': '安装证书'}


class CertError(RuntimeError):
    """Only fixed, public diagnostics go to the web UI. Never include command output."""


def _server_ip():
    try:
        addr = ipaddress.IPv4Address((MAIN / 'server_ip').read_text().strip())
        if addr.is_global and not addr.is_multicast:
            return str(addr)
    except (OSError, ValueError):
        pass
    return ''


def _time(ts):
    return clock.stamp(ts)


def _certificate(path, ip):
    info = dict(installed=False, type='unknown', ip=ip, bound_ip='', issuer='',
                expires='', remaining=0, valid=False, started=0)
    try:
        # Python's bundled OpenSSL decoder parses ASN.1 dates and SANs without
        # loading the private key or exposing unfiltered DN strings to the UI.
        cert = ssl._ssl._test_decode_cert(str(path))
        names = [v for k, v in cert.get('subjectAltName', ()) if k == 'IP Address']
        issuer = cert['issuer']
        org = next((v for group in issuer for k, v in group if k == 'organizationName'), '')
        started = int(ssl.cert_time_to_seconds(cert['notBefore']))
        end = int(ssl.cert_time_to_seconds(cert['notAfter']))
        now = int(time.time())
        if issuer == cert['subject']:
            kind, label = 'self_signed', '自签名'
        elif org == "Let's Encrypt" and names:
            kind, label = 'letsencrypt', "Let's Encrypt"
        else:
            kind, label = 'other', re.sub(r'[^\w .\-\']', '', org)[:64] or '其他签发机构'
        match = bool(ip and ip in names)
        info.update(type=kind, issuer=label, bound_ip=ip if match else next(iter(names), ''),
                    expires=_time(end), remaining=max(0, end - now), started=started,
                    installed=kind == 'letsencrypt' and match, valid=started <= now < end and match)
    except (OSError, ValueError, KeyError, OverflowError):
        pass
    return info


def _probe(*command):
    try:
        result = subprocess.run(list(command), timeout=3, capture_output=True, text=True,
                                errors='replace', env=dict(os.environ, LC_ALL='C'))
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _port80():
    # This is only the local bind prerequisite; it says nothing about cloud ACLs.
    output = _probe('ss', '-H', '-ltn', 'sport = :80')
    return 'unknown' if output is None else ('busy' if output else 'free')


def _unit(unit):
    text = _probe('systemctl', 'show', '--property=LoadState,UnitFileState,ActiveState,Result', unit)
    return dict(row.split('=', 1) for row in (text or '').splitlines() if '=' in row)


def _timer_state(timer, service):
    if timer.get('LoadState') == 'not-found':
        return 'disabled'
    if timer.get('LoadState') != 'loaded' or timer.get('ActiveState') == 'failed':
        return 'error'
    if timer.get('UnitFileState') == 'disabled' and timer.get('ActiveState') == 'inactive':
        return 'disabled'
    if (timer.get('UnitFileState') != 'enabled' or timer.get('ActiveState') != 'active'
            or service.get('LoadState') != 'loaded' or service.get('ActiveState') == 'failed'
            or service.get('Result', 'success') != 'success'):
        return 'error'
    return 'enabled'


def _history():
    try:
        records = json.loads((MAIN / 'cert-history.json').read_text(encoding='utf-8'))
        if isinstance(records, list):
            return [r for r in records[:30] if isinstance(r, dict) and r.get('action') in ACTIONS
                    and type(r.get('at')) is int and 0 < r['at'] < 253402300800
                    and isinstance(r.get('message'), str)]
    except (OSError, ValueError, TypeError):
        pass
    return []


def status():
    info = _certificate(MAIN / 'tls.crt', _server_ip())
    info.pop('started')
    timer, service = _unit(TIMER), _unit(SERVICE)
    auto = _timer_state(timer, service)
    busy = service.get('ActiveState') in ('activating', 'active', 'deactivating')
    try:
        with (MAIN / '.cert-issue.lock').open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        busy = True
    except OSError:
        pass
    logs, error, last_result, last_renewal = [], '', '', ''
    for row in _history():
        line = f"{_time(row['at'])} · {ACTIONS[row['action']]} · {row['message']}"
        logs.append(line)
        if not last_result and row['action'] != 'cert_enable':
            last_result = line
        if not last_renewal and row['action'] == 'cert_renew':
            last_renewal = line
        if len(logs) == 1 and not row.get('ok'):
            error = line
    if auto == 'error' and not error:
        error = '无法确认自动续期正常运行，请检查续期服务和定时器。'
    if not info['ip']:
        error = '未检测到有效公网 IPv4，请先确认主面板服务器地址。'
    return dict(info, timezone=clock.zone_name(), auto_renew=auto, port80=_port80(), busy=busy, last_result=last_result,
                last_renewal=last_renewal, logs=logs, error=error)


def _write(path, data, mode=0o600):
    # Use same-filesystem replacement: status never sees half-written state.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        try:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
            os.replace(output.name, path)
        finally:
            Path(output.name).unlink(missing_ok=True)


def _save_history(records):
    _write(MAIN / 'cert-history.json', json.dumps(records[:30], ensure_ascii=False).encode())


def _call(args, message, *, timeout=25, log=None):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=log or subprocess.DEVNULL,
                                stderr=subprocess.STDOUT, timeout=timeout,
                                env=dict(os.environ, HOME='/root', LC_ALL='C.UTF-8'))
    except (OSError, subprocess.TimeoutExpired):
        raise CertError(message) from None
    if result.returncode:
        raise CertError(message)


def _enable():
    if _unit(SERVICE).get('ActiveState') == 'failed':
        # A previous failed check is retained in history. It must not prevent
        # successful recovery after issuing a replacement certificate.
        _call(['systemctl', 'reset-failed', SERVICE], '无法重置上次续期服务失败状态')
    _call(['systemctl', 'enable', '--now', TIMER], '自动续期启用失败，请检查 systemd 定时器')
    if _timer_state(_unit(TIMER), _unit(SERVICE)) != 'enabled':
        raise CertError('自动续期状态异常，请检查定时器和最近续期结果')


@contextmanager
def http01_lock():
    """Serialize standalone HTTP-01 orders with domain certificates (same port 80)."""
    try:
        MAIN.mkdir(parents=True, mode=0o700, exist_ok=True)
        lock = (MAIN / '.acme-http01.lock').open('a')
    except OSError:
        raise CertError('无法创建证书验证锁文件，请检查面板目录权限') from None
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CertError('另一个 ACME HTTP-01 验证正在进行，请稍后重试') from None
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _validation_mode(ip):
    """Nginx 运行时通过共享 webroot 验证，未运行时仍使用 standalone。"""
    try:
        import nginx_sites
        component = nginx_sites.component()
    except (ImportError, OSError, RuntimeError, subprocess.SubprocessError):
        component = {}
    if not component.get('active'):
        return 'standalone'
    if not component.get('managed'):
        raise CertError('Nginx 正在运行但尚未接入 HuiLang 托管配置，'
                        '请先到「网站服务 → 反向代理」接入托管配置，再申请或续期 IP 证书')
    try:
        nginx_sites.ensure_acme_ip_config(ip)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        raise CertError('无法准备 Nginx 的 HTTP-01 验证配置：%s' % exc) from None
    return 'webroot'


def _allow_validation(open_port, mode='standalone'):
    if mode != 'webroot' and _port80() != 'free':
        raise CertError('TCP 80 已被占用或无法检查，请确认本机端口空闲后再申请')
    # Keep the original standalone HTTP-01 behavior, without widening an
    # existing restricted ACL or altering a manual firewall rule.
    if not open_port:
        return  # Never reopen a port manually closed after installation on timer runs.
    with node_firewall.lock():
        state, rules = node_firewall.state()
        if state != 'active':
            return
        covered = [r for r in rules if r['direction'] == 'IN' and '(v6)' not in r['to'] and
                   node_firewall.covers_port(r['to'], 80, 'tcp')]
        if covered:
            if not any(r['action'] == 'ALLOW' and r['from'] == 'Anywhere' and
                       ' on ' not in r['to'] for r in covered):
                raise CertError('TCP 80 已有访问限制，未覆盖原规则，请核对 HTTP-01 验证条件')
            return
        _call(['ufw', 'allow', 'proto', 'tcp', 'from', '0.0.0.0/0', 'to', 'any', 'port', '80'],
              '未能放行 TCP 80，请核对 UFW')


def _client():
    if ACME.is_file() and re.search(rb'--cert(?:ificate)?-profile\b', ACME.read_bytes()):
        return ACME
    local = MAIN / '.acme-ip' / 'acme.sh'
    if not local.exists():
        import urllib.request
        try:
            with urllib.request.urlopen(ACME_URL, timeout=30) as response:
                data = response.read(1024 * 1024)
        except (OSError, http.client.HTTPException):
            raise CertError('无法下载 acme.sh，请检查访问 GitHub 的网络') from None
    else:
        data = local.read_bytes()
    if hashlib.sha256(data).hexdigest() != ACME_SHA256:
        raise CertError('acme.sh 完整性检查失败，已取消安装')
    if not local.exists():
        _write(local, data, 0o700)
    return local


def _email():
    if os.environ.get('HUILANG_ACME_EMAIL'):
        return os.environ['HUILANG_ACME_EMAIL']
    for path in (MAIN / '.acme-ip/account.conf', ACME.parent / 'account.conf'):
        if path.is_file():
            match = re.search(r"^ACCOUNT_EMAIL='([^'\r\n]+)'$", path.read_text(errors='ignore'), re.M)
            if match:
                return match[1]
    return 'admin@huilang.me'


def _issue(ip, home, *, open_port):
    mode = _validation_mode(ip)
    client = _client()
    profile = '--certificate-profile' if b'--certificate-profile' in client.read_bytes() else '--cert-profile'
    LOG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def order():
        _allow_validation(open_port, mode)
        command = ['/bin/sh', str(client), '--home', str(home), '--config-home', str(home),
                   '--cert-home', str(home), '--issue', '-d', ip, '--listen-v4']
        if mode == 'webroot':
            import nginx_sites
            command.extend(['--webroot', str(nginx_sites.WEBROOT)])
        else:
            command.append('--standalone')
        command.extend(['--server', 'letsencrypt', '--accountemail', _email(), '--keylength', '2048',
                        profile, 'shortlived', '--days', '3', '--force'])
        # Only this dedicated home, not the root account's domains or old hooks.
        # We check renewal time under lock ourselves before forcing an order.
        _call(command, '签发失败，请检查公网 TCP 80、云安全组、ACME 客户端及签发次数限制',
              timeout=450, log=log)

    with LOG.open('ab') as log:
        os.fchmod(log.fileno(), 0o600)
        if mode == 'standalone':
            with http01_lock():
                order()
        else:
            order()


def _publish(ip, chain, key):
    info = _certificate(chain, ip)
    if not info['installed'] or not info['valid']:
        raise CertError('新证书类型、有效期或绑定 IP 不正确，未替换现有证书')
    _call(['openssl', 'verify', '-purpose', 'sslserver', '-verify_ip', ip, '-untrusted', str(chain), str(chain)],
          '新证书链未通过系统信任检查，未替换现有证书')
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(chain, key, password=b'')
    except (OSError, ValueError):
        raise CertError('证书和私钥不匹配，未替换现有证书') from None
    new = (chain.read_bytes(), key.read_bytes())
    old = ((MAIN / 'tls.crt').read_bytes(), (MAIN / 'tls.key').read_bytes())
    if old == new:
        return
    if not (MAIN / '.tls-original.key').exists():
        _write(MAIN / '.tls-original.crt', old[0])
        _write(MAIN / '.tls-original.key', old[1])
    try:
        _write(MAIN / 'tls.key', new[1])
        _write(MAIN / 'tls.crt', new[0], 0o644)
        _call(['/bin/bash', str(MAIN / 'tls/apply-cert.sh')], '证书应用失败', timeout=60)
    except (OSError, CertError):
        _write(MAIN / 'tls.key', old[1])
        _write(MAIN / 'tls.crt', old[0], 0o644)
        _call(['/bin/bash', str(MAIN / 'tls/apply-cert.sh'), 'rollback'],
              '已恢复原证书文件，但面板重载失败，请检查服务', timeout=60)
        raise CertError('新证书应用失败，已恢复原证书') from None


def _operate(action):
    ip = _server_ip()
    if not ip:
        raise CertError('未找到有效公网 IPv4，请检查主面板服务器地址')
    current = _certificate(MAIN / 'tls.crt', ip)
    if action == 'cert_enable':
        if not current['installed']:
            raise CertError('请先申请当前 IP 的证书')
        _enable()
        return '已开启 IP 证书自动续期'
    if action == 'cert_renew' and not current['installed']:
        raise CertError('未安装当前 IP 的证书，请先申请 IP 证书')
    if current['installed'] and current['valid']:
        if action == 'cert_issue' and time.time() - current['started'] < 36 * 3600:
            raise CertError('为避免频繁签发，请在上次签发满 36 小时后再重新申请')
        if action != 'cert_issue' and current['remaining'] > 3 * 86400:
            if action == 'install':
                _enable()
            return '当前证书有效，尚未到续期时间'
    home = MAIN / '.acme-ip'
    home.mkdir(mode=0o700, exist_ok=True)
    chain, key = home / ip / 'fullchain.cer', home / ip / (ip + '.key')
    cached = _certificate(chain, ip)
    # A previous run may have obtained the certificate but failed to publish it.
    # Recover that order instead of repeatedly issuing the same certificate.
    reuse = (cached['installed'] and cached['valid'] and cached['remaining'] > 3 * 86400
             and (not current['installed'] or cached['started'] > current['started']) and key.is_file())
    if not reuse:
        attempt = home / 'last-attempt'
        if attempt.exists() and time.time() - attempt.stat().st_mtime < 600:
            raise CertError('申请过于频繁，请在上次尝试 10 分钟后重试')
        attempt.touch(mode=0o600)
        _issue(ip, home, open_port=action != 'cert_renew')
        updated = _certificate(chain, ip)
        if (updated['started'] <= cached['started'] or updated['remaining'] <= 3 * 86400
                or (current['installed'] and updated['started'] <= current['started'])):
            raise CertError('未取得新的有效证书，保留现有证书')
    _publish(ip, chain, key)
    if action != 'cert_renew':
        _enable()
        return 'IP 证书已应用，已开启自动续期'
    return 'IP 证书已续期并应用'


def run(action):
    if action not in ACTIONS:
        raise ValueError('不支持的证书操作')
    try:
        with (MAIN / '.cert-issue.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CertError('证书操作或日志维护正在运行，请稍后重试') from None
            history = _history()
            try:
                message = _operate(action)
                success = True
            except CertError as exc:
                message, success = str(exc), False
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                message, success = '证书操作未完成，请核对文件权限、UFW 与后台服务', False
            entry = dict(at=int(time.time()), action=action, message=message, ok=success)
            _save_history([entry, *history])
            if not success:
                raise CertError(message)
            return message
    except OSError:
        raise CertError('无法更新证书状态，请检查后台服务和文件权限') from None


if __name__ == '__main__':
    try:
        print('[*]', run(sys.argv[1]))
    except (ValueError, CertError) as exc:
        sys.exit('[!] ' + str(exc))
