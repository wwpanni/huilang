"""Domain certificates for HuiLang reverse-proxy sites.

Uses the same pinned acme.sh client as the panel IP certificate, with a
dedicated ACME home.  Validation is HTTP-01: managed Nginx serves the shared
webroot (/var/www/huilang-acme) when every domain belongs to an enabled site,
otherwise acme.sh --standalone is used while TCP 80 is free.  Issuance and
manual renewal run as component jobs; a systemd timer renews certificates that
are inside the 30 day window after the first successful issuance.
"""
from contextlib import contextmanager
import fcntl
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import time
from pathlib import Path

import cert_admin
import huilang_time as clock
import node_firewall
from component_jobs import JobError, clean_output

BASE = Path('/opt/huilang/main')
STATE = BASE / 'apps'
CERTS_FILE = STATE / 'domain-certs.json'
CERT_DIR = STATE / 'certs'
ACME_HOME = BASE / '.acme-domain'
LOG = Path('/var/log/huilang/huilang-domain-cert.log')
WEBROOT = Path('/var/www/huilang-acme')
TIMER = 'huilang-domain-cert.timer'
SERVICE = 'huilang-domain-cert.service'
RENEW_DAYS = 30
MAX_DOMAINS = 20

_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_ID = re.compile(r'^[a-f0-9]{12}$')


def _atomic_bytes(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp = path.with_name('.tmp-' + path.name + '-' + secrets.token_hex(4))
    fd = os.open(os.fspath(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        os.replace(os.fspath(tmp), os.fspath(path))
        os.chmod(os.fspath(path), mode)
    except BaseException:
        try:
            os.unlink(os.fspath(tmp))
        except OSError:
            pass
        raise


def _load():
    try:
        text = CERTS_FILE.read_text(encoding='utf-8')
    except FileNotFoundError:
        return []
    except OSError:
        raise RuntimeError('无法读取域名证书清单，请检查文件权限') from None
    try:
        data = json.loads(text)
    except ValueError:
        raise RuntimeError('域名证书清单已损坏') from None
    if not isinstance(data, list) or len(data) > 500:
        raise RuntimeError('域名证书清单格式异常')
    records = []
    for item in data:
        if not isinstance(item, dict):
            raise RuntimeError('域名证书清单格式异常')
        cert_id = item.get('id')
        domains = item.get('domains')
        if (not isinstance(cert_id, str) or not _ID.match(cert_id)
                or not isinstance(domains, list) or not domains
                or not all(isinstance(d, str) and d and len(d) <= 253 for d in domains)):
            raise RuntimeError('域名证书清单格式异常')
        record = dict(id=cert_id, domains=list(domains),
                      created_at=int(item.get('created_at') or 0),
                      updated_at=int(item.get('updated_at') or 0),
                      last_attempt=int(item.get('last_attempt') or 0),
                      last_success=int(item.get('last_success') or 0),
                      last_result=str(item.get('last_result') or '')[:300],
                      mode=item.get('mode') if item.get('mode') in ('webroot', 'standalone') else '')
        records.append(record)
    seen = set()
    for record in records:
        if record['id'] in seen:
            raise RuntimeError('域名证书清单包含重复记录')
        seen.add(record['id'])
    return records


def _save(records):
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    _atomic_bytes(CERTS_FILE, json.dumps(records, ensure_ascii=False, indent=2).encode('utf-8'), 0o600)


@contextmanager
def _lock():
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    with open(STATE / '.domain-cert.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


@contextmanager
def _cert_lock(cert_id):
    """Non-blocking per-certificate lock shared by the timer and manual jobs."""
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    with open(STATE / ('.cert-' + cert_id + '.lock'), 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise JobError('该证书正在处理中，请稍后重试') from None
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _find(records, cert_id):
    if not isinstance(cert_id, str) or not _ID.match(cert_id):
        raise ValueError('无效的证书 ID')
    for record in records:
        if record['id'] == cert_id:
            return record
    raise ValueError('域名证书不存在')


def validate_domains(value):
    """Return normalized ASCII (punycode) hostnames from a string or list."""
    if isinstance(value, str):
        parts = re.split(r'[\s,;，；]+', value.strip())
    elif isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError('域名格式不正确')
            parts.extend(re.split(r'[\s,;，；]+', item.strip()))
    else:
        raise ValueError('请输入域名')
    domains = []
    for raw in parts:
        if not raw:
            continue
        name = raw.strip().rstrip('.').lower()
        if not name:
            continue
        if len(name) > 253:
            raise ValueError('域名过长：' + name[:60])
        try:
            ascii_name = name.encode('idna').decode('ascii').lower()
        except UnicodeError:
            raise ValueError('域名格式不正确：' + name[:60]) from None
        ascii_name = ascii_name.rstrip('.')
        if len(ascii_name) > 253 or '.' not in ascii_name:
            raise ValueError('域名格式不正确：' + name[:60])
        labels = ascii_name.split('.')
        if any(not _LABEL.match(label) for label in labels):
            raise ValueError('域名格式不正确：' + name[:60])
        if all(label.isdigit() for label in labels):
            raise ValueError('请填写域名而不是 IP 地址：' + name[:60])
        if ascii_name not in domains:
            domains.append(ascii_name)
    if not domains:
        raise ValueError('请至少填写一个域名')
    if len(domains) > MAX_DOMAINS:
        raise ValueError('一次最多申请 %d 个域名' % MAX_DOMAINS)
    return domains


def _cert_info(path):
    info = dict(installed=False, valid=False, domains=[], expires='', remaining=0,
                started=0, issuer='')
    try:
        cert = ssl._ssl._test_decode_cert(str(path))
        names = [v for k, v in cert.get('subjectAltName', ()) if k == 'DNS']
        issuer = cert.get('issuer', ())
        org = next((v for group in issuer for k, v in group if k == 'organizationName'), '')
        started = int(ssl.cert_time_to_seconds(cert['notBefore']))
        end = int(ssl.cert_time_to_seconds(cert['notAfter']))
        now = int(time.time())
        info.update(installed=True, domains=names, started=started,
                    expires=clock.stamp(end), remaining=max(0, end - now),
                    valid=started <= now < end, issuer=org)
    except (OSError, ValueError, KeyError, OverflowError):
        pass
    return info


def certificate_files(cert_id):
    """Return (fullchain, key) when both published files exist, else None."""
    if not isinstance(cert_id, str) or not _ID.match(cert_id):
        return None
    folder = CERT_DIR / cert_id
    chain, key = folder / 'fullchain.pem', folder / 'privkey.pem'
    if chain.is_file() and key.is_file():
        return chain, key
    return None


def list_certs():
    result = []
    for record in _load():
        item = dict(record)
        info = _cert_info(CERT_DIR / record['id'] / 'fullchain.pem')
        item.update(installed=info['installed'], valid=info['valid'], expires=info['expires'],
                    remaining=info['remaining'], cert_domains=info['domains'],
                    issuer=info['issuer'], files_ready=bool(certificate_files(record['id'])))
        result.append(item)
    return result


def acme_installed():
    return bool((cert_admin.ACME.is_file()) or (cert_admin.MAIN / '.acme-ip' / 'acme.sh').is_file())


def timer_status():
    return cert_admin._timer_state(cert_admin._unit(TIMER), cert_admin._unit(SERVICE))


def request_cert(domains, *, allow_overlap=False):
    domains = validate_domains(domains)
    with _lock():
        records = _load()
        if not allow_overlap:
            for record in records:
                shared = sorted(set(record['domains']) & set(domains))
                if shared:
                    raise ValueError('域名 %s 已在证书记录中，请直接续期，或删除原记录后重新申请' % '、'.join(shared))
        now = int(time.time())
        cert_id = secrets.token_hex(6)
        while any(item['id'] == cert_id for item in records):
            cert_id = secrets.token_hex(6)
        record = dict(id=cert_id, domains=domains, created_at=now, updated_at=now,
                      last_attempt=0, last_success=0, last_result='', mode='')
        records.append(record)
        _save(records)
        return record


def delete_cert(cert_id):
    if not isinstance(cert_id, str) or not _ID.match(cert_id):
        raise ValueError('无效的证书 ID')
    import nginx_sites
    using = [site.get('name') or site.get('id') for site in nginx_sites.list_sites()
             if site.get('cert_id') == cert_id]
    if using:
        raise ValueError('该证书正被反向代理站点使用：%s，请先修改或删除相关站点' % '、'.join(str(x) for x in using))
    with _lock():
        records = _load()
        record = _find(records, cert_id)
        records = [item for item in records if item['id'] != cert_id]
        _save(records)
    shutil.rmtree(CERT_DIR / record['id'], ignore_errors=True)
    return '域名证书已删除'


def _append_log(text):
    try:
        LOG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with LOG.open('a', encoding='utf-8') as handle:
            try:
                os.chmod(LOG, 0o600)
            except OSError:
                pass
            handle.write('[%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), clean_output(text, 4000)))
    except OSError:
        pass


def _acme_client():
    try:
        return cert_admin._client()
    except cert_admin.CertError as exc:
        raise JobError(str(exc)) from None


def _acme(client, args, timeout=420):
    """Run acme.sh with the pinned client; never expose raw output in the UI."""
    try:
        result = subprocess.run(['/bin/sh', str(client)] + list(args), capture_output=True,
                                text=True, errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        _append_log('acme.sh timed out')
        raise JobError('证书操作超时，请检查网络与 TCP 80 后重试') from None
    except OSError:
        raise JobError('无法运行 ACME 客户端，请检查服务器环境') from None
    _append_log('acme.sh exit=%s\n%s' % (result.returncode, (result.stdout or '') + '\n' + (result.stderr or '')))
    return result


def _ipv6_enabled():
    try:
        return Path('/proc/sys/net/ipv6/conf/all/disable_ipv6').read_text().strip() == '0'
    except OSError:
        return False


def _ensure_port80(mode):
    if mode == 'standalone':
        try:
            cert_admin._allow_validation(True)
        except cert_admin.CertError as exc:
            raise JobError(str(exc)) from None
        return
    with node_firewall.lock():
        state, rules = node_firewall.state()
        if state != 'active':
            return
        families = [(4, '0.0.0.0/0', 'Anywhere')]
        if _ipv6_enabled():
            families.append((6, '::/0', 'Anywhere (v6)'))
        for family, source, open_label in families:
            covered = [rule for rule in rules
                       if rule['direction'] == 'IN'
                       and (('(v6)' in rule['to']) == (family == 6))
                       and node_firewall.covers_port(rule['to'], 80, 'tcp')]
            if covered:
                if not any(rule['action'] == 'ALLOW' and rule['from'] == open_label
                           and ' on ' not in rule['to'] for rule in covered):
                    raise JobError('TCP 80 已有访问限制，未覆盖原规则，请核对 HTTP-01 验证条件')
                continue
            try:
                result = subprocess.run(['ufw', 'allow', 'proto', 'tcp', 'from', source,
                                         'to', 'any', 'port', '80',
                                         'comment', 'HuiLang ACME 80/tcp'],
                                        capture_output=True, text=True, errors='replace', timeout=12)
            except (OSError, subprocess.SubprocessError):
                raise JobError('未能放行 TCP 80，请核对 UFW') from None
            if result.returncode:
                raise JobError('未能放行 TCP 80，请核对 UFW')


def _choose_mode(domains):
    import nginx_sites
    component = nginx_sites.component()
    if component.get('active'):
        covered = set(nginx_sites.enabled_domains())
        missing = [domain for domain in domains if domain not in covered]
        if not component.get('managed') or missing:
            raise JobError('Nginx 正在运行。请先在「反向代理」中添加并启用包含以下域名的站点：%s，再申请证书'
                           % '、'.join(missing or domains))
        return 'webroot'
    if cert_admin._port80() == 'free':
        return 'standalone'
    raise JobError('TCP 80 已被占用。请先在「反向代理」中用 Nginx 托管这些域名，再申请证书')


def _issued_files(domains):
    folder = ACME_HOME / domains[0]
    return folder / 'fullchain.cer', folder / (domains[0] + '.key')


def _validate_issued(chain, key, domains):
    if not chain.is_file() or not key.is_file():
        raise JobError('ACME 未生成证书文件，请检查 /var/log/huilang/huilang-domain-cert.log')
    info = _cert_info(chain)
    if not info['installed'] or not info['valid']:
        raise JobError('新证书尚未生效或已过期，未替换现有证书')
    missing = [domain for domain in domains if domain not in info['domains']]
    if missing:
        raise JobError('新证书未包含全部域名（%s），未替换现有证书' % '、'.join(missing))
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(chain), str(key), password=b'')
    except (OSError, ValueError):
        raise JobError('证书和私钥不匹配，未替换现有证书') from None
    return info


def _publish(cert_id, chain, key):
    target = CERT_DIR / cert_id
    target.mkdir(parents=True, mode=0o700, exist_ok=True)
    old_chain = (target / 'fullchain.pem').read_bytes() if (target / 'fullchain.pem').is_file() else None
    old_key = (target / 'privkey.pem').read_bytes() if (target / 'privkey.pem').is_file() else None
    try:
        _atomic_bytes(target / 'privkey.pem', key.read_bytes(), 0o600)
        _atomic_bytes(target / 'fullchain.pem', chain.read_bytes(), 0o644)
    except OSError:
        if old_chain is not None:
            try:
                _atomic_bytes(target / 'fullchain.pem', old_chain, 0o644)
            except OSError:
                pass
        if old_key is not None:
            try:
                _atomic_bytes(target / 'privkey.pem', old_key, 0o600)
            except OSError:
                pass
        raise JobError('无法写入证书文件，请检查磁盘空间和权限') from None


def _enable_timer():
    try:
        result = subprocess.run(['systemctl', 'enable', '--now', TIMER], capture_output=True,
                                text=True, errors='replace', timeout=15)
    except (OSError, subprocess.SubprocessError):
        return '自动续期定时器启用失败，请检查 huilang-domain-cert.timer'
    if result.returncode:
        return '自动续期定时器启用失败，请检查 huilang-domain-cert.timer'
    return ''


def _perform(cert_id, renew):
    if not isinstance(cert_id, str) or not _ID.match(cert_id):
        raise ValueError('无效的证书 ID')
    with _cert_lock(cert_id):
        with _lock():
            records = _load()
            record = _find(records, cert_id)
        try:
            return _perform_locked(record, renew)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            try:
                with _lock():
                    records = _load()
                    for item in records:
                        if item['id'] == cert_id:
                            item.update(last_attempt=int(time.time()), updated_at=int(time.time()),
                                        last_result=(('续期失败：' if renew else '申请失败：')
                                                     + str(exc))[:300])
                            _save(records)
                            break
            except (RuntimeError, OSError):
                pass
            raise


def _perform_locked(record, renew):
    cert_id = record['id']
    domains = list(record['domains'])
    folder = CERT_DIR / cert_id
    published_chain, published_key = folder / 'fullchain.pem', folder / 'privkey.pem'
    published = _cert_info(published_chain)
    has_published = published_chain.is_file() and published_key.is_file()
    if renew and has_published and published['valid'] and published['remaining'] > RENEW_DAYS * 86400:
        days = published['remaining'] // 86400
        return '证书剩余 %d 天，尚未到续期时间（剩余不超过 %d 天时续签）' % (days, RENEW_DAYS)
    mode = _choose_mode(domains)
    client = _acme_client()
    chain, key = _issued_files(domains)
    run_order = True
    if not renew and chain.is_file() and key.is_file():
        cached = _cert_info(chain)
        if (cached['installed'] and cached['valid'] and cached['remaining'] > 3 * 86400
                and all(domain in cached['domains'] for domain in domains)):
            run_order = False
    if run_order:
        home = str(ACME_HOME)
        ACME_HOME.mkdir(parents=True, mode=0o700, exist_ok=True)
        args = ['--home', home, '--config-home', home, '--cert-home', home,
                '--issue', '--server', 'letsencrypt', '--keylength', '2048',
                '--accountemail', cert_admin._email()]
        for domain in domains:
            args.extend(['-d', domain])
        if mode == 'webroot':
            args.extend(['--webroot', str(WEBROOT)])
        else:
            args.append('--standalone')
        if renew:
            args.append('--force')
        if mode == 'standalone':
            with cert_admin.http01_lock():
                _ensure_port80(mode)
                result = _acme(client, args)
        else:
            _ensure_port80(mode)
            result = _acme(client, args)
        if result.returncode == 2 and not (chain.is_file() and key.is_file()):
            raise JobError('ACME 未签发证书，请检查域名解析、公网 80 端口与云安全组')
        if result.returncode not in (0, 2):
            raise JobError('证书申请失败，请检查域名解析、公网 80 端口、云安全组及签发频率限制；'
                           '详细日志见 /var/log/huilang/huilang-domain-cert.log')
    _validate_issued(chain, key, domains)
    with _lock():
        if not any(item['id'] == cert_id for item in _load()):
            return '证书记录已删除，已取消部署'
    _publish(cert_id, chain, key)
    now = int(time.time())
    action = '域名证书已续期并部署' if (renew and has_published) else '域名证书已签发并部署'
    warning = ''
    try:
        import nginx_sites
        if nginx_sites.component().get('active'):
            ok, message = nginx_sites.reload_nginx()
            if not ok:
                warning += '（证书已保存，但 Nginx 重载失败：%s）' % message
    except (RuntimeError, OSError, subprocess.SubprocessError):
        warning += '（证书已保存，但 Nginx 重载状态未确认，请到「反向代理」检查）'
    warning += _enable_timer()
    with _lock():
        records = _load()
        for item in records:
            if item['id'] == cert_id:
                item.update(mode=mode, last_attempt=now, last_success=now,
                            last_result=(action + warning)[:300], updated_at=now)
                _save(records)
                break
    return action + warning


def issue(cert_id):
    return _perform(cert_id, renew=False)


def renew(cert_id):
    return _perform(cert_id, renew=True)


def renew_due():
    """Renew every published certificate inside the renewal window. Returns (message, failures)."""
    try:
        records = _load()
    except RuntimeError as exc:
        return str(exc), 1
    if not records:
        return '没有托管的域名证书。', 0
    renewed = skipped = failed = 0
    for record in records:
        cert_id = record['id']
        files = certificate_files(cert_id)
        if not files:
            skipped += 1
            continue
        chain, _key = files
        info = _cert_info(chain)
        if not info['installed'] or not info['valid']:
            skipped += 1
            continue
        if info['remaining'] > RENEW_DAYS * 86400:
            skipped += 1
            continue
        try:
            _perform(cert_id, renew=True)
            renewed += 1
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            failed += 1
            _append_log('renew %s failed: %s' % (cert_id, exc))
    return '检查 %d 张域名证书：续期 %d，跳过 %d，失败 %d' % (len(records), renewed, skipped, failed), failed


def main(argv=None):
    import sys
    args = sys.argv if argv is None else argv
    if len(args) < 2 or args[1] != 'renew':
        print('usage: site_cert_admin.py renew', file=sys.stderr)
        return 2
    message, failed = renew_due()
    print(message)
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
