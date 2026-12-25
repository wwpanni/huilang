#!/usr/bin/python3 -I
"""Root-only, local SSH management console for HuiLang."""

import fcntl
import getpass
import http.client
import os
import re
import ssl
import subprocess
import sys
import time
import warnings
from contextlib import contextmanager
from pathlib import Path

MAIN = Path('/opt/huilang/main')
INSTALL_LOCK = Path('/run/huilang-install.lock')

if __name__ == '__main__':
    if os.geteuid() != 0:
        sys.exit('请以 root 身份运行：sudo huilang')
    sys.path.insert(0, str(MAIN))

import panel_auth
import panel_update
import subscriptions
import node_firewall


MENU = '''
  HuiLang  ·  主面板管理  {version}
  ─────────────────────────────
  1. 查看面板地址
  2. 修改用户名和密码
  3. 修改面板访问路径
  4. 更新到最新正式版
  5. 卸载 HuiLang
  6. 清空防火墙黑名单
  0. 退出
'''


def confirm(message):
    return input(message + ' [y/N]：').strip().lower() in ('y', 'yes')


@contextmanager
def editing():
    # Do not hold the installer lock while waiting for terminal input.
    with INSTALL_LOCK.open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('安装、更新或配置修改正在进行，请稍后重试') from None
        if (MAIN / 'VERSION').read_text().strip() != panel_update.CURRENT:
            raise RuntimeError('程序版本已变化，请重新运行 huilang')
        if panel_update.status()['job']['status'] in panel_update.BUSY:
            raise RuntimeError('正在更新，请等待完成后重试')
        yield


def prefix(value):
    match = re.fullmatch(r'/?([A-Za-z0-9._-]{1,64})/?', value)
    if not match or match[1] in ('.', '..'):
        raise ValueError('请输入单段路径，只能用 1–64 个字母、数字、点、下划线或短横线')
    return '/' + match[1]


def address(port, path):
    try:
        host = subscriptions.server_host((MAIN / 'server_ip').read_text().strip())
    except OSError:
        host = ''
    if not host:
        print('未记录有效的服务器地址，请将 <服务器IP> 替换为实际公网 IP。')
    return f'https://{host or "<服务器IP>"}:{port}{path}/login'


def show_address():
    port = panel_update.panel_port('huilang-main')
    path = prefix((MAIN / 'url_prefix').read_text().strip())
    print('主面板登录地址：' + address(port, path))


def _run_ufw(*args):
    result = subprocess.run(
        ['ufw', *args], capture_output=True, text=True, timeout=20,
        env=dict(os.environ, LC_ALL='C.UTF-8'),
    )
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or 'ufw 命令失败').strip()[:200])
    return result.stdout or ''


def clear_firewall_blacklist():
    with node_firewall.lock():
        state, rules = node_firewall.state()
        if state == 'missing':
            raise RuntimeError('未安装 ufw，无法清空防火墙黑名单')
        if state != 'active':
            print('UFW 未启用，当前没有防火墙黑名单。')
            return
        blocked = [
            rule for rule in rules
            if rule.get('direction') == 'IN'
            and rule.get('action') in ('DENY', 'REJECT')
        ]
        if not blocked:
            print('当前没有防火墙黑名单规则。')
            return
        print('发现 %d 条防火墙黑名单规则：' % len(blocked))
        for rule in blocked:
            print('  #%s %s %s → %s' % (
                rule.get('num'), rule.get('action'),
                rule.get('from') or 'Anywhere', rule.get('to') or 'Anywhere'))
        if not confirm('确认清空以上防火墙黑名单规则？'):
            print('已取消。')
            return
        removed = 0
        while True:
            state, current = node_firewall.state()
            if state != 'active':
                break
            target = next((
                rule for rule in current
                if rule.get('direction') == 'IN'
                and rule.get('action') in ('DENY', 'REJECT')
            ), None)
            if not target:
                break
            _run_ufw('--force', 'delete', str(target['num']))
            removed += 1
            if removed > len(blocked) + 20:
                raise RuntimeError('黑名单规则数量异常，已停止，请检查 ufw status numbered')
        try:
            subprocess.run(
                ['systemctl', 'start', '--no-block', 'huilang-firewall-save.service'],
                capture_output=True, text=True, timeout=5, check=True,
            )
        except (OSError, subprocess.SubprocessError):
            print('警告：黑名单已清空，但防火墙即时快照未能启动，请稍后检查 huilang-firewall-save.service。')
    print('已清空 %d 条防火墙黑名单规则。' % removed)


def revoke_views():
    try:
        panel_auth.revoke_delegations(MAIN.parent / 'limit/data/tenants.json')
    except (OSError, ValueError, TypeError, AttributeError):
        print('警告：无法立即撤销管理员的租户代管授权，请检查租户数据。')


def change_account():
    path = MAIN / 'panel_auth.json'
    previous = panel_auth.read(path)
    if previous[0]:
        print('当前管理员：' + ''.join(c for c in previous[0] if c.isprintable()))
        print('用户名或密码可留空保留原值。')
    else:
        print('没有可用的主面板账号，请同时设置用户名和密码。')
    user = input('新用户名：').strip() or previous[0]
    panel_auth.validate_user(user)
    with warnings.catch_warnings():
        # Never fall back to an echoed password, including on a broken SSH tty.
        warnings.simplefilter('error', getpass.GetPassWarning)
        password = getpass.getpass('新密码（至少 8 位，输入不显示）：')
        if password and len(password) < 8:
            raise ValueError('新密码至少 8 位')
        if password and password != getpass.getpass('再次输入新密码：'):
            raise ValueError('两次密码不一致，未保存')
    if not password and user == previous[0]:
        print('账号未修改。')
        return
    if not confirm('保存修改并注销原有管理员登录？'):
        return
    with editing():
        panel_auth.change(path, previous, user, password)
        revoke_views()
    print(f'管理员账号已更新，用户名：{user}。请重新登录主面板。')


def login_ready(port, path):
    # Only contact the local Gunicorn socket, never a proxy or the external IP.
    # The deployed certificate may be self-signed and is not issued for loopback.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    pem = (MAIN / 'tls.crt').read_text().split('-----END CERTIFICATE-----', 1)[0]
    cert = ssl.PEM_cert_to_DER_cert(pem.strip() + '\n-----END CERTIFICATE-----')
    conn = http.client.HTTPSConnection('127.0.0.1', port, timeout=2, context=context)
    try:
        conn.connect()
        if conn.sock.getpeercert(binary_form=True) != cert:
            return False
        conn.request('GET', path + '/login')
        resp = conn.getresponse()
        return resp.status == 200 and b'<title>HuiLang</title>' in resp.read(4096)
    finally:
        conn.close()


def restart_panel(port, path):
    subprocess.run(['systemctl', 'restart', 'huilang-main.service'], timeout=60, check=True)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if login_ready(port, path):
                return
        except (OSError, http.client.HTTPException):
            pass  # Type=simple can be active before Gunicorn is accepting requests.
        time.sleep(0.5)
    raise RuntimeError('主面板登录页未就绪')


def change_path():
    file = MAIN / 'url_prefix'
    original = file.read_bytes()
    old = prefix(original.decode().strip())
    port = panel_update.panel_port('huilang-main')
    print('当前路径：' + old)
    value = input('新访问路径（例如 /panel，回车取消）：').strip()
    if not value:
        return
    new = prefix(value)
    if new in ('/static', '/sub'):
        raise ValueError('该路径已用于静态资源或订阅，请更换')
    if new == old:
        print('路径未修改。')
        return
    url = address(port, new)
    print('新登录地址：' + url)
    if not confirm('旧地址将失效，确认修改并重启主面板？'):
        return
    with editing():
        if file.read_bytes() != original or panel_update.panel_port('huilang-main') != port:
            raise RuntimeError('面板配置已变化，请重试')
        panel_auth.atomic_write(file, (new + '\n').encode())
        try:
            restart_panel(port, new)
        except (Exception, KeyboardInterrupt):
            print('新入口验证失败，正在恢复原路径…')
            panel_auth.atomic_write(file, original)
            try:
                restart_panel(port, old)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                raise RuntimeError('原路径已写回，但登录页未就绪，请检查 systemctl status huilang-main') from None
            raise RuntimeError('已恢复原入口：' + address(port, old)) from None
        revoke_views()
    print('路径已修改，请重新登录：' + url)


def update_latest():
    print('正在检查 GitHub 正式版…', flush=True)
    info = panel_update.check(refresh=True)
    if info['job']['status'] in panel_update.BUSY:
        print('已有更新任务：' + info['job']['message'])
        return
    if info.get('warning'):
        raise RuntimeError(info['warning'])
    print(f"本机：{info['current']}    最新正式版：{info['latest']}")
    if not info['available']:
        print('没有更新的正式版。')
        return
    print('更新说明：')
    print(''.join(c for c in info['notes'] if c.isprintable() or c == '\n') or '（无）')
    if not info['installable']:
        raise RuntimeError('该正式版缺少可校验的安装包')
    if not confirm('更新会短暂重启服务。已备份并确认更新？'):
        return
    panel_update.seen(info['latest'])
    panel_update.start(info['latest'], info['revision'], True)
    print('后台更新已提交，可断开 SSH。请在主面板版本入口查看结果，或执行 systemctl status huilang-update.service。')


def installer(action):
    # Use the local copy: uninstall must also work without access to GitHub.
    os.execv('/bin/bash', ['/bin/bash', str(MAIN / 'install.sh'), action])


def main(args):
    if len(args) == 1 and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', args[0]):
        installer(args[0])
    if args not in ([], ['update'], ['uninstall']):
        print('用法：huilang [update | uninstall | vX.Y.Z]')
        return 2
    if not sys.stdin.isatty():
        print('请使用交互式 SSH 终端运行（远程命令可用 ssh -t）。')
        return 1
    operations = {'1': show_address, '2': change_account, '3': change_path, '4': update_latest,
                  '5': lambda: installer('uninstall'), '6': clear_firewall_blacklist}
    while True:
        if not args:
            print(MENU.format(version=panel_update.CURRENT))
        choice = ('4' if args == ['update'] else '5') if args else input('请选择 [0–6]：').strip()
        if choice == '0':
            return 0
        if choice not in operations:
            print('请输入 0 到 6 之间的数字。')
            continue
        try:
            operations[choice]()
        except getpass.GetPassWarning:
            print('无法关闭终端回显，已取消密码输入。')
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            print(f'操作失败：{exc}')
        else:
            if args:
                return 0
            continue
        if args:
            return 1


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        sys.exit('\n已退出。')
