"""On-demand Docker management for HuiLang.

Docker is never installed automatically; the panel detects it, installs it
through the system package manager only when asked, and then exposes basic
container/image/compose operations.  Published container ports bypass UFW, so
the UI recommends binding to 127.0.0.1 and publishing through Nginx instead.
"""
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import component_jobs
from component_jobs import JobError, clean_output

BASE = Path('/opt/huilang/main')
STATE = BASE / 'apps'
PROJECTS_DIR = STATE / 'docker-projects'

_IMAGE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,199}$')
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_CONTAINER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
_ENV_KEY = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$')
_PROJECT = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}$')
_RESTART = ('no', 'always', 'unless-stopped', 'on-failure')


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


def _apt(args, timeout):
    return _run(['apt-get'] + list(args), timeout=timeout,
                env={'DEBIAN_FRONTEND': 'noninteractive'})


def _tail(result, fallback):
    if result is None:
        return fallback
    text = clean_output((result.stderr or '') + '\n' + (result.stdout or ''), 800)
    return text or fallback


def _docker_bin():
    return shutil.which('docker')


def _systemctl(args, timeout=10):
    try:
        return _run(['systemctl'] + list(args), timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def _active(unit):
    result = _systemctl(['is-active', '--quiet', unit], timeout=5)
    return bool(result is not None and result.returncode == 0)


def _enabled(unit):
    result = _systemctl(['is-enabled', '--quiet', unit], timeout=5)
    return bool(result is not None and result.returncode == 0)


def _compose_cmd(docker=None):
    """Return the argv prefix for compose v2/v1, or None."""
    docker = docker or _docker_bin()
    if not docker:
        return None
    try:
        result = _run([docker, 'compose', 'version'], timeout=6)
        if result.returncode == 0:
            return [docker, 'compose']
    except (OSError, subprocess.SubprocessError):
        pass
    legacy = shutil.which('docker-compose')
    if legacy:
        try:
            result = _run([legacy, 'version'], timeout=6)
            if result.returncode == 0:
                return [legacy]
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def component():
    """Read-only Docker detection for the status endpoint."""
    result = dict(installed=False, version='', active=False, enabled=False,
                  compose=False, compose_version='')
    docker = _docker_bin()
    if not docker:
        return result
    result['installed'] = True
    result['active'] = _active('docker')
    result['enabled'] = _enabled('docker')
    try:
        probe = _run([docker, '--version'], timeout=5)
        match = re.search(r'Docker version ([0-9][0-9A-Za-z.+_\-]*)',
                          (probe.stdout or '') + (probe.stderr or ''))
        if match:
            result['version'] = match.group(1)[:40]
    except (OSError, subprocess.SubprocessError):
        pass
    compose = _compose_cmd(docker)
    if compose:
        result['compose'] = True
        try:
            probe = _run(compose + ['version'], timeout=5)
            match = re.search(r'version\s+(v?[0-9][0-9A-Za-z.+_\-]*)',
                              (probe.stdout or '') + (probe.stderr or ''))
            if match:
                result['compose_version'] = match.group(1)[:40]
        except (OSError, subprocess.SubprocessError):
            pass
    return result


def _require_docker():
    docker = _docker_bin()
    if not docker:
        raise RuntimeError('请先安装 Docker')
    return docker


def containers():
    docker = _require_docker()
    fmt = ('{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t'
           '{{.Label "com.docker.compose.project"}}')
    result = _run([docker, 'ps', '-a', '--no-trunc', '--format', fmt], timeout=12)
    if result.returncode:
        raise RuntimeError('无法读取容器列表：%s' % _tail(result, 'Docker 服务未运行'))
    rows = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split('\t')
        if len(parts) < 7:
            parts += [''] * (7 - len(parts))
        cid, name, image, state, status, ports, project = parts[:7]
        rows.append(dict(id=cid[:12], name=name.strip() or cid[:12], image=image.strip(),
                         state=state.strip(), status=status.strip(), ports=ports.strip(),
                         project=project.strip()))
        if len(rows) >= 500:
            break
    return rows


def images():
    docker = _require_docker()
    result = _run([docker, 'images', '--format', '{{.Repository}}:{{.Tag}}\t{{.Size}}\t{{.CreatedSince}}'],
                  timeout=12)
    if result.returncode:
        raise RuntimeError('无法读取镜像列表：%s' % _tail(result, 'Docker 服务未运行'))
    rows = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split('\t')
        parts += [''] * (3 - len(parts))
        rows.append(dict(image=parts[0], size=parts[1], created=parts[2]))
        if len(rows) >= 200:
            break
    return rows


def _container_id(value):
    if not isinstance(value, str) or not _CONTAINER.match(value):
        raise ValueError('无效的容器 ID 或名称')
    return value


def container_action(action, container_id):
    if action not in ('start', 'stop', 'restart', 'remove'):
        raise ValueError('不支持的容器操作')
    container_id = _container_id(container_id)
    docker = _require_docker()
    verbs = {'start': '启动', 'stop': '停止', 'restart': '重启', 'remove': '删除'}
    if action == 'remove':
        args, timeout = [docker, 'rm', container_id], 40
    else:
        args, timeout = [docker, action, container_id], 60
    try:
        result = _run(args, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError('%s容器超时，请稍后刷新状态' % verbs[action]) from None
    if result.returncode:
        hint = '（运行中的容器请先停止）' if action == 'remove' else ''
        raise RuntimeError('%s容器失败%s：%s' % (verbs[action], hint, _tail(result, 'docker 命令失败')))
    return {'start': '容器已启动', 'stop': '容器已停止', 'restart': '容器已重启',
            'remove': '容器已删除'}[action]


def container_logs(container_id, tail=200):
    container_id = _container_id(container_id)
    try:
        tail = int(tail)
    except (TypeError, ValueError):
        tail = 200
    if not 1 <= tail <= 1000:
        raise ValueError('日志行数需在 1–1000 之间')
    docker = _require_docker()
    try:
        result = _run([docker, 'logs', '--tail', str(tail), container_id], timeout=20)
    except subprocess.TimeoutExpired:
        raise RuntimeError('读取容器日志超时') from None
    if result.returncode:
        raise RuntimeError('读取容器日志失败：%s' % _tail(result, 'docker 命令失败'))
    text = clean_output((result.stdout or '') + (result.stderr or ''), 30000)
    return dict(id=container_id, text=text or '（暂无日志）')


def validate_image(value):
    if not isinstance(value, str):
        raise ValueError('请填写镜像名称')
    image = value.strip()
    if not image or len(image) > 200:
        raise ValueError('请填写正确的镜像名称')
    if (not _IMAGE.match(image) or '//' in image or '..' in image
            or image.startswith('-') or any(ch.isspace() for ch in image)):
        raise ValueError('镜像名称格式不正确')
    base = image
    if '@' in image:
        base, _, digest = image.partition('@')
        if not re.fullmatch(r'sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128}', digest):
            raise ValueError('镜像摘要格式不正确')
    last = base.rsplit('/', 1)[-1]
    if last.count(':') > 1:
        raise ValueError('镜像名称格式不正确')
    if ':' in last and not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', last.split(':', 1)[1]):
        raise ValueError('镜像标签格式不正确')
    return image


def pull_image(image):
    image = validate_image(image)
    docker = _require_docker()
    try:
        result = _run([docker, 'pull', image], timeout=1200)
    except subprocess.TimeoutExpired:
        raise JobError('镜像拉取超时，请检查网络或镜像源') from None
    if result.returncode:
        raise JobError('镜像拉取失败，请检查镜像名称与网络', _tail(result, ''))
    return '镜像已拉取：' + image


def _split_lines(value, label, limit=30):
    if value is None:
        return []
    if isinstance(value, str):
        raw = value.splitlines()
    elif isinstance(value, (list, tuple)):
        raw = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError('%s格式不正确' % label)
            raw.extend(item.splitlines())
    else:
        raise ValueError('%s格式不正确' % label)
    out = []
    for item in raw:
        text = item.strip()
        if not text or text.startswith('#'):
            continue
        if len(text) > 4096 or '\x00' in text:
            raise ValueError('%s内容过长或包含无效字符' % label)
        out.append(text)
    if len(out) > limit:
        raise ValueError('%s最多 %d 项' % (label, limit))
    return out


def _parse_port(line):
    proto = 'tcp'
    spec = line
    if '/' in line:
        spec, raw_proto = line.rsplit('/', 1)
        proto = raw_proto.lower()
        if proto not in ('tcp', 'udp'):
            raise ValueError('端口协议只支持 tcp 或 udp')
    parts = spec.split(':')
    if len(parts) == 1:
        host, host_port, container_port = '', '', parts[0]
    elif len(parts) == 2:
        host, host_port, container_port = '', parts[0], parts[1]
    elif len(parts) == 3:
        host, host_port, container_port = parts
    else:
        raise ValueError('端口映射格式不正确，使用 [主机IP:]主机端口:容器端口[/udp]')
    if host:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError('主机 IP 格式不正确（仅支持 IPv4）') from None
        if address.version != 4:
            raise ValueError('主机 IP 仅支持 IPv4')
    if host_port:
        if not re.fullmatch(r'[0-9]{1,5}', host_port) or not 1 <= int(host_port) <= 65535:
            raise ValueError('主机端口需在 1–65535 之间')
    if not re.fullmatch(r'[0-9]{1,5}', container_port) or not 1 <= int(container_port) <= 65535:
        raise ValueError('容器端口需在 1–65535 之间')
    text = ''
    if host:
        text += host + ':'
    if len(parts) >= 2:
        text += host_port + ':'
    text += container_port
    if proto != 'tcp':
        text += '/' + proto
    return text


def _parse_env(line):
    if '=' not in line:
        raise ValueError('环境变量需使用 KEY=VALUE 格式')
    key, value = line.split('=', 1)
    if not _ENV_KEY.match(key):
        raise ValueError('环境变量名格式不正确：%s' % key[:40])
    if len(value) > 4096:
        raise ValueError('环境变量值过长：%s' % key)
    return key + '=' + value


def _parse_volume(line):
    parts = line.split(':')
    if len(parts) < 2 or len(parts) > 3:
        raise ValueError('挂载需使用 主机目录:容器目录[:ro|rw] 格式')
    host, container = parts[0], parts[1]
    mode = parts[2] if len(parts) == 3 else ''
    if not host.startswith('/') or not container.startswith('/'):
        raise ValueError('挂载路径需使用绝对路径')
    if mode not in ('', 'ro', 'rw'):
        raise ValueError('挂载模式只支持 ro 或 rw')
    text = host + ':' + container + (':' + mode if mode else '')
    return text


def validate_run(config):
    if not isinstance(config, dict):
        raise ValueError('无效的容器参数')
    allowed = {'name', 'image', 'ports', 'env', 'volumes', 'restart'}
    if config.keys() - allowed:
        raise ValueError('无效的容器参数')
    image = validate_image(config.get('image'))
    name = config.get('name') or ''
    if not isinstance(name, str):
        raise ValueError('容器名称格式不正确')
    name = name.strip()
    if name and not _NAME.match(name):
        raise ValueError('容器名只能包含字母、数字、点、下划线和连字符，最长 64 个字符')
    restart = config.get('restart') or 'no'
    if restart not in _RESTART:
        raise ValueError('不支持的重启策略')
    ports = [_parse_port(line) for line in _split_lines(config.get('ports'), '端口映射', 30)]
    env = [_parse_env(line) for line in _split_lines(config.get('env'), '环境变量', 50)]
    volumes = [_parse_volume(line) for line in _split_lines(config.get('volumes'), '卷挂载', 30)]
    return dict(name=name, image=image, ports=ports, env=env, volumes=volumes, restart=restart)


def run_container(config):
    args = validate_run(config)
    docker = _require_docker()
    cmd = [docker, 'run', '-d']
    if args['name']:
        cmd += ['--name', args['name']]
    cmd += ['--restart', args['restart']]
    for port in args['ports']:
        cmd += ['-p', port]
    for item in args['env']:
        cmd += ['-e', item]
    for item in args['volumes']:
        cmd += ['-v', item]
    cmd.append(args['image'])
    try:
        result = _run(cmd, timeout=900)
    except subprocess.TimeoutExpired:
        raise JobError('创建容器超时，请检查网络与镜像拉取速度') from None
    if result.returncode:
        raise JobError('容器创建失败，请检查镜像、端口占用与参数', _tail(result, ''))
    return '容器已创建并启动：' + (args['name'] or args['image'])


def service_action(action):
    if action not in ('start', 'stop', 'restart'):
        raise ValueError('不支持的 Docker 服务操作')
    verbs = {'start': '启动', 'stop': '停止', 'restart': '重启'}
    result = _systemctl([action, 'docker'], timeout=60)
    if result is None or result.returncode:
        raise RuntimeError('%s Docker 服务失败：%s' % (verbs[action], _tail(result, 'systemctl 命令失败')))
    return 'Docker 服务已' + verbs[action]


def validate_project_name(name):
    if not isinstance(name, str) or not _PROJECT.match(name):
        raise ValueError('项目名需为 1–32 位小写字母、数字、下划线或连字符，且以字母或数字开头')
    return name


def _project_path(name):
    return PROJECTS_DIR / name / 'compose.yml'


def save_compose(name, content):
    name = validate_project_name(name)
    if not isinstance(content, str):
        raise ValueError('请填写 Compose YAML')
    content = content.replace('\r\n', '\n')
    if not content.strip():
        raise ValueError('请填写 Compose YAML')
    if len(content.encode('utf-8')) > 65536:
        raise ValueError('Compose 文件过大（最大 64 KB）')
    if '\x00' in content:
        raise ValueError('Compose 文件包含无效字符')
    docker = _require_docker()
    compose = _compose_cmd(docker)
    if not compose:
        raise ValueError('未检测到 Docker Compose，请先安装 Docker 并确认 Compose 组件可用')
    folder = PROJECTS_DIR / name
    try:
        PROJECTS_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
        folder.mkdir(mode=0o700, exist_ok=True)
        os.chmod(folder, 0o700)
        probe = folder / ('.validate-' + secrets.token_hex(4) + '.yml')
        probe.write_text(content, encoding='utf-8')
        os.chmod(probe, 0o600)
    except OSError:
        raise RuntimeError('无法写入 Compose 项目目录，请检查权限') from None
    try:
        result = _run(compose + ['-f', str(probe), '-p', name, 'config', '-q'], timeout=25)
        if result.returncode:
            raise ValueError('Compose 文件校验失败：%s' % _tail(result, 'YAML 格式或变量有误'))
    except subprocess.TimeoutExpired:
        raise ValueError('Compose 文件校验超时，请确认文件内容') from None
    finally:
        try:
            probe.unlink()
        except OSError:
            pass
    try:
        tmp = folder / ('.tmp-compose-' + secrets.token_hex(4) + '.yml')
        tmp.write_text(content, encoding='utf-8')
        os.chmod(tmp, 0o600)
        os.replace(os.fspath(tmp), os.fspath(folder / 'compose.yml'))
    except OSError:
        raise RuntimeError('无法保存 Compose 文件，请检查磁盘空间与权限') from None
    return 'Compose 文件已保存：' + name


def compose_read(name):
    name = validate_project_name(name)
    path = _project_path(name)
    try:
        return path.read_text(encoding='utf-8')
    except FileNotFoundError:
        raise ValueError('Compose 项目不存在') from None
    except OSError:
        raise RuntimeError('无法读取 Compose 文件') from None


def compose_projects():
    result = []
    try:
        folders = sorted(PROJECTS_DIR.iterdir()) if PROJECTS_DIR.is_dir() else []
    except OSError:
        return result
    for folder in folders:
        path = folder / 'compose.yml'
        try:
            if folder.is_dir() and path.is_file():
                result.append(dict(name=folder.name, updated_at=int(path.stat().st_mtime),
                                   path=str(folder)))
        except OSError:
            continue
        if len(result) >= 200:
            break
    return result


def compose_up(name):
    name = validate_project_name(name)
    path = _project_path(name)
    if not path.is_file():
        raise JobError('Compose 项目不存在')
    docker = _require_docker()
    compose = _compose_cmd(docker)
    if not compose:
        raise JobError('未检测到 Docker Compose，请先安装 Docker 并确认 Compose 组件可用')
    component_jobs.report('正在拉取镜像并启动 Compose 容器…', 15)
    try:
        result = _run(compose + ['-f', str(path), '-p', name, 'up', '-d'], timeout=1800)
    except subprocess.TimeoutExpired:
        raise JobError('Compose 部署超时，请检查镜像拉取') from None
    if result.returncode:
        raise JobError('Compose 部署失败，请检查镜像、端口占用与 compose 文件', _tail(result, ''))
    component_jobs.report('正在确认 Compose 部署结果…', 90)
    return 'Compose 项目已部署：' + name


def compose_down(name):
    name = validate_project_name(name)
    path = _project_path(name)
    if not path.is_file():
        raise JobError('Compose 项目不存在')
    docker = _require_docker()
    compose = _compose_cmd(docker)
    if not compose:
        raise JobError('未检测到 Docker Compose')
    component_jobs.report('正在停止并移除 Compose 容器与网络…', 15)
    try:
        result = _run(compose + ['-f', str(path), '-p', name, 'down'], timeout=300)
    except subprocess.TimeoutExpired:
        raise JobError('停止 Compose 项目超时') from None
    if result.returncode:
        raise JobError('Compose 停止失败', _tail(result, ''))
    component_jobs.report('正在确认 Compose 停止结果…', 90)
    return 'Compose 项目已停止并移除容器：' + name


def install():
    """Install (or start) Docker and try to provide a compose CLI. Runs in a job."""
    docker = _docker_bin()
    already = bool(docker)
    if not docker:
        component_jobs.report('正在更新系统软件源…', 10)
        try:
            _apt(['update', '-qq'], timeout=150)
        except (OSError, subprocess.SubprocessError):
            raise JobError('无法执行系统软件包更新，请检查网络与软件源') from None
        component_jobs.report('正在安装 Docker 软件包…', 25)
        try:
            result = _apt(['install', '-y', '-qq', '--no-remove',
                           '-o', 'Dpkg::Options::=--force-confold', 'docker.io'], timeout=900)
        except subprocess.TimeoutExpired:
            raise JobError('Docker 安装超时，请稍后重试') from None
        except OSError:
            raise JobError('无法执行系统软件包安装') from None
        if result.returncode and not _docker_bin():
            raise JobError('Docker 安装失败，请检查系统软件源与网络',
                           clean_output((result.stderr or '') + '\n' + (result.stdout or ''), 2500))
        docker = _docker_bin()
        if not docker:
            raise JobError('Docker 安装完成但未找到可执行文件')
    else:
        component_jobs.report('检测到已有 Docker，准备启动服务…', 25)
    component_jobs.report('正在启动 Docker 服务…', 65)
    result = _systemctl(['enable', '--now', 'docker'], timeout=60)
    if result is None or result.returncode:
        raise JobError('Docker 服务启动失败，请检查系统日志', _tail(result, ''))
    component_jobs.report('正在等待 Docker 服务就绪…', 75)
    last_probe = None
    for _ in range(20):
        try:
            last_probe = _run([docker, 'info'], timeout=6)
        except (OSError, subprocess.SubprocessError):
            last_probe = None
        if last_probe is not None and last_probe.returncode == 0:
            break
        time.sleep(1)
    else:
        raise JobError('Docker 服务未能就绪，请检查 journalctl -u docker',
                       _tail(last_probe, ''))
    component_jobs.report('正在检查 Docker Compose 组件…', 85)
    compose = _compose_cmd(docker)
    note = ''
    if not compose:
        try:
            _apt(['update', '-qq'], timeout=150)
        except (OSError, subprocess.SubprocessError):
            pass
        for package in ('docker-compose-v2', 'docker-compose-plugin', 'docker-compose'):
            try:
                probe = _apt(['install', '-y', '-qq', '--no-remove',
                              '-o', 'Dpkg::Options::=--force-confold', package], timeout=300)
            except (OSError, subprocess.SubprocessError):
                continue
            compose = _compose_cmd(docker)
            if compose:
                break
    component_jobs.report('完成检查', 95)
    if compose:
        base = 'Docker 已启动，Compose 已可用' if already else 'Docker 已安装并启动，Compose 已可用'
    else:
        note = '；未检测到 Compose 组件，容器与镜像功能仍可用'
        base = 'Docker 已启动' if already else 'Docker 已安装并启动'
    return base + note


def uninstall():
    """Stop Docker and remove apt-managed Docker packages, keeping /var/lib/docker data."""
    if not _docker_bin():
        raise JobError('未检测到 Docker，无需卸载')
    component_jobs.report('正在停止并禁用 Docker 服务…', 10)
    _systemctl(['disable', '--now', 'docker'], timeout=60)
    component_jobs.report('正在卸载 Docker 软件包…', 35)
    candidates = ['docker.io', 'docker-ce', 'docker-ce-cli', 'docker-ce-rootless-extras',
                  'docker-compose-plugin', 'docker-compose-v2', 'docker-compose',
                  'docker-buildx-plugin']
    packages = _installed_packages(candidates)
    if packages:
        try:
            result = _apt(['remove', '-y', '-qq', '--no-remove',
                           '-o', 'Dpkg::Options::=--force-confold', *packages], timeout=600)
        except subprocess.TimeoutExpired:
            raise JobError('Docker 卸载超时，请稍后重试') from None
        except (OSError, subprocess.SubprocessError):
            raise JobError('无法执行系统软件包卸载') from None
        if result.returncode and _docker_bin():
            raise JobError('Docker 软件包卸载失败，请检查系统软件源与 dpkg 状态',
                           clean_output((result.stderr or '') + '\n' + (result.stdout or ''), 2500))
    if _docker_bin():
        # 安装来源可能是其他 Docker 包（如 docker-ce-cli），按可执行文件归属再移除一次。
        binary = _docker_bin()
        try:
            probe = _run(['dpkg-query', '-S', binary], timeout=5)
            owner = probe.stdout.strip().split(':', 1)[0].strip() if probe.returncode == 0 else ''
        except (OSError, subprocess.SubprocessError):
            owner = ''
        if owner and re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,63}', owner) and owner not in packages:
            try:
                result = _apt(['remove', '-y', '-qq', '--no-remove',
                               '-o', 'Dpkg::Options::=--force-confold', owner], timeout=600)
            except (OSError, subprocess.SubprocessError):
                result = None
            if result is not None and not result.returncode:
                packages.append(owner)
    if _docker_bin():
        raise JobError('Docker 仍未移除，请检查 docker 可执行文件的软件包归属')
    component_jobs.report('清理完成', 96)
    return '已卸载 Docker 软件包，容器与镜像数据保留在 /var/lib/docker'
