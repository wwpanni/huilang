"""Server file manager for the main panel (admin only; panel runs as root)."""
import os
import secrets
import shutil
import stat as statmod
from pathlib import Path

MAX_READ = 512 * 1024
MAX_WRITE = 2 * 1024 * 1024
MAX_UPLOAD = 32 * 1024 * 1024
MAX_ENTRIES = 5000
CRITICAL = {'/', '/bin', '/boot', '/dev', '/etc', '/lib', '/lib32', '/lib64', '/libx32',
            '/proc', '/root', '/run', '/sbin', '/sys', '/usr', '/var'}


def _path(value, name='路径'):
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ValueError('无效的%s' % name)
    if '\x00' in value or '\r' in value or '\n' in value:
        raise ValueError('%s包含无效字符' % name)
    if not value.startswith('/'):
        raise ValueError('%s必须是绝对路径' % name)
    return os.path.normpath(value)


def list_dir(path):
    path = _path(path)
    if not os.path.isdir(path):
        raise ValueError('目录不存在或不是目录')
    entries = []
    truncated = False
    try:
        with os.scandir(path) as iterator:
            for entry in iterator:
                if len(entries) >= MAX_ENTRIES:
                    truncated = True
                    break
                try:
                    info = entry.stat(follow_symlinks=False)
                    is_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    continue
                entries.append({
                    'name': entry.name, 'type': 'dir' if is_dir else 'file',
                    'link': entry.is_symlink(), 'size': int(info.st_size),
                    'mtime': int(info.st_mtime), 'mode': statmod.filemode(info.st_mode),
                })
    except OSError:
        raise RuntimeError('无法读取目录，请检查权限') from None
    entries.sort(key=lambda item: (0 if item['type'] == 'dir' else 1, item['name'].lower()))
    parent = '/' if path == '/' else os.path.dirname(path)
    return dict(path=path, parent=parent, entries=entries, truncated=truncated)


def list_tree(path):
    """Directories only, for the left directory tree (lazy expansion)."""
    path = _path(path)
    if not os.path.isdir(path):
        raise ValueError('目录不存在或不是目录')
    dirs = []
    try:
        with os.scandir(path) as iterator:
            for entry in iterator:
                if len(dirs) >= MAX_ENTRIES:
                    break
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                dirs.append({'name': entry.name, 'path': os.path.join(path, entry.name)})
    except OSError:
        raise RuntimeError('无法读取目录，请检查权限') from None
    dirs.sort(key=lambda item: item['name'].lower())
    return dict(path=path, dirs=dirs)


def read_file(path):
    path = _path(path)
    if not os.path.isfile(path):
        raise ValueError('文件不存在或不是普通文件')
    try:
        size = os.path.getsize(path)
    except OSError:
        raise RuntimeError('无法读取文件信息') from None
    if size > MAX_READ:
        raise ValueError('文件过大（最大 512 KB），请下载后查看')
    try:
        with open(path, 'rb') as handle:
            data = handle.read(MAX_READ + 1)
    except OSError:
        raise RuntimeError('无法读取文件，请检查权限') from None
    if len(data) > MAX_READ:
        raise ValueError('文件过大（最大 512 KB），请下载后查看')
    if b'\x00' in data:
        return dict(path=path, binary=True, size=size, content='')
    try:
        content = data.decode('utf-8')
    except UnicodeDecodeError:
        return dict(path=path, binary=True, size=size, content='')
    return dict(path=path, binary=False, size=size, content=content)


def write_file(path, content, overwrite=True):
    path = _path(path)
    if not isinstance(content, str):
        raise ValueError('无效的文件内容')
    data = content.encode('utf-8')
    if len(data) > MAX_WRITE:
        raise ValueError('文件内容过大（最大 2 MB）')
    parent = os.path.dirname(path) or '/'
    if not os.path.isdir(parent):
        raise ValueError('上级目录不存在')
    if os.path.isdir(path):
        raise ValueError('目标是目录，不能作为文件保存')
    exists = os.path.lexists(path)
    if exists and not overwrite:
        raise ValueError('文件已存在，请更换名称')
    if path in CRITICAL:
        raise ValueError('禁止修改系统关键路径：%s' % path)
    mode = 0o644
    if exists and not os.path.islink(path):
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            pass
    temp = os.path.join(parent, '.huilang-file-' + secrets.token_hex(6))
    try:
        with open(temp, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    except OSError:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise RuntimeError('无法保存文件，请检查权限与磁盘空间') from None
    return '文件已保存'


def make_dir(path):
    path = _path(path)
    if os.path.lexists(path):
        raise ValueError('路径已存在')
    parent = os.path.dirname(path) or '/'
    if not os.path.isdir(parent):
        raise ValueError('上级目录不存在')
    try:
        os.mkdir(path, 0o755)
    except OSError:
        raise RuntimeError('无法创建目录，请检查权限') from None
    return '目录已创建'


def rename_path(source, target):
    source = _path(source, '源路径')
    target = _path(target, '目标路径')
    if source in CRITICAL:
        raise ValueError('禁止重命名系统关键路径：%s' % source)
    if source == target:
        return '路径未变化'
    if not os.path.lexists(source):
        raise ValueError('源路径不存在')
    if os.path.lexists(target):
        raise ValueError('目标路径已存在')
    if not os.path.isdir(os.path.dirname(target) or '/'):
        raise ValueError('目标上级目录不存在')
    try:
        os.rename(source, target)
    except OSError:
        raise RuntimeError('无法重命名，请检查权限与挂载点') from None
    return '重命名成功'


def delete_path(path):
    path = _path(path)
    if path in CRITICAL:
        raise ValueError('禁止删除系统关键路径：%s' % path)
    if not os.path.lexists(path):
        raise ValueError('路径不存在')
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    except OSError:
        raise RuntimeError('无法删除，请检查权限与占用') from None
    return '已删除'


def file_for_download(path):
    path = _path(path)
    if not os.path.isfile(path):
        raise ValueError('文件不存在或不是普通文件')
    return path


def _safe_name(filename):
    if not isinstance(filename, str) or not filename or len(filename) > 255:
        raise ValueError('无效的文件名')
    if '/' in filename or '\\' in filename or '\x00' in filename or filename in ('.', '..'):
        raise ValueError('无效的文件名')
    return filename


def store_upload(directory, filename, stream):
    directory = _path(directory)
    filename = _safe_name(filename)
    if not os.path.isdir(directory):
        raise ValueError('上传目录不存在')
    target = os.path.join(directory, filename)
    if os.path.lexists(target):
        raise ValueError('目标文件已存在：%s' % filename)
    temp = os.path.join(directory, '.huilang-upload-' + secrets.token_hex(6))
    total = 0
    try:
        with open(temp, 'wb') as handle:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD:
                    raise ValueError('文件超过 32 MB 上限：%s' % filename)
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, 0o644)
        os.replace(temp, target)
    except ValueError:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    except OSError:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise RuntimeError('无法保存上传文件，请检查权限与磁盘空间') from None
    return filename
