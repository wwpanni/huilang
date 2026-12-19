"""更新 HuiLang 自管的中文和国际城市库，不接触任何访问日志或管理员库。

IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
https://db-ip.com/db/download/ip-to-city-lite
https://github.com/lionsoul2014/ip2region
"""
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import ssl
import sys
import tempfile
import zlib

if __name__ == '__main__':
    # systemd 使用 -I；只从脚本所在的管理员目录导入本地读取器。
    sys.path.append(str(Path(__file__).resolve().parent))
import geo_cn


DATABASE = Path('/var/lib/huilang-geo/dbip-city-lite.mmdb')
_CHUNK = 128 * 1024
_MAX_ARCHIVE = 128 * 1024 * 1024
_MAX_DATABASE = 256 * 1024 * 1024
_TOTAL_TIMEOUT = 240
_REPO = '/repos/lionsoul2014/ip2region'
_MAX_XDB = 64 * 1024 * 1024


class _Deadline(TimeoutError):
    """整次更新到时，不得作为单个连接中断重试。"""


class _Truncated(ValueError):
    """只允许在清单提供确切大小和对象 ID 时续传。"""


def _fetch(host, path, limit, accept='*/*', start=0):
    # 不使用代理环境变量，不跟随重定向。连接超时之外，入口还限制整次任务用时。
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, timeout=20, context=context)
    headers = {'User-Agent': 'HuiLang/GeoUpdate', 'Accept': accept}
    if start:
        headers['Range'] = f'bytes={start}-{limit - 1}'
    with closing(conn):
        conn.request('GET', path, headers=headers)
        with conn.getresponse() as response:
            if response.status != (206 if start else 200) or response.getheader('Content-Encoding', 'identity') != 'identity':
                raise ValueError(f'{host} 返回的响应无效（HTTP {response.status}）')
            if start and response.getheader('Content-Range') != f'bytes {start}-{limit - 1}/{limit}':
                raise ValueError('续传范围与发布清单不符')
            length = response.getheader('Content-Length')
            if length is not None and not 0 < int(length) <= limit - start:
                raise ValueError('下载大小超出限制')
            total = 0
            while True:
                block = response.read(_CHUNK)
                if not block:
                    break
                total += len(block)
                if total > limit - start:
                    raise ValueError('下载大小超出限制')
                yield block
            if not total or (length is not None and total != int(length)):
                raise _Truncated('下载内容不完整')


def _release(today):
    """只采纳官网 MMDB 链接前的摘要；月初可能仍是上月版本。"""
    page = b''.join(_fetch('db-ip.com', '/db/download/ip-to-city-lite', 512 * 1024))
    match = re.search(rb'''SHA1SUM\s*</dt>\s*<dd[^>]*>\s*([0-9a-fA-F]{40})\s*</dd>'''
                      rb'''\s*</dl>\s*<div[^>]*>\s*<a\s+href=["']https://download\.db-ip\.com'''
                      rb'''/free/dbip-city-lite-([0-9]{4}-[0-9]{2})\.mmdb\.gz["']''', page)
    if not match:
        raise ValueError('无法确认官方 MMDB 版本和校验值')
    month = match[2].decode('ascii')
    previous = today.replace(day=1) - timedelta(days=1)
    if month not in (today.strftime('%Y-%m'), previous.strftime('%Y-%m')):
        raise ValueError('官方 MMDB 发布月份异常')
    return month, match[1].decode('ascii').lower()


def _download(output, month, checksum):
    # 来源由 HTTPS 验证。官方只列出 MD5/SHA1；这里的 SHA1 仅作文件完整性比对，
    # 不作为签名。兼容发布页列出压缩包或解压后文件的摘要。
    archive, database = hashlib.sha1(), hashlib.sha1()
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    path = f'/free/dbip-city-lite-{month}.mmdb.gz'
    with closing(_fetch('download.db-ip.com', path, _MAX_ARCHIVE)) as chunks:
        for chunk in chunks:
            archive.update(chunk)
            while chunk:
                block = decoder.decompress(chunk, _CHUNK)
                if decoder.unused_data:
                    raise ValueError('压缩包含额外数据')
                if output.tell() + len(block) > _MAX_DATABASE:
                    raise ValueError('解压大小超出限制')
                database.update(block)
                output.write(block)
                chunk = decoder.unconsumed_tail
    # zlib 的 gzip 模式同时检查 CRC32 和末尾的未压缩长度，截断包不会到达 eof。
    if not decoder.eof or not output.tell():
        raise ValueError('压缩包不完整')
    if checksum not in (database.hexdigest(), archive.hexdigest()):
        raise ValueError('文件与官方校验值不符')


def _validate(path, maxminddb):
    """拒绝错误库、空索引及无法解析正常 IPv4/IPv6 城市记录的文件。"""
    with closing(maxminddb.open_database(str(path))) as db:
        meta = db.metadata()
        if (meta.database_type != 'DBIP-City-Lite' or meta.binary_format_major_version != 2
                or meta.ip_version != 6 or meta.node_count <= 0):
            raise ValueError('不是 DB-IP City Lite 双栈数据库')
        # 以下固定地址仅传给本机 MMDB 读取器，不发出网络请求。
        has_city = False
        for address in ('8.8.8.8', '2001:4860:4860::8888'):
            record = db.get(address) or {}
            if not re.fullmatch('[A-Z]{2}', (record.get('country') or {}).get('iso_code', '')):
                raise ValueError('数据库缺少 IPv4 或 IPv6 国家记录')
            names = (record.get('city') or {}).get('names') or {}
            has_city |= any(isinstance(name, str) and name.strip() for name in names.values())
        if not has_city:
            raise ValueError('数据库缺少城市记录')
        return datetime.fromtimestamp(meta.build_epoch, timezone.utc).strftime('%Y-%m')


@contextmanager
def _locked():
    folder = DATABASE.parent
    folder.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError('城市库目录必须由当前用户独占写入')
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory
    finally:
        os.close(directory)


def _check_path(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('拒绝覆盖链接或特殊文件')


@contextmanager
def _replacement(path, directory):
    # 仅在写入、校验和落盘全部成功后发布；查询方仍可用旧文件描述符完成读取。
    output = tempfile.NamedTemporaryFile(dir=path.parent, prefix='.geo-', delete=False)
    temp = Path(output.name)
    try:
        with output:
            yield output
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
        os.fsync(directory)
    finally:
        temp.unlink(missing_ok=True)


def update():
    import maxminddb  # 缺少可选依赖时不下载 MMDB，不影响中文库。

    today = datetime.now(timezone.utc).date()
    with _locked() as directory:
        _check_path(DATABASE)
        installed = ''
        if DATABASE.is_file():
            try:
                installed = _validate(DATABASE, maxminddb)
            except TimeoutError:
                raise
            except Exception:
                pass  # 自管库损坏时允许重新下载，验证新库前不移动旧文件。
        if installed >= today.strftime('%Y-%m'):
            return installed
        month, checksum = _release(today)
        if installed >= month:
            return installed
        with _replacement(DATABASE, directory) as output:
            _download(output, month, checksum)
            output.flush()
            if _validate(Path(output.name), maxminddb) != month:
                raise ValueError('数据库生成时间与发布月份不符')
        return month


def _xdb_release():
    def api(path):
        return json.loads(b''.join(_fetch('api.github.com', _REPO + path, 512 * 1024)))

    release = api('/releases/latest')
    tag = release.get('tag_name', '')
    if release.get('draft') or release.get('prerelease') or not re.fullmatch(r'v3\.[0-9]{1,4}\.[0-9]{1,4}', tag):
        raise ValueError('未找到兼容的 ip2region 正式版')
    files = api('/contents/data?ref=' + tag)
    return tag, {item['name']: item for item in files if item.get('type') == 'file'}


def _blob_id(size):
    # GitHub 通过 HTTPS 提供 Git 对象 ID，仅用于核对文件是否完整，不当作签名。
    return hashlib.sha1(f'blob {size}\0'.encode('ascii'))


def _validate_xdb(stream, version):
    db = geo_cn.Xdb(stream, version)
    sample = '223.5.5.5' if version == 4 else '2400:3200::1'
    if db.lookup(ipaddress.ip_address(sample))[0] != 3:
        raise ValueError('XDB 缺少可识别的中国城市样本')
    return db.built


def _xdb_chunks(blob, size):
    # 同一次更新内只续传同一 Git 对象。严格核对 206 范围，绝不拼接整包或错位片段。
    offset = 0
    for attempt in range(4):
        try:
            with closing(_fetch('api.github.com', _REPO + '/git/blobs/' + blob, size,
                                'application/vnd.github.raw+json', offset)) as chunks:
                for chunk in chunks:
                    offset += len(chunk)
                    if offset > size:
                        raise ValueError('XDB 超过清单大小')
                    yield chunk
            if offset == size:
                return
            raise _Truncated('XDB 下载内容不完整')
        except _Deadline:
            raise
        except (_Truncated, ConnectionError, TimeoutError, http.client.IncompleteRead):
            if attempt == 3 or offset >= size:
                raise


def _update_xdb(version, files, directory):
    path = DATABASE.with_name(f'ip2region_v{version}.xdb')
    _check_path(path)
    item = files.get(path.name, {})
    size, blob = item.get('size'), item.get('sha', '')
    if not isinstance(size, int) or not 524544 < size <= _MAX_XDB or not re.fullmatch('[0-9a-f]{40}', blob):
        raise ValueError('XDB 文件清单异常')
    installed = 0
    if path.is_file():
        with path.open('rb') as stream:
            try:
                installed = _validate_xdb(stream, version)
            except ValueError:
                pass  # 旧库损坏时仍允许下载验证新库。
            if installed and os.fstat(stream.fileno()).st_size == size:
                digest = _blob_id(size)
                for chunk in iter(lambda: stream.read(_CHUNK), b''):
                    digest.update(chunk)
                if digest.hexdigest() == blob:
                    return '已是最新版'
    digest = _blob_id(size)
    with _replacement(path, directory) as output:
        with closing(_xdb_chunks(blob, size)) as chunks:
            for chunk in chunks:
                digest.update(chunk)
                output.write(chunk)
        if output.tell() != size or digest.hexdigest() != blob:
            raise ValueError('XDB 长度或 Git 对象 ID 不符')
        output.flush()
        if _validate_xdb(output, version) < installed:
            raise ValueError('拒绝降级已有 XDB')
    return '已更新'


def update_cn():
    errors = []
    with _locked() as directory:
        tag, files = _xdb_release()
        for version in (4, 6):
            try:
                result = _update_xdb(version, files, directory)
                print(f'ip2region {tag} IPv{version}: {result}')
            except _Deadline:
                raise  # 不吞掉整个来源的超时，否则后续下载将失去总时限。
            except Exception as exc:
                errors.append(f'IPv{version}: {exc}')
    if errors:
        raise ValueError('；'.join(errors))
    return tag


def _timeout(signum, frame):
    raise _Deadline('城市库更新超时')


def main():
    signal.signal(signal.SIGALRM, _timeout)
    failed = False
    for name, action in (('ip2region', update_cn), ('DB-IP City Lite', update)):
        signal.alarm(_TOTAL_TIMEOUT)
        try:
            print(name + ':', action())
        except Exception as exc:
            failed = True
            print(f'{name} 更新失败，仍可使用已有离线库：{exc}', file=sys.stderr)
        finally:
            signal.alarm(0)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
