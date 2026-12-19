"""只更新 HuiLang 自管的 DB-IP City Lite 库，不接触任何访问日志或管理员库。

IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
https://db-ip.com/db/download/ip-to-city-lite
"""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import http.client
import os
from pathlib import Path
import re
import signal
import ssl
import sys
import tempfile
import zlib


DATABASE = Path('/var/lib/huilang-geo/dbip-city-lite.mmdb')
_CHUNK = 128 * 1024
_MAX_ARCHIVE = 128 * 1024 * 1024
_MAX_DATABASE = 256 * 1024 * 1024
_TOTAL_TIMEOUT = 240


def _fetch(host, path, limit):
    # 不使用代理环境变量，不跟随重定向。连接超时之外，入口还限制整次任务用时。
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, timeout=20, context=context)
    with closing(conn):
        conn.request('GET', path, headers={'User-Agent': 'HuiLang/GeoUpdate'})
        with conn.getresponse() as response:
            if response.status != 200 or response.getheader('Content-Encoding', 'identity') != 'identity':
                raise ValueError(f'{host} 返回的响应无效（HTTP {response.status}）')
            length = response.getheader('Content-Length')
            if length is not None and not 0 < int(length) <= limit:
                raise ValueError('下载大小超出限制')
            total = 0
            while True:
                block = response.read(_CHUNK)
                if not block:
                    break
                total += len(block)
                if total > limit:
                    raise ValueError('下载大小超出限制')
                yield block
            if not total or (length is not None and total != int(length)):
                raise ValueError('下载内容不完整')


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


def update():
    import maxminddb  # 缺少可选依赖时，下载前即退出。

    today = datetime.now(timezone.utc).date()
    folder = DATABASE.parent
    folder.mkdir(mode=0o755, exist_ok=True)
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError('城市库目录必须由当前用户独占写入')
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if DATABASE.is_symlink() or (DATABASE.exists() and not DATABASE.is_file()):
            raise ValueError('拒绝覆盖链接或特殊文件')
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
        # 临时文件与旧库同一文件系统。验证和落盘全部成功后再原子替换。
        output = tempfile.NamedTemporaryFile(dir=folder, prefix='.dbip-', delete=False)
        temp = Path(output.name)
        try:
            with output:
                _download(output, month, checksum)
                output.flush()
                os.fsync(output.fileno())
            if _validate(temp, maxminddb) != month:
                raise ValueError('数据库生成时间与发布月份不符')
            os.replace(temp, DATABASE)
            os.fsync(directory)
        finally:
            temp.unlink(missing_ok=True)
        return month
    finally:
        os.close(directory)


def _timeout(signum, frame):
    raise TimeoutError('城市库更新超时')


def main():
    signal.signal(signal.SIGALRM, _timeout)
    signal.alarm(_TOTAL_TIMEOUT)
    try:
        print('DB-IP City Lite:', update())
        return 0
    except Exception as exc:
        print(f'城市库更新失败，仍可使用已有离线库：{exc}', file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)


if __name__ == '__main__':
    sys.exit(main())
