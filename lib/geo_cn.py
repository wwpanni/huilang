"""本地中文区划和 ip2region XDB v3 读取器。查询过程不访问网络。"""
import csv
from functools import lru_cache
import os
from pathlib import Path
import re
import struct
import unicodedata


_AREAS = Path(__file__).with_name('cn_areas.csv')
if not _AREAS.is_file():
    _AREAS = Path(__file__).resolve().parent.parent / 'data' / 'cn_areas.csv'
_CODES = {
    'BJ': '11', 'TJ': '12', 'HE': '13', 'SX': '14', 'NM': '15', 'LN': '21', 'JL': '22', 'HL': '23',
    'SH': '31', 'JS': '32', 'ZJ': '33', 'AH': '34', 'FJ': '35', 'JX': '36', 'SD': '37', 'HA': '41',
    'HB': '42', 'HN': '43', 'GD': '44', 'GX': '45', 'HI': '46', 'CQ': '50', 'SC': '51', 'GZ': '52',
    'YN': '53', 'XZ': '54', 'SN': '61', 'GS': '62', 'QH': '63', 'NX': '64', 'XJ': '65', 'TW': '71',
    'HK': '81', 'MO': '82',
}
_DIRECT = {'11', '12', '31', '50', '81', '82'}


def _key(text):
    if not isinstance(text, str) or len(text) > 80:
        return ''
    text = unicodedata.normalize('NFKD', text.casefold().replace('ü', 'v'))
    return re.sub(r"[\s'’\-\u0300-\u036f]", '', text)


@lru_cache(maxsize=1)
def _areas():
    # AreaCity 三级表，见 AreaCity-LICENSE.txt。只保留省内唯一的上级归属。
    with _AREAS.open(encoding='utf-8', newline='') as src:
        rows = {row['id']: row for row in csv.DictReader(src)}
    provinces, aliases, cities = {}, {}, {}
    for code, row in rows.items():
        keys = (row['name'], row['short'], row['pinyin'])
        if row['parent'] == '0':
            provinces[code] = row['name']
            for key in keys:
                aliases[key] = code
            continue
        province = code[:2]
        if province in _DIRECT:
            continue
        parent = row if row['parent'] == province else rows[row['parent']]
        # 省直管县没有对应的地级市。仍纳入冲突检测，不能误配到同名区的上级。
        city = parent['name'] if len(parent['id']) == 4 else ''
        for key in keys:
            index = (province, key)
            if cities.setdefault(index, city) != city:
                cities[index] = ''
        if row is parent and city:
            # 缺少省份时，只接受全国唯一的完整中文地市名，不跨省猜拼音。
            cities['', city] = '' if ('', city) in cities else city
    aliases.update(shanxi='14', shaanxi='61', innermongolia='15', neimongol='15',
                   tibet='54', hongkong='81', macau='82', macao='82', guangxizhuang='45',
                   ningxiahui='64', xinjianguygur='65', xinjianguyghur='65')
    # 国际库常用的非拼音拼法，仍限制在对应省份内。
    cities.update({('15', 'hohhot'): '呼和浩特市', ('23', 'harbin'): '哈尔滨市',
                   ('54', 'lhasa'): '拉萨市', ('65', 'urumqi'): '乌鲁木齐市',
                   ('65', 'vrvmqi'): '乌鲁木齐市', ('22', 'jilin'): '吉林市'})
    return provinces, aliases, cities


def details(province='', city='', iso=''):
    """返回与访问日志相同的 (层级, 显示名)。缺失区划文件也绝不透传国内拼音。"""
    try:
        provinces, aliases, cities = _areas()
    except (OSError, csv.Error, KeyError, UnicodeError):
        return 1, '中国'
    iso = re.sub('^CN-', '', str(iso or '').upper())
    code = _CODES.get(iso, iso if iso in provinces else '')
    key = re.sub(r'(province|autonomousregion|municipality|sheng|shi)$', '', _key(province))
    named = aliases.get(key, '')
    if code and named and code != named:
        return 1, '中国'
    code = code or named
    if code in _DIRECT:
        return 3, '中国 · ' + provinces[code]
    key = _key(city)
    if not code:
        if province or iso:
            return 1, '中国'
        municipal = aliases.get(key)
        if municipal in _DIRECT:
            return 3, '中国 · ' + provinces[municipal]
        return (3, '中国 · ' + key) if cities.get(('', key)) else (1, '中国')
    label = '中国 · ' + provinces[code]
    if (code, key) not in cities:
        key = re.sub(r'(district|county|city|shi|xian|qu)$', '', key)
    match = cities.get((code, key))
    return (3, label + ' · ' + match) if match else (2, label)


class Xdb:
    """每次日志查询共用一个只读描述符；仅按需读取索引，不把整库装入内存。"""

    def __init__(self, file, version):
        self.fd = file.fileno()
        self.width = 4 if version == 4 else 16
        self.step = 2 * self.width + 6
        self.size = os.fstat(self.fd).st_size
        fmt, _, self.built, self.first, self.last, family, pointer = struct.unpack(
            '<HHIIIHH', self._read(0, 20))
        if ((fmt, family, pointer) != (3, version, 4) or self.first < 256 + 65536 * 8
                or self.last < self.first or (self.last - self.first) % self.step
                or self.last + self.step != self.size):
            raise ValueError('XDB 版本、地址类型或索引大小异常')

    def _read(self, offset, size):
        data = os.pread(self.fd, size, offset)
        if len(data) != size:
            raise ValueError('XDB 数据不完整')
        return data

    def lookup(self, ip):
        key = ip.packed
        n = self.width
        if len(key) != n:
            return 0, ''
        offset = 256 + int.from_bytes(key[:2], 'big') * 8
        low, high = struct.unpack('<II', self._read(offset, 8))
        if low == high == 0:
            return 0, ''
        if (not self.first <= low <= high <= self.last or (low - self.first) % self.step
                or (high - low) % self.step):
            raise ValueError('XDB 前缀索引越界')
        while low <= high:
            mid = low + ((high - low) // self.step // 2) * self.step
            row = self._read(mid, self.step)
            start, end = row[:n], row[n:2*n]
            if n == 4:  # IPv4 存小端整数，IPv6 为网络字节序。
                start, end = start[::-1], end[::-1]
            if key < start:
                high = mid - self.step
            elif key > end:
                low = mid + self.step
            else:
                length, pos = struct.unpack_from('<HI', row, 2*n)
                if not (0 < length <= 1024 and 256 + 65536 * 8 <= pos <= self.first - length):
                    raise ValueError('XDB 记录指针异常')
                parts = self._read(pos, length).decode('utf-8').split('|')
                if len(parts) == 5 and parts[0] == '中国' and parts[4] == 'CN':
                    return details(parts[1], parts[2])
                break  # 仅采用中国记录，不引入运营商等其他字段。
        return 0, ''
