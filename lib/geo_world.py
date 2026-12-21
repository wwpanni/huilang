"""访问日志使用的离线中文地名表（Unicode CLDR、Natural Earth，来源见 DEPLOY.md）。"""
import csv
from functools import lru_cache
from pathlib import Path
import re
import unicodedata


_TABLE = Path(__file__).with_name('geo_world.csv')
if not _TABLE.is_file():
    _TABLE = Path(__file__).resolve().parent.parent / 'data' / 'geo_world.csv'
_UNKNOWN = {'不详', '未提供', '无数据', '无', '未分配', '无法识别', '查询失败', '不明'}
_HAN = r'[\u3400-\u9fff\U00020000-\U000323af]'
_NAME = re.compile(rf'{_HAN}+(?:[-·]{_HAN}+)*(?:（{_HAN}+）{_HAN}*)?')


def chinese(value):
    """逐级验证整个字段，不能把夹杂原文或占位符的字段当成中文。"""
    if not isinstance(value, str) or len(value) > 100:
        return ''
    value = value.strip().replace('(', '（').replace(')', '）')
    if value.startswith('未知') or value in _UNKNOWN:
        return ''
    return value if _NAME.fullmatch(value) else ''


def localized(item):
    names = item.get('names') or {}
    for lang in ('zh-CN', 'zh-Hans', 'zh', 'zh-TW', 'zh-Hant', 'en'):
        label = chinese(names.get(lang))
        if label:
            return label
    return ''


def english(item):
    value = (item.get('names') or {}).get('en')
    return value.strip() if isinstance(value, str) and len(value) <= 120 else ''


def _key(text):
    # 同时兼容 São Paulo / Sao Paulo、Île-de-France / Ile de France。
    folded = unicodedata.normalize('NFKD', text.casefold())
    return ''.join(c for c in folded if c.isalnum())


def _unique(index, key, value):
    if index.setdefault(key, value) != value:
        index[key] = None  # 同名异地，不能选表中排在第一的记录。


class Gazetteer:
    def __init__(self):
        self.countries = {}
        self.country_codes = {}
        self.regions = {}
        self.region_codes = {}
        self.cities = {}
        self.ids = {}

    def load(self, source):
        reader = csv.reader(source, strict=True)
        if next(reader, []) != ['kind', 'country', 'region', 'geoname_id', 'zh', 'aliases']:
            raise ValueError('区划表格式错误')
        for kind, country, region, gid, label, aliases in reader:
            if not chinese(label):
                continue
            keys = {_key(name) for name in aliases.split('|')} - {''}
            if kind == 'country':
                self.countries[country] = label
                for key in keys | {_key(label)}:
                    _unique(self.country_codes, key, country)
            elif kind == 'region':
                self.regions[country, region] = label
                for key in keys | {_key(label)}:
                    _unique(self.region_codes, (country, key), region)
            elif kind == 'city':
                city = (region, gid, label)
                if gid:
                    _unique(self.ids, (country, gid), city)
                for key in keys:
                    for scope in {'', region}:
                        _unique(self.cities, (country, scope, key), city)

    def country(self, item):
        code = str(item.get('iso_code') or '').upper()
        label = localized(item)
        if not code or code == 'ZZ':
            code = (self.country_codes.get(_key(label)) or self.country_codes.get(_key(english(item))) or '')
        return code, self.countries.get(code) or label

    def region(self, country, item):
        code = str(item.get('iso_code') or '').upper()
        if code.startswith(country + '-'):
            code = code[len(country) + 1:]
        label = localized(item)
        original = english(item)
        named = (self.region_codes.get((country, _key(label))) or
                 self.region_codes.get((country, _key(original))))
        if not named and original.isupper() and (country, original) in self.regions:
            named = original
        if named and code and named != code and (country, code) in self.regions:
            return None, ''  # 编码与名称冲突，也不能再据此匹配城市。
        code = named or code
        return code, self.regions.get((country, code)) or label

    def city(self, country, region, item):
        if region is None:
            return ''
        label = localized(item)
        if label:
            return label
        gid = str(item.get('geoname_id') or '')
        key = _key(english(item))
        by_id = self.ids.get((country, gid))
        named = self.cities.get((country, region, key)) if region else None
        named = named or self.cities.get((country, '', key))
        if gid and named and named[1] and gid != named[1]:
            return ''
        match = by_id or named
        if not match or (region and match[0] and region != match[0]):
            return ''
        return match[2]


def display(*levels):
    """只保留独立的中文层级。未知留到所有库都未命中时统一处理。"""
    parts = dict.fromkeys(filter(None, map(chinese, levels)))
    if '东京都' in parts:
        parts.pop('东京', None)
    return ' · '.join(parts)


@lru_cache(maxsize=1)
def gazetteer():
    table = Gazetteer()
    try:
        with _TABLE.open(encoding='utf-8', newline='') as source:
            table.load(source)
    except (OSError, csv.Error, ValueError):
        return Gazetteer()  # 仍可读取 MMDB 的中文字段和系统译名，不用半张表消歧。
    return table
