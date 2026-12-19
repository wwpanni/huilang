"""离线构造两种地址长度的 XDB v3，不需要联网、系统日志或实际 IP 库。"""
from contextlib import ExitStack
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import access_log
import geo_cn
import geo_update as geo


SAMPLE = {4: '223.5.5.5', 6: '2400:3200::1'}
DATA = 256 + 65536 * 8


def xdb(version, region='中国|河南省|郑州市|测试|CN', built=1700000000):
    address = ipaddress.ip_address(SAMPLE[version])
    info = region.encode()
    width = len(address.packed)
    step = width * 2 + 6
    start = DATA + len(info)
    buf = bytearray(DATA)
    struct.pack_into('<HHIIIHH', buf, 0, 3, 1, built, start, start + 2 * step, version, 4)
    prefix = int.from_bytes(address.packed[:2], 'big')
    struct.pack_into('<II', buf, 256 + prefix * 8, start, start + 2 * step)
    buf.extend(info)
    for offset in (-1, 0, 1):
        packed = (address + offset).packed
        if version == 4:
            packed = packed[::-1]
        buf.extend(packed * 2 + struct.pack('<HI', len(info), DATA))
    return bytes(buf)


def manifest(version, data):
    return dict(name=f'ip2region_v{version}.xdb', type='file', size=len(data),
                sha=hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest())


def mmdb(province, city, code=''):
    return {'country': {'iso_code': 'CN'}, 'subdivisions': [{'iso_code': code, 'names': {'en': province}}],
            'city': {'names': {'en': city}}}


class AreaTests(unittest.TestCase):
    def test_mmdb_english_and_chinese_districts_map_to_their_own_prefectures(self):
        for province, city, expected in [
                ('Henan', 'Guancheng', '河南省 · 郑州市'), ('河南省', '管城回族区', '河南省 · 郑州市'),
                ('Guangdong', "Bao'an District", '广东省 · 深圳市'), ('Zhejiang', 'Xiaoshan', '浙江省 · 杭州市'),
                ('Jiangsu', 'Suzhou', '江苏省 · 苏州市'), ('Anhui', 'Suzhou', '安徽省 · 宿州市'),
                ('Shaanxi', "Xi’an", '陕西省 · 西安市'), ('Shanxi', 'Taiyuan', '山西省 · 太原市'),
                ('Inner Mongolia', 'Hohhot', '内蒙古自治区 · 呼和浩特市'), ('Heilongjiang', 'Harbin', '黑龙江省 · 哈尔滨市'),
                ('Guangxi Zhuang Autonomous Region', 'Nanning', '广西壮族自治区 · 南宁市'),
                ('Xinjiang Uygur Autonomous Region', 'Urumqi', '新疆维吾尔自治区 · 乌鲁木齐市'),
                ('重庆', '万州区', '重庆市'), ('Beijing', 'Haidian', '北京市')]:
            with self.subTest(province=province, city=city):
                self.assertEqual(access_log._mmdb_details(mmdb(province, city)), (3, '中国 · ' + expected))
        for code in ('HA', 'CN-HA', '41'):
            self.assertEqual(access_log._mmdb_name(mmdb('', 'Guancheng', code)), '中国 · 河南省 · 郑州市')

    def test_ambiguous_or_unknown_places_and_conflicting_provinces_do_not_guess(self):
        for province, city, expected in [('Jiangsu', 'Gulou', '中国 · 江苏省'), ('江苏省', '鼓楼区', '中国 · 江苏省'),
                                         ('广东', 'Guancheng', '中国 · 广东省'), ('河南', 'Unknown', '中国 · 河南省'),
                                         ('河南', '济源市', '中国 · 河南省'), ('', 'Guancheng', '中国'),
                                         ('Unknown', 'Baoan', '中国'), ('', 'Suzhou', '中国')]:
            self.assertEqual(access_log._mmdb_name(mmdb(province, city)), expected)
        self.assertEqual(access_log._mmdb_name(mmdb('Henan', 'Guancheng', 'GD')), '中国')
        with patch.object(geo_cn, '_areas', side_effect=FileNotFoundError()):
            self.assertEqual(access_log._mmdb_name(mmdb('Henan', 'Guancheng')), '中国')

    def test_all_provinces_and_prefectures_resolve_without_latin_letters(self):
        provinces, _, cities = geo_cn._areas()
        self.assertEqual(set(provinces), set(geo_cn._CODES.values()))
        self.assertGreater(len(cities), 9000)
        for (code, _), city in cities.items():
            if code and city:
                self.assertEqual(geo_cn.details(provinces[code], city), (3, f'中国 · {provinces[code]} · {city}'))


class XdbTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.mmdb = self.folder / 'dbip-city-lite.mmdb'
        self.paths = {v: self.folder / f'ip2region_v{v}.xdb' for v in SAMPLE}
        for obj, attr, value in [(geo, 'DATABASE', self.mmdb), (access_log, '_GEO_DIR', self.folder),
                                 (access_log, '_DBIP_PATH', self.mmdb)]:
            item = patch.object(obj, attr, value)
            item.start()
            self.addCleanup(item.stop)

    def test_both_address_orders_binary_search_missing_prefix_and_out_of_range(self):
        for v, ip in SAMPLE.items():
            addr = ipaddress.ip_address(ip)
            path = self.paths[v]
            path.write_bytes(xdb(v))
            with path.open('rb') as stream:
                reader = geo_cn.Xdb(stream, v)
                for offset in (-1, 0, 1):
                    self.assertEqual(reader.lookup(addr + offset), (3, '中国 · 河南省 · 郑州市'))
                self.assertEqual(reader.lookup(addr + 2), (0, ''))
                self.assertEqual(reader.lookup(ipaddress.ip_address('8.8.8.8')), (0, ''))
                with self.assertRaises(ValueError):
                    geo_cn.Xdb(stream, 10 - v)

    def test_lookup_priority_no_conflicting_province_mix_and_international_fallback(self):
        self.mmdb.touch()
        module = Mock()
        db = module.open_database.return_value
        cases = [('中国|河南省|管城回族区|0|CN', None, '中国 · 河南省 · 郑州市'),
                 ('中国|河南省|0|0|CN', mmdb('Henan', 'Guancheng'), '中国 · 河南省 · 郑州市'),
                 ('中国|河南省|0|0|CN', mmdb('Guangdong', 'Baoan'), '中国 · 河南省'),
                 ('Australia|Queensland|0|0|AU', {'country': {'names': {'zh-CN': '澳大利亚'}},
                                                'city': {'names': {'en': 'Example'}}}, '澳大利亚')]
        for record, fallback, expected in cases:
            for v in SAMPLE:
                self.paths[v].write_bytes(xdb(v, record))
            db.get.reset_mock()
            db.get.return_value = fallback
            with patch.dict(sys.modules, {'maxminddb': module}), ExitStack() as stack:
                label, lookup = access_log._database(stack)
                self.assertIn('ip2region 国内（IPv4 / IPv6）', label)
                for ip in SAMPLE.values():
                    self.assertEqual(lookup(ipaddress.ip_address(ip)), expected)
                self.assertEqual(db.get.call_count, 2 if fallback else 0)

    def test_corrupt_vector_and_record_pointers_or_truncated_files_fall_back(self):
        self.mmdb.touch()
        module = Mock()
        module.open_database.return_value.get.return_value = mmdb('Zhejiang', 'Xiaoshan')
        ip = ipaddress.ip_address(SAMPLE[4])
        for offset in (256 + int.from_bytes(ip.packed[:2], 'big') * 8, -18, None):
            raw = bytearray(xdb(4))
            if offset:
                struct.pack_into('<I', raw, offset, 0xffffffff)
            else:
                raw.pop()
            self.paths[4].write_bytes(raw)
            with patch.dict(sys.modules, {'maxminddb': module}), ExitStack() as stack:
                _, lookup = access_log._database(stack)
                self.assertEqual(lookup(ip), '中国 · 浙江省 · 杭州市')

    def test_existing_logs_recompute_location_without_network_or_rewriting_records(self):
        self.mmdb.touch()
        module = Mock()
        module.open_database.return_value.get.return_value = mmdb('Henan', 'Guancheng')
        record = {'MESSAGE': f'HUILANG-ACCESS panel login_ok {SAMPLE[4]} 15432',
                  '__REALTIME_TIMESTAMP': '1700000000000000'}
        with patch.dict(sys.modules, {'maxminddb': module}), \
                patch('subprocess.run', return_value=Mock(stdout=json.dumps(record))) as journal, \
                patch('http.client.HTTPSConnection') as network, patch('access_log.record') as write:
            query = {'group': 'login', 'source': 'panel', 'ip': SAMPLE[4]}
            before = access_log.query(query)
            self.assertEqual(before['rows'][0]['location'], '中国 · 河南省 · 郑州市')
            self.paths[4].write_bytes(xdb(4, '中国|广东省|深圳市|0|CN'))
            after = access_log.query(query)
            self.assertEqual(after['rows'][0], dict(before['rows'][0], location='中国 · 广东省 · 深圳市'))
            self.assertTrue(all(c.args[0][0] == 'journalctl' for c in journal.call_args_list))
            network.assert_not_called()
            write.assert_not_called()

    def test_official_sources_atomic_update_and_unchanged_skip(self):
        data = {v: xdb(v) for v in SAMPLE}
        items = [manifest(v, content) for v, content in data.items()]
        release = json.dumps({'tag_name': 'v3.19.0'}).encode()
        replies = [release, json.dumps(items).encode(), data[4], data[6], release, json.dumps(items).encode()]

        def fetch(host, path, limit, accept='*/*', start=0):
            self.assertEqual(host, 'api.github.com')
            self.assertTrue(path.startswith('/repos/lionsoul2014/ip2region/'))
            self.assertEqual(start, 0)
            if 'blobs' in path:
                self.assertIn(path.split('/')[-1], [item['sha'] for item in items])
                self.assertEqual(accept, 'application/vnd.github.raw+json')
            yield replies.pop(0)

        with patch.object(geo, '_fetch', side_effect=fetch), patch('builtins.print'):
            self.assertEqual(geo.update_cn(), 'v3.19.0')
            self.assertEqual(geo.update_cn(), 'v3.19.0')
        self.assertFalse(replies)
        for version, path in self.paths.items():
            self.assertEqual(path.read_bytes(), data[version])
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_untrusted_release_and_bad_download_never_replace_existing_file(self):
        for bad in ('v4.0.0', 'v3.19.0?to=elsewhere', '../v3.0.0'):
            with patch.object(geo, '_fetch', return_value=[json.dumps({'tag_name': bad}).encode()]), self.assertRaises(ValueError):
                geo._xdb_release()
        path = self.paths[4]
        old = xdb(4)
        path.write_bytes(old)
        valid = xdb(4, built=1800000000)
        for buf in (valid[:-1], valid + b'!', xdb(6), xdb(4, built=1200000000), xdb(4, '海外|0|0|0|US')):
            expected = valid if buf.startswith(valid[:40]) else buf
            with patch.object(geo, '_fetch', side_effect=lambda *a: (part for part in [buf])), geo._locked() as directory:
                with self.assertRaises(ValueError):
                    geo._update_xdb(4, {path.name: manifest(4, expected)}, directory)
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(list(self.folder.iterdir()), [path])

    def test_each_source_is_attempted_after_one_fails(self):
        with patch.object(geo, '_xdb_release', return_value=('v3.19.0', {})), \
                patch.object(geo, '_update_xdb', side_effect=[ValueError('bad v4'), 'OK']) as update_xdb, \
                patch.object(geo, 'update') as international, patch('signal.signal'), patch('signal.alarm'), patch('builtins.print'):
            self.assertEqual(geo.main(), 1)
            self.assertEqual([c.args[0] for c in update_xdb.call_args_list], [4, 6])
            international.assert_called_once_with()

    def test_checksum_mismatch_for_same_size_never_publishes_or_retries(self):
        path = self.paths[4]
        old = xdb(4)
        path.write_bytes(old)
        data = xdb(4, built=1800000000)
        wrong = xdb(4, built=1800000001)
        with patch.object(geo, '_fetch', return_value=(x for x in [wrong])) as fetch, geo._locked() as directory:
            with self.assertRaisesRegex(ValueError, '对象 ID'):
                geo._update_xdb(4, {path.name: manifest(4, data)}, directory)
            fetch.assert_called_once()
        self.assertEqual(path.read_bytes(), old)
        self.assertEqual(list(self.folder.iterdir()), [path])

    def test_deadline_is_never_retried_but_network_errors_are_bounded(self):
        for error, attempts in [(geo._Deadline(), 1), (ConnectionResetError(), 4), (TimeoutError(), 4)]:
            with patch.object(geo, '_fetch', side_effect=error) as fetch:
                with self.assertRaises(type(error)):
                    list(geo._xdb_chunks('a' * 40, 800000))
                self.assertEqual(fetch.call_count, attempts)
