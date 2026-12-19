"""离线检查内置译名、同名消歧及按层级回退。"""
import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import access_log as log
import geo_world as world


def mmdb(country, state='', city='', *, iso='', gid=None):
    return {'country': {'iso_code': country},
            'subdivisions': [{'iso_code': iso, 'names': {'en': state}}],
            'city': {'geoname_id': gid, 'names': {'en': city}}}


class WorldNamesTests(unittest.TestCase):
    def test_bundled_data_has_valid_chinese_names_and_parent_codes(self):
        gaz = world.gazetteer()
        self.assertGreaterEqual(len(gaz.countries), 249)
        self.assertGreater(len(gaz.regions), 4500)
        places, countries = 0, set()
        with world._TABLE.open(encoding='utf-8', newline='') as src:
            for row in csv.DictReader(src):
                country, region, label = row['country'], row['region'], row['zh']
                self.assertEqual(world.chinese(label), label)
                self.assertIn(country, gaz.countries)
                if region:
                    self.assertIn((country, region), gaz.regions)
                if row['kind'] == 'city':
                    places += 1
                    countries.add(country)
                    if row['geoname_id']:
                        self.assertEqual(gaz.city(country, region, {'geoname_id': row['geoname_id']}), label)
        self.assertGreater(places, 6500)
        self.assertGreater(len(countries), 200)

    def test_translates_regions_and_cities_without_system_language_packages(self):
        with patch.object(log, '_region_names', return_value={}):
            for country, region, city, expected in [
                    ('US', 'California', 'Fremont', '美国 · 加利福尼亚州 · 弗里蒙特'),
                    ('US', 'CA', 'Los Angeles', '美国 · 加利福尼亚州 · 洛杉矶'),
                    ('DE', 'Hessen', 'Frankfurt am Main', '德国 · 黑森州 · 法兰克福'),
                    ('FR', 'Ile de France', 'Paris', '法国 · 法兰西岛大区 · 巴黎'),
                    ('JP', 'Osaka', 'Osaka', '日本 · 大阪府 · 大阪市'),
                    ('JP', 'Tokyo', 'Tokyo', '日本 · 东京都'),
                    ('SG', 'Singapore', 'Singapore', '新加坡'),
                    ('KR', 'Seoul', 'Seoul', '韩国 · 首尔'),
                    ('RU', 'Moscow', 'Moscow', '俄罗斯 · 莫斯科'),
                    ('BR', 'Sao Paulo', 'São Paulo', '巴西 · 圣保罗州 · 圣保罗'),
                    ('AU', 'Queensland', 'Brisbane', '澳大利亚 · 昆士兰州 · 布里斯班'),
                    ('CD', '', 'Kinshasa', '刚果（金） · 金沙萨'),
                    ('CN', 'Henan', 'Guancheng', '中国 · 河南省 · 郑州市')]:
                with self.subTest(country=country, city=city):
                    self.assertEqual(log._mmdb_name(mmdb(country, region, city)), expected)
            self.assertEqual(log._country_name('CC'), '科科斯（基林）群岛')
            self.assertEqual(log._country_name('ZZ'), '')

    def test_ambiguous_and_conflicting_names_ids_and_regions(self):
        for record, expected in [
                (mmdb('AU', '', 'Richmond'), '澳大利亚'),
                (mmdb('AU', '', 'Richmond', iso='AU-NSW'), '澳大利亚 · 新南威尔士州 · 里奇蒙'),
                (mmdb('AU', '', 'Richmond', iso='QLD'), '澳大利亚 · 昆士兰州 · 里士满'),
                (mmdb('AU', '', 'Richmond', gid=2151651), '澳大利亚 · 里士满'),
                (mmdb('US', 'Texas', 'Fremont'), '美国 · 得克萨斯州'),
                (mmdb('US', 'TX', 'Fremont'), '美国 · 得克萨斯州'),
                (mmdb('US', 'California', 'Fremont', iso='TX'), '美国'),
                (mmdb('US', 'California', 'Fremont', gid=5370135), '美国 · 加利福尼亚州'),
                (mmdb('DE', '', 'Fremont', gid=5375480), '德国'),
                (mmdb('US', '', '', gid=5375480), '美国 · 弗里蒙特')]:
            with self.subTest(record=record):
                self.assertEqual(log._mmdb_name(record), expected)

    def test_omit_mixed_or_untranslated_fields_and_keep_confirmed_levels(self):
        record = mmdb('US', 'California', 'Example')
        for text in ('未知', '未知城市', '不详', '某City', 'Évry', 'Guancheng', '纽约 (NYC)', '某市\u200b', '東京タワー'):
            record['city']['names']['zh-CN'] = text
            self.assertEqual(log._mmdb_details(record), (2, '美国 · 加利福尼亚州'))
        record['subdivisions'] = [{'names': {'en': 'Not in table'}}]
        self.assertEqual(log._mmdb_details(record), (1, '美国'))
        record['city']['names']['zh-Hans'] = '某市'
        self.assertEqual(log._mmdb_details(record), (3, '美国 · 某市'))
        record['country'] = {'names': {'en': 'United States'}}
        self.assertEqual(log._mmdb_name(record), '美国 · 某市')
        self.assertEqual(log._mmdb_details(mmdb('ZZ', 'Unknown', 'Example')), (0, ''))

    def test_missing_and_malformed_translation_table_never_leak_english(self):
        self.addCleanup(world.gazetteer.cache_clear)
        with tempfile.TemporaryDirectory() as folder, patch.object(log, '_region_names', return_value={}):
            path = Path(folder) / 'test.csv'
            with patch.object(world, '_TABLE', path):
                for text in (None, 'broken', 'kind,country,region,geoname_id,zh,aliases\ncountry,US,,,美国,USA\nbad'):
                    if text is not None:
                        path.write_text(text, encoding='utf-8')
                    world.gazetteer.cache_clear()
                    record = mmdb('US', 'California', 'Fremont')
                    self.assertEqual(log._mmdb_details(record), (0, ''))
                    record['country']['names'] = {'zh-CN': '美国'}
                    self.assertEqual(log._mmdb_details(record), (1, '美国'))
                    self.assertEqual(log._mmdb_name(mmdb('CN', 'Henan', 'Guancheng')), '中国 · 河南省 · 郑州市')
