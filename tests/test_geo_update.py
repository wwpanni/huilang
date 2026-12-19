"""Run only against in-memory HTTPS and MMDB fixtures and a temporary data directory."""
from datetime import date, datetime, timezone
import fcntl
import gzip
import hashlib
import io
import os
from pathlib import Path
import ssl
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

import geo_update as geo


NEW = b'test city data' * 20000
ARCHIVE = gzip.compress(NEW)
OLD = b'previous city data'


def listing(month='2026-01', checksum=None, host='download.db-ip.com'):
    def section(kind, digest):
        return f'''<dt>SHA1SUM</dt>
          <dd class="small">{digest}</dd></dl>
          <div class="px-1 mb-1"><a href='https://{host}/free/dbip-city-lite-{month}.{kind}.gz'>Download</a>'''
    return (section('csv', '0' * 40) + section('mmdb', checksum or hashlib.sha1(NEW).hexdigest())).encode()


class Response(io.BytesIO):
    def __init__(self, data, status=200, headers=None):
        super().__init__(data)
        self.status = status
        self.headers = {'Content-Length': str(len(data))} if headers is None else headers

    def getheader(self, name, default=None):
        return self.headers.get(name, default)


def reader(year, month):
    db = Mock()
    stamp = int(datetime(year, month, 1, tzinfo=timezone.utc).timestamp())
    db.metadata.return_value = SimpleNamespace(database_type='DBIP-City-Lite', binary_format_major_version=2,
                                              ip_version=6, node_count=123, build_epoch=stamp)
    db.get.return_value = {'country': {'iso_code': 'US'}, 'city': {'names': {'en': 'Mountain View'}}}
    return db


class GeoUpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / 'dbip-city-lite.mmdb'
        self.old = reader(2025, 12)
        self.new = reader(2026, 1)

        def open_db(path):
            data = Path(path).read_bytes()
            if data == OLD:
                return self.old
            if data == NEW:
                return self.new
            raise ValueError('unreadable MMDB')

        module = SimpleNamespace(open_database=open_db)
        self.http = Mock()
        self.conn = self.http.return_value
        self.clock = Mock(wraps=datetime)
        self.clock.now.return_value = datetime(2026, 1, 2, tzinfo=timezone.utc)
        for item in [patch.object(geo, 'DATABASE', self.db), patch.object(geo, 'datetime', self.clock),
                     patch.dict(sys.modules, {'maxminddb': module}),
                     patch('http.client.HTTPSConnection', self.http)]:
            item.start()
            self.addCleanup(item.stop)
        self.replies(Response(listing()), Response(ARCHIVE))

    def replies(self, *responses):
        self.conn.getresponse.side_effect = responses

    def assert_old_untouched(self):
        self.assertEqual(list(self.root.iterdir()), [self.db])
        self.assertEqual(self.db.read_bytes(), OLD)

    def test_fixed_https_hosts_and_atomic_update_then_same_month_skip(self):
        self.db.write_bytes(OLD)
        with self.db.open('rb') as previous:
            self.assertEqual(geo.update(), '2026-01')
            self.assertEqual(previous.read(), OLD)
        self.assertEqual(list(self.root.iterdir()), [self.db])
        self.assertEqual(self.db.read_bytes(), NEW)
        self.assertEqual(self.db.stat().st_mode & 0o077, 0)
        self.assertEqual([c.args[0] for c in self.http.call_args_list], ['db-ip.com', 'download.db-ip.com'])
        for call in self.http.call_args_list:
            self.assertTrue(0 < call.kwargs['timeout'] <= 30)
            context = call.kwargs['context']
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual([c.args for c in self.conn.request.call_args_list], [
            ('GET', '/db/download/ip-to-city-lite'), ('GET', '/free/dbip-city-lite-2026-01.mmdb.gz')])
        self.assertEqual([c.args[0] for c in self.new.get.call_args_list], ['8.8.8.8', '2001:4860:4860::8888'])
        self.new.close.assert_called_once_with()
        self.http.reset_mock()
        self.assertEqual(geo.update(), '2026-01')
        self.http.assert_not_called()

    def test_first_deploy_previous_month_and_archive_checksum(self):
        self.new = reader(2025, 12)
        self.replies(Response(listing('2025-12', hashlib.sha1(ARCHIVE).hexdigest())),
                     Response(ARCHIVE, headers={}))
        with patch.object(geo, '_CHUNK', 191):
            self.assertEqual(geo.update(), '2025-12')
        self.assertEqual(self.db.read_bytes(), NEW)
        self.assertEqual(self.conn.request.call_args.args[1], '/free/dbip-city-lite-2025-12.mmdb.gz')

    def test_listing_cannot_select_other_hosts_or_stale_or_future_editions(self):
        self.db.write_bytes(OLD)
        for html in [listing(host='example.org'), listing('2025-11'), listing('2026-02'),
                     listing(checksum='no hash'), listing().replace(b'mmdb', b'csv')]:
            self.replies(Response(html))
            with self.assertRaises(ValueError):
                geo.update()
            self.assert_old_untouched()
        self.replies(Response(listing('2025-12')))
        self.assertEqual(geo.update(), '2025-12')
        self.assert_old_untouched()

    def test_network_error_redirect_resource_limits_and_truncation_preserve_old_database(self):
        self.db.write_bytes(OLD)
        for response in [TimeoutError(), Response(ARCHIVE, status=302, headers={'Location': 'http://example.org'}),
                         Response(ARCHIVE, status=206), Response(ARCHIVE, headers={'Content-Encoding': 'gzip'}),
                         Response(ARCHIVE, headers={'Content-Length': str(len(ARCHIVE) + 1)}),
                         Response(ARCHIVE, headers={'Content-Length': str(geo._MAX_ARCHIVE + 1)}),
                         Response(ARCHIVE[:-1]), Response(ARCHIVE + b'extra'),
                         Response(ARCHIVE[:-8] + bytes(8)), Response(gzip.compress(b'wrong checksum'))]:
            self.replies(Response(listing()), response)
            with self.assertRaises((ValueError, TimeoutError, zlib.error)):
                geo.update()
            self.assert_old_untouched()
        for name, limit in [('_MAX_ARCHIVE', len(ARCHIVE) - 1), ('_MAX_DATABASE', len(NEW) - 1)]:
            self.replies(Response(listing()), Response(ARCHIVE, headers={}))
            with patch.object(geo, name, limit), self.assertRaisesRegex(ValueError, '超出限制'):
                geo.update()
            self.assert_old_untouched()

    def test_rejects_wrong_database_metadata_or_records_before_publish(self):
        self.db.write_bytes(OLD)
        for attribute, value in [('database_type', 'DBIP-Country-Lite'), ('binary_format_major_version', 1),
                                 ('ip_version', 4), ('node_count', 0), ('build_epoch', 123)]:
            self.new = reader(2026, 1)
            setattr(self.new.metadata.return_value, attribute, value)
            self.replies(Response(listing()), Response(ARCHIVE))
            with self.assertRaises(ValueError):
                geo.update()
            self.new.close.assert_called_once_with()
            self.assert_old_untouched()
        only_country = {'country': {'iso_code': 'US'}}
        for records in [[only_country, only_country], [reader(2026, 1).get.return_value, None]]:
            self.new = reader(2026, 1)
            self.new.get.side_effect = records
            self.replies(Response(listing()), Response(ARCHIVE))
            with self.assertRaises(ValueError):
                geo.update()
            self.assert_old_untouched()

    def test_missing_dependency_and_unsafe_paths_do_not_trigger_downloads(self):
        with patch.dict(sys.modules, {'maxminddb': None}), self.assertRaises(ImportError):
            geo.update()
        user_db = self.root / 'GeoLite2-City.mmdb'
        user_db.write_bytes(OLD)
        self.db.symlink_to(user_db)
        with self.assertRaises(ValueError):
            geo.update()
        self.assertTrue(self.db.is_symlink())
        self.assertEqual(user_db.read_bytes(), OLD)
        self.http.assert_not_called()

    def test_resume_only_matching_partial_content_for_the_same_blob(self):
        self.replies(Response(b'first', headers={'Content-Length': '11'}),
                     Response(b'sec', 206, {'Content-Range': 'bytes 5-10/11'}),
                     Response(b'ond', 206, {'Content-Range': 'bytes 8-10/11'}))
        self.assertEqual(b''.join(geo._xdb_chunks('a' * 40, 11)), b'firstsecond')
        requests = self.conn.request.call_args_list
        self.assertEqual([r.kwargs['headers'].get('Range') for r in requests],
                         [None, 'bytes=5-10', 'bytes=8-10'])
        self.assertEqual(len({r.args[1] for r in requests}), 1)
        for status, header in [(200, ''), (302, ''), (206, 'bytes 4-10/11'),
                               (206, 'bytes 5-10/12'), (206, 'bytes 5-9/11')]:
            self.replies(Response(b'first'), Response(b'second', status, {'Content-Range': header}))
            with self.assertRaises(ValueError):
                list(geo._xdb_chunks('a' * 40, 11))

    def test_update_lock_and_failed_rename_preserve_old_database(self):
        self.db.write_bytes(OLD)
        lock = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        with self.assertRaises(BlockingIOError):
            geo.update()
        self.http.assert_not_called()
        fcntl.flock(lock, fcntl.LOCK_UN)
        with patch('os.replace', side_effect=OSError('write failed')), self.assertRaises(OSError):
            geo.update()
        self.assert_old_untouched()


if __name__ == '__main__':
    unittest.main()
