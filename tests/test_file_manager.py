"""File manager operations inside a temporary directory tree."""
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import file_manager as fm


class FileManagerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_list_dir_orders_directories_first(self):
        (self.root / 'b.txt').write_text('hello')
        (self.root / 'adir').mkdir()
        (self.root / 'a.txt').write_text('abc')
        data = fm.list_dir(str(self.root))
        self.assertEqual(data['path'], str(self.root))
        self.assertEqual(data['parent'], str(self.root.parent))
        self.assertEqual([item['name'] for item in data['entries']], ['adir', 'a.txt', 'b.txt'])
        self.assertEqual(data['entries'][1]['type'], 'file')
        self.assertEqual(data['entries'][1]['size'], 3)
        self.assertFalse(data['truncated'])
        self.assertTrue(data['entries'][2]['mode'].startswith('-'))

    def test_list_dir_rejects_missing_or_relative(self):
        with self.assertRaises(ValueError):
            fm.list_dir(str(self.root / 'missing'))
        with self.assertRaises(ValueError):
            fm.list_dir('relative/path')
        with self.assertRaises(ValueError):
            fm.list_dir('/tmp/\x00bad')

    def test_list_tree_only_directories_sorted(self):
        (self.root / 'bdir').mkdir()
        (self.root / 'adir').mkdir()
        (self.root / 'file.txt').write_text('x')
        (self.root / 'linkdir').symlink_to(self.root / 'adir')
        data = fm.list_tree(str(self.root))
        self.assertEqual(data['path'], str(self.root))
        self.assertEqual([item['name'] for item in data['dirs']], ['adir', 'bdir'])
        self.assertEqual(data['dirs'][0]['path'], str(self.root / 'adir'))
        with self.assertRaises(ValueError):
            fm.list_tree(str(self.root / 'missing'))

    def test_read_text_binary_and_too_large(self):
        text = self.root / 'note.txt'
        text.write_text('hello 世界\n')
        data = fm.read_file(str(text))
        self.assertFalse(data['binary'])
        self.assertEqual(data['content'], 'hello 世界\n')
        binary = self.root / 'bin.dat'
        binary.write_bytes(b'\x00\x01\x02')
        self.assertTrue(fm.read_file(str(binary))['binary'])
        with patch.object(fm, 'MAX_READ', 4):
            with self.assertRaisesRegex(ValueError, '过大'):
                fm.read_file(str(text))
        with self.assertRaises(ValueError):
            fm.read_file(str(self.root))

    def test_write_new_and_existing_preserves_mode(self):
        target = self.root / 'a.txt'
        self.assertEqual(fm.write_file(str(target), 'first'), '文件已保存')
        self.assertEqual(target.read_text(), 'first')
        target.chmod(0o600)
        fm.write_file(str(target), 'second')
        self.assertEqual(target.read_text(), 'second')
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ValueError, '已存在'):
            fm.write_file(str(target), 'third', overwrite=False)
        with self.assertRaises(ValueError):
            fm.write_file(str(self.root / 'missing-dir' / 'a.txt'), 'x')
        with self.assertRaisesRegex(ValueError, '目录'):
            fm.write_file(str(self.root), 'x')
        with self.assertRaises(ValueError):
            fm.write_file(str(target), 5)

    def test_mkdir_rename_delete(self):
        folder = self.root / 'newdir'
        self.assertEqual(fm.make_dir(str(folder)), '目录已创建')
        with self.assertRaises(ValueError):
            fm.make_dir(str(folder))
        target = self.root / 'renamed'
        self.assertEqual(fm.rename_path(str(folder), str(target)), '重命名成功')
        self.assertTrue(target.is_dir())
        self.assertEqual(fm.rename_path(str(target), str(target)), '路径未变化')
        (target / 'child.txt').write_text('x')
        with self.assertRaises(ValueError):
            fm.rename_path(str(target), str(target / 'child.txt'))
        (target / 'child.txt').write_text('x')
        self.assertEqual(fm.delete_path(str(target)), '已删除')
        self.assertFalse(target.exists())
        with self.assertRaises(ValueError):
            fm.delete_path(str(target))

    def test_delete_refuses_critical_directories(self):
        for path in ('/', '/etc', '/usr', '/var', '/proc'):
            with self.assertRaisesRegex(ValueError, '禁止删除'):
                fm.delete_path(path)
        with self.assertRaisesRegex(ValueError, '禁止重命名'):
            fm.rename_path('/etc', str(self.root / 'etc2'))

    def test_store_upload_limits_and_names(self):
        data = fm.store_upload(str(self.root), 'up.txt', io.BytesIO(b'payload'))
        self.assertEqual(data, 'up.txt')
        self.assertEqual((self.root / 'up.txt').read_bytes(), b'payload')
        with self.assertRaisesRegex(ValueError, '已存在'):
            fm.store_upload(str(self.root), 'up.txt', io.BytesIO(b'again'))
        for bad in ('../evil', 'a/b', '.', '..', ''):
            with self.assertRaises(ValueError):
                fm.store_upload(str(self.root), bad, io.BytesIO(b'x'))
        with patch.object(fm, 'MAX_UPLOAD', 3):
            with self.assertRaisesRegex(ValueError, '超过 32 MB'):
                fm.store_upload(str(self.root), 'big.bin', io.BytesIO(b'12345'))
        self.assertFalse((self.root / 'big.bin').exists())

    def test_download_requires_regular_file(self):
        target = self.root / 'dl.txt'
        target.write_text('x')
        self.assertEqual(fm.file_for_download(str(target)), str(target))
        with self.assertRaises(ValueError):
            fm.file_for_download(str(self.root))


if __name__ == '__main__':
    unittest.main()
