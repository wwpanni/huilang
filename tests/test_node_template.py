"""Shared SNI/masquerade domain pool for new nodes."""
import tempfile
import unittest
from pathlib import Path

import node_template


class NodeTemplateTests(unittest.TestCase):
    def test_defaults_are_public_domains(self):
        self.assertGreaterEqual(len(node_template.DEFAULT_SITES), 20)
        for site in node_template.DEFAULT_SITES:
            self.assertTrue(node_template.valid_domain(site), site)

    def test_valid_domain_rejects_bad_values(self):
        good = ['www.example.com', 'a-b.example.co.uk', 'URL.EXAMPLE.COM']
        bad = ['127.0.0.1', 'localhost', 'foo.local', 'http://x.com', 'a/b.com',
               '*.example.com', 'x:y', 'a..com', '', 'singlelabel', 123]
        for value in good:
            self.assertTrue(node_template.valid_domain(value), value)
        for value in bad:
            self.assertFalse(node_template.valid_domain(value), value)

    def test_load_falls_back_on_missing_or_corrupt(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'node-template.json'
            self.assertEqual(node_template.load(path), node_template.DEFAULT_SITES)
            path.write_text('not json', encoding='utf-8')
            self.assertEqual(node_template.load(path), node_template.DEFAULT_SITES)
            path.write_text('{"sites": []}', encoding='utf-8')
            self.assertEqual(node_template.load(path), node_template.DEFAULT_SITES)

    def test_save_validates_dedupes_and_roundtrips(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'node-template.json'
            saved = node_template.save(path, [
                'www.example.com', 'WWW.EXAMPLE.COM', 'bad host!', '127.0.0.1',
                ' www.other.com ', 'www.example.com',
            ])
            self.assertEqual(saved, ['www.example.com', 'www.other.com'])
            self.assertEqual(node_template.sites(path), ['www.example.com', 'www.other.com'])
            self.assertIn(node_template.rand_site(path), saved)
            # Saving an empty pool means "use defaults"
            node_template.save(path, [])
            self.assertEqual(node_template.sites(path), node_template.DEFAULT_SITES)

    def test_save_rejects_too_many(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'node-template.json'
            with self.assertRaises(ValueError):
                node_template.save(path, ['www%d.example.com' % i for i in range(node_template.MAX_DOMAINS + 1)])


if __name__ == '__main__':
    unittest.main()
