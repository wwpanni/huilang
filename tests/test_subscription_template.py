"""Parse ACL4SSR-style templates for the Clash subscription generator."""
import unittest

import subscriptions


SAMPLE = """[custom]
; ACL4SSR-like template
ruleset=🎯 全球直连,https://example.com/LocalAreaNetwork.list
ruleset=🎯 全球直连,[]GEOIP,CN
ruleset=🐟 漏网之鱼,[]FINAL
custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT`.*
custom_proxy_group=♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300,,50
custom_proxy_group=🎯 全球直连`select`[]DIRECT`[]🚀 节点选择`[]♻️ 自动选择
custom_proxy_group=🐟 漏网之鱼`select`[]🚀 节点选择`[]🎯 全球直连`[]♻️ 自动选择`.*
"""


class SubscriptionTemplateTests(unittest.TestCase):
    def test_parse_acl4ssr_template(self):
        parsed = subscriptions.parse_template(SAMPLE, ['节点A', '节点B'])
        self.assertEqual([group['name'] for group in parsed['groups']],
                         ['🚀 节点选择', '♻️ 自动选择', '🎯 全球直连', '🐟 漏网之鱼'])
        self.assertEqual(parsed['rule_providers'],
                         [{'name': 'hl_rule_1', 'url': 'https://example.com/LocalAreaNetwork.list'}])
        self.assertIn('RULE-SET,hl_rule_1,🎯 全球直连', parsed['rules'])
        self.assertIn('GEOIP,CN,🎯 全球直连', parsed['rules'])
        self.assertEqual(parsed['rules'][-1], 'MATCH,🐟 漏网之鱼')
        auto = parsed['groups'][1]
        self.assertEqual(auto['proxies'], ['节点A', '节点B'])
        self.assertEqual(auto['interval'], 300)
        self.assertEqual(auto['tolerance'], 50)
        select = parsed['groups'][0]
        self.assertEqual(select['proxies'], ['♻️ 自动选择', 'DIRECT', '节点A', '节点B'])

    def test_clash_config_uses_template(self):
        proxies = [{
            'name': '节点A', 'type': 'vless', 'server': '203.0.113.1', 'port': 443,
            'uuid': 'uuid-a', 'reality-opts': {'public-key': 'public-key', 'short-id': '0011'},
        }]
        text = subscriptions.clash_config(proxies, template=SAMPLE)
        self.assertIn('proxy-groups:', text)
        self.assertIn('rule-providers:', text)
        self.assertIn('RULE-SET,hl_rule_1,🎯 全球直连', text)
        self.assertIn('support-x25519mlkem768: true', text)
        self.assertIn('MATCH,🐟 漏网之鱼', text)

    def test_invalid_template_falls_back_to_builtin(self):
        proxies = [{'name': '节点A', 'type': 'vless', 'server': '203.0.113.1', 'port': 443,
                    'uuid': 'uuid-a'}]
        text = subscriptions.clash_config(proxies, template='not a valid template')
        self.assertIn('name: "🚀 节点选择"', text)
        self.assertIn('MATCH,🚀 节点选择', text)

    def test_template_settings_roundtrip(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'subscription-template.json'
            subscriptions.save_template_settings(path, 'https://example.com/a.ini', SAMPLE)
            summary = subscriptions.template_summary(path)
            self.assertEqual(summary['url'], 'https://example.com/a.ini')
            self.assertEqual(summary['group_count'], 4)
            self.assertEqual(summary['rule_count'], 3)
            self.assertEqual(summary['rule_provider_count'], 1)
            self.assertIn('online', [item['key'] for item in summary['presets']])
            self.assertEqual(summary['preset'], 'custom')
            self.assertEqual(subscriptions.template_text(path), SAMPLE)

    def test_builtin_huilang_template(self):
        preset = subscriptions.builtin_template('huilang')
        self.assertIsNotNone(preset)
        self.assertEqual(preset['name'], 'HuiLang模板')
        self.assertTrue(preset['builtin'])
        self.assertEqual(preset['url'], 'builtin://huilang')
        content = subscriptions.builtin_template_content('huilang')
        parsed = subscriptions.parse_template(content, ['节点A'])
        self.assertEqual(len(parsed['groups']), 25)
        self.assertEqual(len(parsed['rules']), 28)
        self.assertEqual(len(parsed['rule_providers']), 27)
        self.assertEqual(
            next(group for group in parsed['groups'] if group['name'] == '自建直连')['proxies'][0],
            'DIRECT',
        )

        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'subscription-template.json'
            subscriptions.save_template_settings(path, preset['url'], content)
            summary = subscriptions.template_summary(path)
            self.assertEqual(summary['preset'], 'huilang')
            self.assertEqual(summary['group_count'], 25)
            self.assertEqual(summary['rule_count'], 28)
            self.assertFalse(summary['default'])

    def test_unsaved_and_cleared_template_use_builtin_huilang_default(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'subscription-template.json'
            summary = subscriptions.template_summary(path)
            self.assertTrue(summary['default'])
            self.assertEqual(summary['preset'], 'huilang')
            self.assertEqual(summary['url'], 'builtin://huilang')
            self.assertEqual(summary['group_count'], 25)
            self.assertEqual(summary['rule_count'], 28)
            self.assertEqual(summary['rule_provider_count'], 27)
            self.assertEqual(subscriptions.template_text(path),
                             subscriptions.builtin_template_content('huilang'))

            proxies = [{'name': '节点A', 'type': 'vless', 'server': '203.0.113.1',
                        'port': 443, 'uuid': 'uuid-a'}]
            text = subscriptions.clash_config(proxies, subscriptions.template_text(path))
            self.assertIn('rule-providers:', text)
            self.assertIn('MATCH,漏网之鱼', text)

            subscriptions.save_template_settings(path, 'https://example.com/a.ini', SAMPLE)
            summary = subscriptions.template_summary(path)
            self.assertFalse(summary['default'])
            self.assertEqual(summary['preset'], 'custom')

            subscriptions.save_template_settings(path, '', '')
            summary = subscriptions.template_summary(path)
            self.assertTrue(summary['default'])
            self.assertEqual(summary['preset'], 'huilang')

    def test_unknown_builtin_template_rejected(self):
        with self.assertRaises(ValueError):
            subscriptions.builtin_template_content('missing')


if __name__ == '__main__':
    unittest.main()
