"""Run only the local data seeding and merge fragments, never the installer."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = (Path(__file__).resolve().parents[1] / 'deploy.sh').read_text()
SEED = SCRIPT[SCRIPT.index('init_node_data() {'):SCRIPT.index('\ninit_node_data /usr/local/etc/xray')]
MERGE = SCRIPT.split("<<'XRAY_SYNC'\n", 1)[1].split('\nXRAY_SYNC', 1)[0]


class InstallDataTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def seed(self, fresh):
        subprocess.run(['bash', '-eu', '-c', SEED + '\nFRESH=$1; init_node_data "$2"',
                        'seed', str(int(fresh)), str(self.root)], check=True)
        subprocess.run([sys.executable, '-I', '-B', '-c', MERGE, str(self.root)], check=True)

    def read(self, name):
        return json.loads((self.root / (name + '.json')).read_text())

    def test_empty_with_only_loopback_stats_and_no_sample_accounts(self):
        self.seed(True)
        self.seed(False)
        self.assertEqual(self.read('users'), {'users': []})
        for key in ['hy2_nodes', 'fwd', 'disabled_clients', 'disabled_inbounds']:
            self.assertEqual(self.read(key), [])
        api, = self.read('config')['inbounds']
        self.assertEqual((api['tag'], api['listen'], api['port']), ('api', '127.0.0.1', 10085))
        self.assertNotRegex(SCRIPT, r'ufw allow ["\']?443|hy2-443|vless://|UUID_ADMIN')
        self.assertIn('"$SCRIPT_DIR/node_firewall.py"', SCRIPT)

    def test_upgrade_preserves_nodes_users_and_disabled_bindings(self):
        self.seed(True)
        cfg = self.read('config')
        cfg['inbounds'].append(dict(protocol='vless', port=443, tag='private', settings={'clients':[{'email':'a'}]}))
        saved = {'config': cfg, 'hy2_nodes': [dict(id='custom', port=445, enabled=False)],
                 'users': {'users': [dict(name='a', bindings=[dict(proto='vless',node=443)])]},
                 'disabled_inbounds': [dict(port=9988)]}
        for name, value in saved.items():
            (self.root / (name+'.json')).write_text(json.dumps(value))
        self.seed(False)
        for name, value in saved.items():
            self.assertEqual(self.read(name), value)

    def test_upgrade_backfills_managed_stats_without_replacing_custom_tags(self):
        self.seed(True)
        cfg = self.read('config')
        cfg['api']['services'] = ['LoggerService']
        cfg.pop('stats')
        cfg.pop('policy')
        cfg['inbounds'].extend([dict(protocol='vless',port=443), dict(protocol='vless',port=2443, tag='private')])
        (self.root/'config.json').write_text(json.dumps(cfg))
        self.seed(False)
        self.seed(False)
        cfg = self.read('config')
        self.assertEqual(cfg['api']['services'], ['LoggerService','HandlerService','StatsService'])
        self.assertEqual([i['tag'] for i in cfg['inbounds']], ['api','huilang-vless-443','private'])
        self.assertTrue(cfg['policy']['system']['statsInboundDownlink'])

    def test_legacy_users_remain_eligible_for_migration(self):
        (self.root/'config.json').write_text('{"inbounds":[{"protocol":"vless","port":443}]}')
        self.seed(True)
        self.assertFalse((self.root/'users.json').exists())
        self.assertEqual(self.read('config')['inbounds'][0]['port'], 443)


if __name__ == '__main__':
    unittest.main()
