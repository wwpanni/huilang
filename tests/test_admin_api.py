"""Flask integration with temporary panel data and mocked system commands."""
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://panel.example:15432'
HEADERS = {'X-HuiLang-Admin': '1', 'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin'}
RULES = '''Status: active
     To                         Action      From
     --                         ------      ----
[ 1] 15432/tcp                  ALLOW IN    Anywhere  # Panel
[ 2] Anywhere                   DENY IN     192.0.2.9
[ 3] 22/tcp                     LIMIT IN    Anywhere
[ 4] 15432/tcp (v6)             ALLOW IN    Anywhere (v6)
[ 5] Anywhere (v6)              REJECT IN   2001:db8::5
[ 6] 443/tcp                    ALLOW OUT   Anywhere
'''


class AdminAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'main').mkdir()
        cls.main = dict(__name__='test_main', __file__=str(ROOT / 'app.py'))
        code = (ROOT / 'app.py').read_text().replace('/opt/huilang/', str(root) + '/')
        with patch.object(threading.Thread, 'start'), patch.object(sys, 'path', list(sys.path)):
            exec(compile(code, 'app.py', 'exec'), cls.main)
        cls.main['app'].testing = True
        cls.main['_def_panel_port']['v'] = 15432

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.client = self.main['app'].test_client()
        self.tasks = self.main['panel_tasks']
        self.guard = self.main['fail2ban_admin']
        db = patch.object(self.tasks, 'DB_PATH', Path(tmp.name) / 'tasks.sqlite3')
        db.start()
        self.addCleanup(db.stop)
        command = patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, RULES, ''))
        self.run = command.start()
        self.addCleanup(command.stop)

    def login(self):
        with self.client.session_transaction(base_url=ORIGIN) as session:
            session.update(logged_in=True, last_activity=time.time())

    def post(self, endpoint, headers=HEADERS, **params):
        return self.client.post(self.main['PANEL_PREFIX'] + '/' + endpoint, base_url=ORIGIN,
                                headers=headers, environ_base={'REMOTE_ADDR': '198.51.100.1'}, **params)

    def test_requires_admin_and_same_origin(self):
        paths = ['tasks/list','tasks/change','fail2ban/status','fail2ban/manage','firewall/list',
                 'firewall/listeners','firewall/block','firewall/allow','firewall/comment','firewall/delete']
        for path in paths:
            self.assertEqual(self.post(path).status_code, 302)
        self.login()
        for path in paths:
            for headers in ({}, dict(HEADERS, Origin='https://other.example:15432'),
                            {**HEADERS, 'Sec-Fetch-Site': 'cross-site'}):
                self.assertEqual(self.post(path, headers).status_code, 403)
        self.run.assert_not_called()

    def test_install_is_queued_and_log_persisted(self):
        self.login()
        payload = dict(action='add', kind='install_fail2ban', schedule='now')
        with patch.object(self.guard, 'install', return_value='installed') as install:
            self.assertTrue(self.post('tasks/change', json=payload).json['ok'])
            self.assertEqual(self.run.call_args.args[0], ['systemctl','start','--no-block','huilang-tasks.service'])
            self.assertFalse(self.post('tasks/change', json=payload).json['ok'])
            install.assert_not_called()
            self.tasks.run_due()
            self.tasks.run_due()
            install.assert_called_once()
            info = self.post('tasks/list').json
            self.assertEqual(info['tasks'][0]['status'], 'success')
            self.assertEqual(info['logs'][0]['message'], 'installed')

    def test_guard_receives_connected_address_and_jail(self):
        self.login()
        with patch.object(self.guard,'manage',return_value='OK') as manage:
            data = dict(action='ban', jail='sshd', ip='192.0.2.7', current_ip='192.0.2.1')
            self.assertTrue(self.post('fail2ban/manage', json=data).json['ok'])
            manage.assert_called_once_with('ban', 'sshd', '192.0.2.7', '198.51.100.1')
        self.assertEqual(self.post('fail2ban/manage', json={'ip':[]}).status_code,400)

    @patch('shutil.which',return_value='/usr/sbin/ufw')
    def test_ufw_rules_and_delete_guards(self, which):
        self.login()
        rules = self.post('firewall/list').json['rules']
        self.assertEqual(len(rules), 6)
        self.assertEqual(rules[0]['comment'], 'Panel')
        self.assertEqual(rules[4]['from'], '2001:db8::5')
        self.assertEqual(rules[5]['direction'], 'OUT')
        with patch.dict(self.main, _ufw_run=lambda argv: self.assertEqual(argv, ['--force','delete','2'])):
            for num, result in [(1,False),(2,True)]:
                data = dict(num=num,identity=rules[num-1]['identity'])
                self.assertEqual(self.post('firewall/delete',data=data).json['ok'], result)
            self.assertFalse(self.post('firewall/delete',data={'num':2,'identity':rules[0]['identity']}).json['ok'])
        self.assertFalse(self.main['_panel_access_after_delete']('2001:db8::9',15432,rules,4))
        self.run.return_value.stdout = 'Status: inactive\n'
        self.assertEqual(self.post('firewall/list').json['state'],'inactive')
        which.return_value = None
        self.assertEqual(self.post('firewall/list').json['state'],'missing')

    def test_ufw_protects_connected_ip(self):
        self.login()
        response = self.post('firewall/block',data={'ip':'198.51.100.1'})
        self.assertEqual(response.status_code, 400)
        self.run.assert_not_called()

    def test_local_listeners(self):
        self.login()
        self.run.return_value.stdout = ('udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n'
                                        'tcp LISTEN 0 128 [::]:443 [::]:*\n')
        result = self.post('firewall/listeners').json
        self.assertEqual(result['listeners'], [dict(proto='udp',port=53,address='127.0.0.1'),
                                               dict(proto='tcp',port=443,address='[::]')])
        self.assertEqual(self.run.call_args.args[0], ['ss','-H','-lntu'])


if __name__ == '__main__':
    unittest.main()
