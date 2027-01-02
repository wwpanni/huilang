"""Docker management: validation, parsing, commands and on-demand installation."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import docker_admin as dk


def docker_ok(**kw):
    return subprocess.CompletedProcess(kw.get('args', []), kw.get('rc', 0),
                                       kw.get('out', ''), kw.get('err', ''))


class DockerValidationTests(unittest.TestCase):
    def test_validate_image_accepts_common_references(self):
        for image in ('nginx', 'nginx:latest', 'ghcr.io/owner/app:1.2.3',
                      'registry.example.com:5000/team/app', 'library/redis:7',
                      'app@sha256:' + 'a' * 64, 'my_app/thing:v1'):
            with self.subTest(image=image):
                self.assertEqual(dk.validate_image(' ' + image + ' '), image)

    def test_validate_image_rejects_bad_references(self):
        for image in ('', '-bad', 'bad image', 'http://x/y', 'a' * 201, 'a//b', 'a..b',
                      'image\nnext', 'tag:with:many', None, 5, ['nginx']):
            with self.subTest(image=image):
                with self.assertRaises(ValueError):
                    dk.validate_image(image)

    def test_validate_run_normalizes_ports_env_and_volumes(self):
        config = dict(name='my-app', image='nginx:latest',
                      ports='127.0.0.1:8080:80\n5353:53/udp\n80\n127.0.0.1::8080\n8080:8080/tcp',
                      env='TZ=Asia/Shanghai\nFOO=bar=baz', volumes='/srv/data:/data:ro\n/var/log/app:/log',
                      restart='unless-stopped')
        result = dk.validate_run(config)
        self.assertEqual(result['name'], 'my-app')
        self.assertEqual(result['image'], 'nginx:latest')
        self.assertEqual(result['ports'], ['127.0.0.1:8080:80', '5353:53/udp', '80',
                                           '127.0.0.1::8080', '8080:8080'])
        self.assertEqual(result['ports'][1], '5353:53/udp')
        self.assertEqual(result['env'], ['TZ=Asia/Shanghai', 'FOO=bar=baz'])
        self.assertEqual(result['volumes'], ['/srv/data:/data:ro', '/var/log/app:/log'])
        self.assertEqual(result['restart'], 'unless-stopped')

    def test_validate_run_defaults_and_lists(self):
        result = dk.validate_run({'image': 'redis:7', 'ports': ['6379:6379'], 'env': ['A=1'], 'volumes': []})
        self.assertEqual(result['name'], '')
        self.assertEqual(result['restart'], 'no')
        self.assertEqual(result['env'], ['A=1'])
        self.assertEqual(result['volumes'], [])
        self.assertEqual(result['ports'], ['6379:6379'])

    def test_validate_run_rejects_bad_values(self):
        base = dict(image='nginx:latest', name='app', ports='', env='', volumes='', restart='no')
        cases = [
            dict(base, image=''), dict(base, name='-bad'), dict(base, name='x' * 65),
            dict(base, restart='sometimes'), dict(base, extra='x'),
            dict(base, ports='80:80:80:80'), dict(base, ports='abc:80'),
            dict(base, ports='8080:99999'), dict(base, ports='80/sctp'),
            dict(base, ports='2001:db8::1:8080:80'), dict(base, ports='999.1.1.1:8080:80'),
            dict(base, ports='\n'.join('%d:80' % (8000 + i) for i in range(31))),
            dict(base, env='NOVALUE'), dict(base, env='1BAD=x'), dict(base, env='A=' + 'x' * 5000),
            dict(base, volumes='relative:/data'), dict(base, volumes='/data:/x:rwx'),
            dict(base, volumes='onlyone'), dict(base, env=['A=1', 5]),
        ]
        for config in cases:
            with self.subTest(config=config):
                with self.assertRaises(ValueError):
                    dk.validate_run(config)


class DockerCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patcher = patch.object(dk, 'PROJECTS_DIR', self.root / 'projects')
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(dk, '_require_docker', return_value='/usr/bin/docker')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_containers_parses_docker_output(self):
        line1 = 'abcdef0123456789\tweb\tnginx:latest\trunning\tUp 2 hours\t0.0.0.0:80->80/tcp\t'
        line2 = '1234567890abcdef\tdb\tpostgres:16\texited\tExited (0) 1 hour ago\t\tblog'
        with patch.object(dk, '_run', return_value=docker_ok(out=line1 + '\n' + line2 + '\n')) as run:
            rows = dk.containers()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], dict(id='abcdef012345', name='web', image='nginx:latest',
                                       state='running', status='Up 2 hours',
                                       ports='0.0.0.0:80->80/tcp', project=''))
        self.assertEqual(rows[1]['project'], 'blog')
        self.assertEqual(rows[1]['id'], '1234567890ab')
        self.assertEqual(run.call_args.args[0][:4], ['/usr/bin/docker', 'ps', '-a', '--no-trunc'])

    def test_containers_raises_when_docker_unavailable(self):
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='Cannot connect')):
            with self.assertRaisesRegex(RuntimeError, '无法读取容器列表'):
                dk.containers()

    def test_images_parses_and_handles_error(self):
        with patch.object(dk, '_run', return_value=docker_ok(out='nginx:latest\t142MB\t2 days ago\n')):
            rows = dk.images()
        self.assertEqual(rows, [dict(image='nginx:latest', size='142MB', created='2 days ago')])
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='denied')):
            with self.assertRaisesRegex(RuntimeError, '无法读取镜像列表'):
                dk.images()

    def test_container_actions_build_expected_commands(self):
        for action, verb, command in (('start', '启动', 'start'), ('stop', '停止', 'stop'),
                                      ('restart', '重启', 'restart'), ('remove', '删除', 'rm')):
            with self.subTest(action=action), \
                    patch.object(dk, '_run', return_value=docker_ok()) as run:
                message = dk.container_action(action, 'web')
                self.assertIn(verb, message)
                self.assertEqual(run.call_args.args[0], ['/usr/bin/docker', command, 'web'])

    def test_container_action_validates_and_reports_failure(self):
        with self.assertRaises(ValueError):
            dk.container_action('kill', 'web')
        with self.assertRaises(ValueError):
            dk.container_action('start', '-evil')
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='No such container')):
            with self.assertRaisesRegex(RuntimeError, '启动容器失败'):
                dk.container_action('start', 'web')
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='container is running')):
            with self.assertRaisesRegex(RuntimeError, '请先停止'):
                dk.container_action('remove', 'web')

    def test_container_logs_combines_streams_and_validates_tail(self):
        with patch.object(dk, '_run', return_value=docker_ok(out='stdout line\n', err='stderr line\n')) as run:
            result = dk.container_logs('web', 300)
        self.assertEqual(result['id'], 'web')
        self.assertIn('stdout line', result['text'])
        self.assertIn('stderr line', result['text'])
        self.assertEqual(run.call_args.args[0], ['/usr/bin/docker', 'logs', '--tail', '300', 'web'])
        with patch.object(dk, '_run', return_value=docker_ok()) as run:
            dk.container_logs('web', 'abc')
            self.assertEqual(run.call_args.args[0][3], '200')
        with self.assertRaises(ValueError):
            dk.container_logs('web', 0)
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='boom')):
            with self.assertRaisesRegex(RuntimeError, '读取容器日志失败'):
                dk.container_logs('web')

    def test_component_detection(self):
        with patch.object(dk, '_docker_bin', return_value=None):
            self.assertFalse(dk.component()['installed'])

        def fake_run(args, timeout=10, env=None):
            if args[-1] == '--version':
                return docker_ok(out='Docker version 24.0.7, build afdd53b\n')
            if 'compose' in args:
                return docker_ok(out='Docker Compose version v2.27.0\n')
            return docker_ok()

        with patch.object(dk, '_docker_bin', return_value='/usr/bin/docker'), \
                patch.object(dk, '_active', return_value=True), \
                patch.object(dk, '_enabled', return_value=False), \
                patch.object(dk, '_run', side_effect=fake_run):
            result = dk.component()
        self.assertTrue(result['installed'])
        self.assertEqual(result['version'], '24.0.7')
        self.assertTrue(result['active'])
        self.assertFalse(result['enabled'])
        self.assertTrue(result['compose'])
        self.assertEqual(result['compose_version'], 'v2.27.0')

    def test_pull_image_success_and_failure(self):
        with patch.object(dk, '_run', return_value=docker_ok(out='pulled')) as run:
            self.assertIn('镜像已拉取：nginx:latest', dk.pull_image('nginx:latest'))
            self.assertEqual(run.call_args.args[0], ['/usr/bin/docker', 'pull', 'nginx:latest'])
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='manifest unknown')):
            with self.assertRaises(dk.JobError) as caught:
                dk.pull_image('bad:image')
        self.assertIn('镜像拉取失败', str(caught.exception))
        self.assertIn('manifest unknown', caught.exception.detail)

    def test_run_container_builds_docker_arguments(self):
        config = dict(name='my-app', image='nginx:latest', ports='127.0.0.1:8080:80',
                      env='TZ=Asia/Shanghai', volumes='/srv/app:/data:ro', restart='unless-stopped')
        with patch.object(dk, '_run', return_value=docker_ok(out='containerid')) as run:
            message = dk.run_container(config)
        self.assertIn('容器已创建并启动：my-app', message)
        args = run.call_args.args[0]
        self.assertEqual(args[:5], ['/usr/bin/docker', 'run', '-d', '--name', 'my-app'])
        self.assertIn('--restart', args)
        self.assertIn('127.0.0.1:8080:80', args)
        self.assertIn('TZ=Asia/Shanghai', args)
        self.assertIn('/srv/app:/data:ro', args)
        self.assertEqual(args[-1], 'nginx:latest')
        with patch.object(dk, '_run', return_value=docker_ok(rc=1, err='port is already allocated')):
            with self.assertRaises(dk.JobError) as caught:
                dk.run_container(config)
        self.assertIn('容器创建失败', str(caught.exception))

    def test_service_actions(self):
        with patch.object(dk, '_systemctl', return_value=docker_ok()) as systemctl:
            self.assertEqual(dk.service_action('restart'), 'Docker 服务已重启')
        self.assertEqual(systemctl.call_args.args, (['restart', 'docker'],))
        with self.assertRaises(ValueError):
            dk.service_action('stop-all')
        with patch.object(dk, '_systemctl', return_value=docker_ok(rc=1, err='denied')):
            with self.assertRaisesRegex(RuntimeError, '启动 Docker 服务失败'):
                dk.service_action('start')

    def test_save_compose_validates_and_stores_file(self):
        compose = 'services:\n  app:\n    image: nginx:latest\n'
        with patch.object(dk, '_compose_cmd', return_value=['/usr/bin/docker', 'compose']), \
                patch.object(dk, '_run', return_value=docker_ok()) as run:
            self.assertEqual(dk.save_compose('blog', compose), 'Compose 文件已保存：blog')
        self.assertEqual(run.call_args.args[0][-4:], ['-p', 'blog', 'config', '-q'])
        path = dk.PROJECTS_DIR / 'blog' / 'compose.yml'
        self.assertEqual(path.read_text(), compose)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(dk.compose_read('blog'), compose)
        projects = dk.compose_projects()
        self.assertEqual([p['name'] for p in projects], ['blog'])
        self.assertIsInstance(projects[0]['updated_at'], int)
        self.assertEqual(projects[0]['path'], str(dk.PROJECTS_DIR / 'blog'))
        for bad_name in ('Bad', '-blog', '', 'a' * 33, None):
            with self.assertRaises(ValueError):
                dk.save_compose(bad_name, compose)
        for bad_content in ('', '   \n', None, b'services: {}', 'x' * 70000, 'a\x00b'):
            with self.assertRaises(ValueError):
                dk.save_compose('blog', bad_content)
        with patch.object(dk, '_compose_cmd', return_value=None):
            with self.assertRaisesRegex(ValueError, '未检测到 Docker Compose'):
                dk.save_compose('blog', compose)
        with patch.object(dk, '_compose_cmd', return_value=['docker', 'compose']), \
                patch.object(dk, '_run', return_value=docker_ok(rc=1, err='yaml: line 1')):
            with self.assertRaisesRegex(ValueError, '校验失败'):
                dk.save_compose('blog', compose)
        with self.assertRaisesRegex(ValueError, '不存在'):
            dk.compose_read('missing')

    def test_compose_up_reports_progress(self):
        folder = dk.PROJECTS_DIR / 'blog'
        folder.mkdir(parents=True)
        (folder / 'compose.yml').write_text('services:\n  app:\n    image: nginx:latest\n')
        with patch.object(dk, '_compose_cmd', return_value=['/usr/bin/docker', 'compose']), \
                patch.object(dk, '_run', return_value=docker_ok()), \
                patch.object(dk.component_jobs, 'report') as report:
            dk.compose_up('blog')
        messages = [call.args[0] for call in report.call_args_list]
        self.assertTrue(any('拉取镜像' in msg for msg in messages))
        self.assertTrue(any('确认' in msg for msg in messages))

    def test_compose_up_down(self):
        folder = dk.PROJECTS_DIR / 'blog'
        folder.mkdir(parents=True)
        path = folder / 'compose.yml'
        path.write_text('services:\n  app:\n    image: nginx:latest\n')
        compose = ['/usr/bin/docker', 'compose']
        with patch.object(dk, '_compose_cmd', return_value=compose), \
                patch.object(dk, '_run', return_value=docker_ok()) as run:
            self.assertIn('Compose 项目已部署：blog', dk.compose_up('blog'))
            self.assertEqual(run.call_args.args[0],
                             compose + ['-f', str(path), '-p', 'blog', 'up', '-d'])
            self.assertIn('已停止并移除容器：blog', dk.compose_down('blog'))
            self.assertEqual(run.call_args.args[0],
                             compose + ['-f', str(path), '-p', 'blog', 'down'])
        with patch.object(dk, '_compose_cmd', return_value=compose), \
                patch.object(dk, '_run', return_value=docker_ok(rc=1, err='pull access denied')):
            with self.assertRaises(dk.JobError) as caught:
                dk.compose_up('blog')
            self.assertIn('Compose 部署失败', str(caught.exception))
            self.assertIn('pull access denied', caught.exception.detail)
            with self.assertRaises(dk.JobError) as caught:
                dk.compose_down('blog')
            self.assertIn('Compose 停止失败', str(caught.exception))
        with patch.object(dk, '_compose_cmd', return_value=None):
            with self.assertRaisesRegex(dk.JobError, '未检测到 Docker Compose'):
                dk.compose_up('blog')
        with self.assertRaisesRegex(dk.JobError, 'Compose 项目不存在'):
            dk.compose_up('missing')
        with self.assertRaises(ValueError):
            dk.compose_up('Bad')

    def test_install_fresh_installs_package_and_starts_daemon(self):
        apt_calls = []
        with patch.object(dk, '_docker_bin', side_effect=[None, '/usr/bin/docker', '/usr/bin/docker']), \
                patch.object(dk, '_apt', side_effect=lambda args, timeout: apt_calls.append(args) or docker_ok()) as apt, \
                patch.object(dk, '_systemctl', return_value=docker_ok()) as systemctl, \
                patch.object(dk, '_run', return_value=docker_ok()) as run, \
                patch.object(dk, '_compose_cmd', return_value=['/usr/bin/docker', 'compose']):
            message = dk.install()
        self.assertIn('Docker 已安装并启动，Compose 已可用', message)
        self.assertEqual(apt_calls[0], ['update', '-qq'])
        self.assertEqual(apt_calls[1][:4], ['install', '-y', '-qq', '--no-remove'])
        self.assertIn('docker.io', apt_calls[1])
        self.assertEqual(systemctl.call_args.args, (['enable', '--now', 'docker'],))
        self.assertEqual(run.call_args.args[0], ['/usr/bin/docker', 'info'])

    def test_install_existing_starts_without_apt(self):
        with patch.object(dk, '_docker_bin', return_value='/usr/bin/docker'), \
                patch.object(dk, '_apt') as apt, \
                patch.object(dk, '_systemctl', return_value=docker_ok()), \
                patch.object(dk, '_run', return_value=docker_ok()), \
                patch.object(dk, '_compose_cmd', return_value=['/usr/bin/docker', 'compose']):
            message = dk.install()
        self.assertEqual(message, 'Docker 已启动，Compose 已可用')
        apt.assert_not_called()

    def test_install_reports_compose_missing_and_unready_daemon(self):
        with patch.object(dk, '_docker_bin', return_value='/usr/bin/docker'), \
                patch.object(dk, '_systemctl', return_value=docker_ok()), \
                patch.object(dk, '_run', return_value=docker_ok()), \
                patch.object(dk, '_compose_cmd', return_value=None), \
                patch.object(dk, '_apt', return_value=docker_ok()) as apt:
            message = dk.install()
        self.assertIn('未检测到 Compose 组件', message)
        self.assertTrue(any('docker-compose' in str(call.args[0]) for call in apt.call_args_list))
        with patch.object(dk, '_docker_bin', return_value='/usr/bin/docker'), \
                patch.object(dk, '_systemctl', return_value=docker_ok()), \
                patch.object(dk, '_run', return_value=docker_ok(rc=1, err='daemon blocked')), \
                patch.object(dk, '_compose_cmd', return_value=['docker', 'compose']), \
                patch.object(dk.time, 'sleep'):
            with self.assertRaises(dk.JobError) as caught:
                dk.install()
        self.assertIn('Docker 服务未能就绪', str(caught.exception))

    def test_install_reports_apt_failure(self):
        with patch.object(dk, '_docker_bin', return_value=None), \
                patch.object(dk, '_apt', return_value=docker_ok(rc=100, err='E: Unable to locate package docker.io')), \
                patch.object(dk, '_systemctl') as systemctl:
            with self.assertRaises(dk.JobError) as caught:
                dk.install()
        self.assertIn('Docker 安装失败', str(caught.exception))
        self.assertIn('Unable to locate', caught.exception.detail)
        systemctl.assert_not_called()


class DockerUninstallTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(dk, '_systemctl',
                               return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.systemctl = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(dk, '_installed_packages', return_value=['docker.io'])
        self.packages = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(dk, '_apt',
                               return_value=subprocess.CompletedProcess([], 0, '', ''))
        self.apt = patcher.start()
        self.addCleanup(patcher.stop)

    def test_uninstall_removes_docker_package_and_keeps_data(self):
        with patch.object(dk, '_docker_bin', side_effect=['/usr/bin/docker', None, None]):
            message = dk.uninstall()
        self.assertIn('已卸载 Docker', message)
        self.assertIn('/var/lib/docker', message)
        self.systemctl.assert_called_once_with(['disable', '--now', 'docker'], timeout=60)
        args = self.apt.call_args.args[0]
        self.assertEqual(args[:3], ['remove', '-y', '-qq'])
        self.assertIn('docker.io', args)

    def test_uninstall_raises_when_docker_remains(self):
        self.packages.return_value = []
        with patch.object(dk, '_docker_bin', return_value='/usr/bin/docker'), \
                patch.object(dk, '_run',
                             return_value=subprocess.CompletedProcess([], 1, '', '')):
            with self.assertRaisesRegex(dk.JobError, 'Docker 仍未移除'):
                dk.uninstall()

    def test_uninstall_requires_docker(self):
        with patch.object(dk, '_docker_bin', return_value=None):
            with self.assertRaisesRegex(dk.JobError, '未检测到 Docker'):
                dk.uninstall()
        self.systemctl.assert_not_called()


if __name__ == '__main__':
    unittest.main()
