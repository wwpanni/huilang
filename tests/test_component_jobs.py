"""Background component jobs: queueing, dedupe, worker dispatch and recovery."""
import fcntl
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import component_jobs as jobs


class ComponentJobsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / 'apps'
        patcher = patch.object(jobs, 'STATE', self.state)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(jobs, '_install_in_progress', return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_enqueue_dedupes_active_jobs_and_separates_payloads(self):
        first = jobs.enqueue('install_nginx')
        again = jobs.enqueue('install_nginx')
        self.assertEqual(first['id'], again['id'])
        self.assertEqual(first['status'], 'queued')
        docker = jobs.enqueue('install_docker')
        self.assertNotEqual(first['id'], docker['id'])
        pull = jobs.enqueue('docker_pull', {'image': 'nginx:latest'})
        same = jobs.enqueue('docker_pull', {'image': 'nginx:latest'})
        other = jobs.enqueue('docker_pull', {'image': 'redis:7'})
        self.assertEqual(pull['id'], same['id'])
        self.assertNotEqual(pull['id'], other['id'])
        listed = jobs.list_jobs()
        self.assertEqual(len(listed), 4)
        self.assertNotIn('payload', listed[0])
        self.assertTrue(all('label' in item for item in listed))

    def test_rejects_unknown_kind_and_oversized_payload(self):
        with self.assertRaises(ValueError):
            jobs.enqueue('rm_rf')
        with self.assertRaises(ValueError):
            jobs.enqueue('docker_pull', {'x': 'a' * 5000})
        with self.assertRaises(ValueError):
            jobs.enqueue('docker_pull', ['not', 'dict'])

    def test_submit_starts_service_and_marks_failed_when_start_fails(self):
        with patch.object(jobs, '_start_worker') as started:
            job = jobs.submit('install_nginx')
            started.assert_called_once_with()
            self.assertEqual(job['status'], 'queued')

            started.reset_mock()
            started.side_effect = RuntimeError('service missing')
            with self.assertRaises(RuntimeError):
                jobs.submit('install_docker')
        failed = jobs.list_jobs(kinds=('install_docker',))[0]
        self.assertEqual(failed['status'], 'failed')
        self.assertIn('service missing', failed['message'])

    def test_worker_executes_queued_job_and_never_retries_it(self):
        job = jobs.enqueue('install_nginx')
        with patch.object(jobs, '_dispatch', return_value='安装完成') as dispatch:
            self.assertTrue(jobs.worker())
            dispatch.assert_called_once_with('install_nginx', {})
        done = jobs.list_jobs(kinds=('install_nginx',))[0]
        self.assertEqual(done['id'], job['id'])
        self.assertEqual(done['status'], 'success')
        self.assertEqual(done['message'], '安装完成')
        with patch.object(jobs, '_dispatch') as dispatch:
            jobs.worker()
            dispatch.assert_not_called()

    def test_worker_recovers_interrupted_running_job(self):
        job = jobs.enqueue('install_nginx')
        job.update(status='running', started_at=time.time(), message='执行中…')
        jobs._write_job(job)
        with patch.object(jobs, '_dispatch') as dispatch:
            jobs.worker()
            dispatch.assert_not_called()
        recovered = jobs.list_jobs()[0]
        self.assertEqual(recovered['status'], 'failed')
        self.assertIn('中断', recovered['message'])

    def test_worker_failure_keeps_message_and_detail(self):
        jobs.enqueue('docker_pull', {'image': 'bad:tag'})
        error = jobs.JobError('镜像拉取失败', 'raw detail')
        with patch.object(jobs, '_dispatch', side_effect=error):
            jobs.worker()
        done = jobs.list_jobs()[0]
        self.assertEqual(done['status'], 'failed')
        self.assertEqual(done['message'], '镜像拉取失败')
        self.assertEqual(done['detail'], 'raw detail')

        jobs.enqueue('install_docker')
        with patch.object(jobs, '_dispatch', side_effect=RuntimeError('套接字错误')):
            jobs.worker()
        failed = jobs.list_jobs(kinds=('install_docker',))[0]
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(failed['message'], '套接字错误')

    def test_second_worker_does_not_claim_while_lock_is_held(self):
        jobs.enqueue('install_nginx')
        jobs._ensure_state()
        with open(self.state / '.worker.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(jobs, '_dispatch') as dispatch:
                self.assertTrue(jobs.worker())
                dispatch.assert_not_called()
            self.assertEqual(jobs.list_jobs()[0]['status'], 'queued')
            fcntl.flock(lock, fcntl.LOCK_UN)

    def test_list_jobs_filters_kinds_and_orders_newest_first(self):
        old = jobs.enqueue('install_nginx')
        old['created_at'] = 100
        jobs._write_job(old)
        new = jobs.enqueue('docker_pull', {'image': 'nginx:latest'})
        new['created_at'] = 200
        jobs._write_job(new)
        listed = jobs.list_jobs(kinds=('docker_pull',))
        self.assertEqual([item['id'] for item in listed], [new['id']])
        everything = jobs.list_jobs()
        self.assertEqual([item['id'] for item in everything], [new['id'], old['id']])

    def test_prune_limits_finished_jobs_and_keeps_active(self):
        active = jobs.enqueue('install_nginx')
        for index in range(jobs.MAX_JOBS + 5):
            job = dict(id='%032x' % (index + 1), kind='docker_pull', payload={'image': 'x%d' % index},
                       status='success', message='ok', detail='', created_at=index + 1,
                       started_at=0, ended_at=0)
            jobs._write_job(job)
        with patch.object(jobs, '_start_worker'):
            jobs.enqueue('install_docker')
        files = list((self.state / 'jobs').glob('*.json'))
        self.assertLessEqual(len(files), jobs.MAX_JOBS + 2)
        ids = {path.stem for path in files}
        self.assertIn(active['id'], ids)

    def test_worker_lock_file_and_dirs_are_private(self):
        jobs.enqueue('install_nginx')
        self.assertEqual(self.state.stat().st_mode & 0o077, 0)
        job_file = next((self.state / 'jobs').glob('*.json'))
        self.assertEqual(job_file.stat().st_mode & 0o077, 0)

    def test_public_job_exposes_certificate_target_only(self):
        job = jobs.enqueue('domain_cert_issue', {'id': 'abcdef123456'})
        public = jobs.public_job(job)
        self.assertEqual(public['target'], 'abcdef123456')
        docker = jobs.public_job(jobs.enqueue('docker_run', {'env': ['SECRET=x']}))
        self.assertNotIn('target', docker)
        self.assertNotIn('payload', docker)

    def test_dispatch_certificate_job_attaches_auto_site(self):
        import nginx_sites
        import site_cert_admin
        with patch.object(site_cert_admin, 'issue', return_value='域名证书已签发并部署') as issue, \
                patch.object(nginx_sites, 'apply_auto_certificate',
                             return_value='站点「博客」已自动启用 HTTPS') as attach:
            message = jobs._dispatch('domain_cert_issue',
                                     {'id': 'abcdef123456', 'site_id': '0123456789ab'})
        self.assertIn('站点「博客」已自动启用 HTTPS', message)
        issue.assert_called_once_with('abcdef123456')
        attach.assert_called_once_with('0123456789ab', 'abcdef123456')
        with patch.object(site_cert_admin, 'renew', return_value='域名证书已续期并部署') as renew, \
                patch.object(nginx_sites, 'apply_auto_certificate', return_value='') as attach:
            message = jobs._dispatch('domain_cert_renew', {'id': 'abcdef123456'})
        self.assertEqual(message, '域名证书已续期并部署')
        renew.assert_called_once_with('abcdef123456')

    def test_report_and_log_update_running_job(self):
        job = jobs.enqueue('install_nginx')
        self.assertEqual(jobs._claim()['status'], 'running')
        jobs.ACTIVE.id = job['id']
        try:
            jobs.report('正在安装 Nginx…', 42)
            jobs.log('line-1\x1b[31m')
        finally:
            jobs.ACTIVE.id = None
        current = jobs.list_jobs()[0]
        self.assertEqual(current['message'], '正在安装 Nginx…')
        self.assertEqual(current['progress'], 42)
        jobs._finish(job['id'], 'success', '安装完成')
        done = jobs.list_jobs()[0]
        self.assertEqual(done['progress'], 100)
        self.assertEqual(done['status'], 'success')
        public, text = jobs.job_log(job['id'])
        self.assertEqual(public['id'], job['id'])
        self.assertIn('line-1', text)
        self.assertIn('[完成] 安装完成', text)

    def test_report_outside_job_is_noop_and_progress_is_clamped(self):
        job = jobs.enqueue('install_nginx')
        jobs.report('no job', 50)
        self.assertEqual(jobs.list_jobs()[0]['message'], '安装 Nginx已排队')
        jobs.ACTIVE.id = job['id']
        try:
            jobs.report(progress=999)
        finally:
            jobs.ACTIVE.id = None
        self.assertEqual(jobs.list_jobs()[0]['progress'], 0)  # queued jobs ignore updates
        jobs._claim()
        jobs.ACTIVE.id = job['id']
        try:
            jobs.report(progress=999)
        finally:
            jobs.ACTIVE.id = None
        self.assertEqual(jobs.list_jobs()[0]['progress'], 99)

    def test_job_log_rejects_unknown_job(self):
        with self.assertRaisesRegex(ValueError, '任务不存在'):
            jobs.job_log('0' * 32)
        with self.assertRaises(ValueError):
            jobs.job_log('bad')

    def test_run_logged_streams_output_and_records_command(self):
        job = jobs.enqueue('install_nginx')
        jobs._claim()
        jobs.ACTIVE.id = job['id']
        try:
            result = jobs.run_logged([sys.executable, '-c',
                                      'print("hello-out"); import sys; sys.stderr.write("hello-err\\n")'],
                                     timeout=15)
        finally:
            jobs.ACTIVE.id = None
        self.assertEqual(result.returncode, 0)
        self.assertIn('hello-out', result.stdout)
        self.assertIn('hello-err', result.stdout)
        _public, text = jobs.job_log(job['id'])
        self.assertIn('$ ', text)
        self.assertIn('hello-out', text)
        self.assertIn('hello-err', text)

    def test_run_logged_streams_carriage_return_progress(self):
        job = jobs.enqueue('docker_compose_up')
        jobs._claim()
        jobs.ACTIVE.id = job['id']
        try:
            result = jobs.run_logged(
                [sys.executable, '-c',
                 'import sys; sys.stdout.write("step 1\\rstep 2\\rstep 3\\n"); sys.stdout.flush()'],
                timeout=15)
        finally:
            jobs.ACTIVE.id = None
        self.assertEqual(result.returncode, 0)
        _public, text = jobs.job_log(job['id'])
        self.assertIn('step 1', text)
        self.assertIn('step 2', text)
        self.assertIn('step 3', text)

    def test_run_logged_timeout_terminates_process(self):
        job = jobs.enqueue('install_nginx')
        jobs._claim()
        jobs.ACTIVE.id = job['id']
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                jobs.run_logged([sys.executable, '-c', 'import time; time.sleep(10)'], timeout=0.4)
        finally:
            jobs.ACTIVE.id = None
        _public, text = jobs.job_log(job['id'])
        self.assertIn('命令超时', text)

    def test_dispatch_fail2ban_and_uninstall_kinds(self):
        import docker_admin
        import fail2ban_admin
        import nginx_sites
        with patch.object(nginx_sites, 'uninstall_nginx', return_value='已卸载 Nginx') as uninstall:
            self.assertEqual(jobs._dispatch('uninstall_nginx', {}), '已卸载 Nginx')
        uninstall.assert_called_once_with()
        with patch.object(docker_admin, 'uninstall', return_value='已卸载 Docker') as uninstall:
            self.assertEqual(jobs._dispatch('uninstall_docker', {}), '已卸载 Docker')
        uninstall.assert_called_once_with()
        with patch.object(fail2ban_admin, 'install', return_value='Fail2ban 已安装') as install:
            self.assertEqual(jobs._dispatch('install_fail2ban', {}), 'Fail2ban 已安装')
        install.assert_called_once_with()
        with patch.object(fail2ban_admin, 'uninstall', return_value='Fail2ban 已卸载') as uninstall:
            self.assertEqual(jobs._dispatch('uninstall_fail2ban', {}), 'Fail2ban 已卸载')
        uninstall.assert_called_once_with()

    def test_submit_refuses_while_install_or_update_holds_lock(self):
        with patch.object(jobs, '_install_in_progress', return_value=True):
            with self.assertRaisesRegex(RuntimeError, '正在安装、更新或卸载'):
                jobs.submit('install_nginx')
        self.assertEqual(jobs.list_jobs(), [])
        with patch.object(jobs, '_install_in_progress', return_value=False), \
                patch.object(jobs, '_start_worker'):
            job = jobs.submit('install_nginx')
        self.assertEqual(job['status'], 'queued')

    def test_clean_output_strips_ansi_and_control_characters(self):
        text = '\x1b[31mred\x1b[0m\x00\nline2\x07'
        self.assertEqual(jobs.clean_output(text), 'red\nline2')
        self.assertEqual(jobs.clean_output('0123456789', 4), '6789')

    def test_main_requires_worker_argument(self):
        self.assertEqual(jobs.main(['prog']), 2)
        with patch.object(jobs, 'worker') as worker:
            self.assertEqual(jobs.main(['prog', 'worker']), 0)
            worker.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
