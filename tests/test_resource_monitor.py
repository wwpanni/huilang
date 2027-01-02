"""Resource/process readings built from synthetic /proc data."""
import unittest
from unittest.mock import patch

import resource_monitor as rm

CPU_A = {'total': 1000, 'idle': 900}
CPU_B = {'total': 1200, 'idle': 1020}
P1 = {
    1: dict(pid=1, comm='alpha', state='S', ppid=0, ticks=100, rss_pages=100),
    2: dict(pid=2, comm='beta', state='R', ppid=1, ticks=200, rss_pages=200),
}
P2 = {
    1: dict(pid=1, comm='alpha', state='S', ppid=0, ticks=130, rss_pages=100),
    2: dict(pid=2, comm='beta', state='R', ppid=1, ticks=200, rss_pages=300),
    3: dict(pid=3, comm='gamma', state='Z', ppid=1, ticks=50, rss_pages=50),
}
MEMORY = dict(total=1000 * rm.PAGE_SIZE, available=400 * rm.PAGE_SIZE,
              used=600 * rm.PAGE_SIZE, percent=60.0, swap_total=0, swap_used=0)


class ResourceMonitorTests(unittest.TestCase):
    def build(self, sort='cpu', order='desc', limit=200):
        with patch.object(rm, '_process_details', side_effect=self.details):
            return rm._build(CPU_A, P1, CPU_B, P2, MEMORY, [0.5, 0.4, 0.3], 12345,
                             2, sort, order, limit)

    @staticmethod
    def details(pid):
        return {1: ('root', 'alpha --flag'), 2: ('www', 'beta'), 3: ('root', 'gamma')}[pid]

    def test_parse_cpu_line(self):
        parsed = rm.parse_cpu_line('cpu  10 0 5 80 5 0 0 0 0 0')
        self.assertEqual(parsed, {'total': 100, 'idle': 85})
        with self.assertRaises(ValueError):
            rm.parse_cpu_line('intr 1 2 3')

    def test_parse_pid_stat_handles_spaces_in_comm(self):
        rest = ['S', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '10', '20',
                '0', '0', '0', '0', '20', '0', '1', '0', '50']
        text = '123 (my (proc) name) ' + ' '.join(rest) + '\n'
        parsed = rm.parse_pid_stat(text)
        self.assertEqual(parsed['pid'], 123)
        self.assertEqual(parsed['comm'], 'my (proc) name')
        self.assertEqual(parsed['state'], 'S')
        self.assertEqual(parsed['ppid'], 1)
        self.assertEqual(parsed['ticks'], 30)
        self.assertEqual(parsed['rss_pages'], 50)

    def test_build_computes_cpu_and_memory(self):
        data = self.build()
        self.assertEqual(data['cpu_percent'], 40.0)
        self.assertEqual(data['cpu_count'], 2)
        self.assertEqual(data['process_count'], 3)
        self.assertEqual(data['memory']['percent'], 60.0)
        rows = {row['pid']: row for row in data['processes']}
        self.assertEqual(rows[1]['cpu'], 30.0)   # 30 ticks / 200 * 2 cpus * 100
        self.assertEqual(rows[1]['mem'], 10.0)
        self.assertEqual(rows[2]['mem'], 30.0)
        self.assertEqual(rows[3]['cpu'], 0.0)
        self.assertEqual(rows[1]['user'], 'root')
        self.assertEqual(rows[1]['cmd'], 'alpha --flag')

    def test_sorting_and_limit(self):
        cpu_desc = [row['pid'] for row in self.build('cpu', 'desc')['processes']]
        self.assertEqual(cpu_desc[0], 1)
        mem_desc = [row['pid'] for row in self.build('mem', 'desc')['processes']]
        self.assertEqual(mem_desc[0], 2)
        mem_asc = [row['pid'] for row in self.build('mem', 'asc')['processes']]
        self.assertEqual(mem_asc[0], 3)
        pid_asc = [row['pid'] for row in self.build('pid', 'asc')['processes']]
        self.assertEqual(pid_asc, [1, 2, 3])
        name_asc = [row['name'] for row in self.build('name', 'asc')['processes']]
        self.assertEqual(name_asc, ['alpha', 'beta', 'gamma'])
        limited = self.build('cpu', 'desc', limit=2)
        self.assertEqual(len(limited['processes']), 2)
        self.assertEqual(limited['process_count'], 3)

    def test_status_orchestration_and_validation(self):
        with patch.object(rm, '_scan_once', side_effect=[(CPU_A, P1), (CPU_B, P2)]), \
                patch.object(rm, '_meminfo', return_value=MEMORY), \
                patch.object(rm, '_loadavg', return_value=[0.5, 0.4, 0.3]), \
                patch.object(rm, '_uptime', return_value=12345), \
                patch.object(rm.time, 'sleep') as sleep, \
                patch.object(rm, '_process_details', side_effect=self.details), \
                patch.object(rm.os, 'cpu_count', return_value=2):
            data = rm.status('mem', 'asc', 2)
        self.assertEqual(data['sort'], 'mem')
        self.assertEqual(data['order'], 'asc')
        self.assertEqual(len(data['processes']), 2)
        sleep.assert_called_once()
        for sort, order, limit in (('bad', 'desc', 1), ('cpu', 'up', 1), ('cpu', 'desc', 0),
                                   ('cpu', 'desc', 501), ('cpu', 'desc', 'x')):
            with self.assertRaises(ValueError):
                rm.status(sort, order, limit)


if __name__ == '__main__':
    unittest.main()
