"""Static firewall snapshots must ignore externally-owned dynamic chains."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('recovery_firewall', ROOT / 'recovery' / 'firewall.py')
fw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fw)

SAMPLE = '''*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-ISOLATION-STAGE-1
-A DOCKER-USER -j RETURN
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
COMMIT
'''


class StaticSnapshotTests(unittest.TestCase):
    def test_docker_chains_and_rules_are_ignored(self):
        tables = fw.static(SAMPLE)
        self.assertIn('filter', tables)
        self.assertNotIn('DOCKER', tables['filter'])
        self.assertNotIn('DOCKER', tables['nat'])
        self.assertIn('-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT', tables['filter'])
        self.assertIn('-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE', tables['nat'])

    def test_still_rejects_incomplete_exports(self):
        with self.assertRaises(ValueError):
            fw.static('*filter\n:INPUT ACCEPT [0:0]\n')

    def test_other_dynamic_owners_are_ignored(self):
        text = '*filter\n:INPUT ACCEPT [0:0]\n:f2b-sshd - [0:0]\n:KUBE-SERVICES - [0:0]\n' \
               '-A INPUT -j f2b-sshd\n-A INPUT -j KUBE-SERVICES\nCOMMIT\n'
        tables = fw.static(text)
        self.assertNotIn('f2b-', tables['filter'])
        self.assertNotIn('KUBE-', tables['filter'])


if __name__ == '__main__':
    unittest.main()
