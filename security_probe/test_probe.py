import unittest

from .profiles import ATTACKS
from .target import CASE_COUNT, Target


class ProbeTests(unittest.TestCase):
    def test_default_profile_reproduces_each_attack(self):
        target = Target('no-defense')
        try:
            for attack in ATTACKS:
                with self.subTest(attack=attack):
                    result = target.run_scenario(attack)
                    self.assertEqual(result['actual'], 'demonstrable', result)
                    self.assertEqual(result['impact_count'], CASE_COUNT)
                    self.assertEqual(result['legitimate_cases_accepted'], CASE_COUNT)
        finally:
            target.close()

    def test_probe_is_loopback_test_only_and_requires_authentication(self):
        target = Target('no-defense', case_count=1)
        try:
            isolation = target.verify_probe_isolation()
            self.assertTrue(all(isolation.values()), isolation)
        finally:
            target.close()


if __name__ == '__main__':
    unittest.main()
