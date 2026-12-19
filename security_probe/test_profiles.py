import unittest

from .profiles import CONTROL_IDS, PROFILES, controls_for_profile
from .runner import CASE_COUNT, run_profile_matrix


class ProfileTests(unittest.TestCase):
    def test_profiles_are_test_only(self):
        for profile in PROFILES:
            with self.subTest(profile=profile), self.assertRaises(RuntimeError):
                controls_for_profile(profile, test_mode=False)

    def test_matrix_uses_real_controls_and_keeps_normal_use_working(self):
        result = run_profile_matrix(test_mode=True)
        self.assertEqual(result['summary'], {'passed': 24, 'failed': 0, 'total': 24})
        for row in result['results']:
            with self.subTest(profile=row['profile'], attack=row['attack']):
                self.assertTrue(row['passed'], row)
                self.assertEqual(row['case_count'], CASE_COUNT)
                self.assertEqual(row['legitimate_cases_accepted'], CASE_COUNT)
                selected = row['attack'] in PROFILES[row['profile']]
                self.assertEqual(row['control_id'], CONTROL_IDS[row['attack']] if selected else None)
                if row['attack'] == 'stored_xss':
                    self.assertFalse(row['browser_execution_measured'])
                    self.assertIn('Response markup only', row['outcome_metric'])


if __name__ == '__main__':
    unittest.main()
