import json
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
                    sample = result['evidence']['sample']
                    self.assertEqual(sample['http_status'], 200)
                    self.assertIn('document_id', sample)
                    if attack == 'idor':
                        self.assertIn('PRIVATE TENANT CASE', sample['document_text'])
                        self.assertEqual(sample['document_tenant'], 'Northstar Probe Organization')
                    elif attack == 'path_traversal':
                        self.assertEqual(sample['sentinel_filename'], 'sentinel.txt')
                        self.assertIn('SYNTHETIC SENTINEL', sample['sentinel_content'])
                    elif attack == 'ssti':
                        self.assertEqual(sample['evaluated_output'], 'Arithmetic marker: 49')
                    elif attack == 'stored_xss':
                        self.assertTrue(sample['raw_html_in_response'])
                        self.assertFalse(sample['browser_javascript_execution_measured'])
        finally:
            target.close()

    def test_probe_is_loopback_test_only_and_requires_authentication(self):
        target = Target('no-defense', case_count=1)
        try:
            isolation = target.verify_probe_isolation()
            self.assertTrue(all(isolation.values()), isolation)
        finally:
            target.close()

    def test_hardened_attacks_are_blocked_and_persisted_to_jsonl(self):
        target = Target('all-defenses', case_count=1)
        try:
            expected_events = {
                'idor': 'document.lookup_denied',
                'path_traversal': 'document.requested_path_rejected',
                'ssti': 'document.ssti_input_rendered_as_data',
                'stored_xss': 'document.preview_markup_escaped',
            }
            for attack, event in expected_events.items():
                with self.subTest(attack=attack):
                    result = target.run_scenario(attack)
                    self.assertEqual(result['actual'], 'blocked', result)
                    self.assertEqual(result['evidence']['audit_event'], event)
                    self.assertEqual(result['evidence']['audit_events_persisted'], 1)

            audit_records = [
                json.loads(line)
                for line in (target._root / 'audit.jsonl').read_text(encoding='utf-8').splitlines()
            ]
            logged_events = {record['event'] for record in audit_records}
            self.assertTrue(set(expected_events.values()).issubset(logged_events))
        finally:
            target.close()


if __name__ == '__main__':
    unittest.main()
