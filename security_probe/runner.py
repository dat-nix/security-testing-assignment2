from datetime import datetime, timezone
import json
import logging
from pathlib import Path

from .profiles import ATTACKS, CONTROL_IDS, PROFILES, controls_for_profile


CASE_COUNT = 30
MITIGATIONS = {
    'idor': 'project.documents.access.find_document_for_member',
    'path_traversal': 'project.documents.storage.resolve_document_path',
    'ssti': 'project.documents.preview.render_document_preview',
    'stored_xss': 'Jinja autoescaping in the fixed preview template',
}


def run_profile_matrix(profile_names=None, attack_names=None, *, test_mode=False, output_path=None):
    profiles = list(profile_names or PROFILES)
    attacks = list(attack_names or ATTACKS)
    controls = {name: controls_for_profile(name, test_mode=test_mode) for name in profiles}
    if any(attack not in ATTACKS for attack in attacks):
        raise ValueError('Unknown attack scenario')

    from .target import Target

    rows = []
    logger = logging.getLogger('docshield.security')
    original_level = logger.level
    logger.setLevel(logging.CRITICAL)
    try:
        for profile, active_controls in controls.items():
            target = Target(profile)
            try:
                for attack in attacks:
                    row = target.run_scenario(attack)
                    protected = attack in active_controls
                    row.update({
                        'profile': profile,
                        'expected': 'blocked' if protected else 'demonstrable',
                        'control_id': CONTROL_IDS[attack] if protected else None,
                        'mitigation': MITIGATIONS[attack] if protected else 'disabled in lab profile',
                        'execution': 'actual application control function' if protected else 'same app control disabled',
                        'browser_execution_measured': False,
                        'outcome_metric': (
                            'Response markup only; browser execution is checked separately'
                            if attack == 'stored_xss' else 'Synthetic attack impact through the Flask route'
                        ),
                        'false_rejection_rate': round(
                            (CASE_COUNT - row['legitimate_cases_accepted']) / CASE_COUNT, 4
                        ),
                    })
                    row['passed'] = (
                        row['actual'] == row['expected']
                        and row['legitimate_cases_accepted'] == CASE_COUNT
                        and not row['errors']
                    )
                    rows.append(row)
                    print(
                        f"{'PASS' if row['passed'] else 'FAIL'} {profile:<22} {attack:<15} "
                        f"blocked={row['blocked_count']:02d} impact={row['impact_count']:02d} "
                        f"legitimate={row['legitimate_cases_accepted']:02d}/{CASE_COUNT}"
                    )
            finally:
                target.close()
    finally:
        logger.setLevel(original_level)

    result = {
        'schema_version': 2,
        'test_only': True,
        'target': 'One Flask app with temporary SQLite and document files',
        'generated_at_utc': datetime.now(timezone.utc).isoformat(),
        'case_count_per_attack': CASE_COUNT,
        'profiles': {name: sorted(enabled) for name, enabled in controls.items()},
        'attacks': attacks,
        'results': rows,
        'summary': {
            'passed': sum(row['passed'] for row in rows),
            'failed': sum(not row['passed'] for row in rows),
            'total': len(rows),
        },
    }
    if output_path:
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        print(f"Wrote {destination}; {result['summary']['passed']}/{result['summary']['total']} passed.")
    return result
