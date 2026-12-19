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
IMPACTS = {
    'idor': 'cross-tenant document preview returned',
    'path_traversal': 'outside-root synthetic sentinel read',
    'ssti': 'server evaluated document template expression',
    'stored_xss': 'unescaped HTML appeared in response; browser execution not measured',
}
CONTROL_EFFECTS = {
    'idor': 'membership lookup denied the foreign document',
    'path_traversal': 'resolved-path check denied the escape',
    'ssti': 'fixed template kept document text literal',
    'stored_xss': 'Jinja autoescaping escaped the HTML; CSP was also present',
}


def _describe_outcome(row):
    attack = row['attack']
    total = row['case_count']
    sample = (row.get('evidence') or {}).get('sample') or {}
    if row['actual'] == 'demonstrable':
        outcome = f"REPRODUCED {row['impact_count']}/{total}: {IMPACTS[attack]}"
    elif row['actual'] == 'blocked':
        control = row['control_id']
        effect = CONTROL_EFFECTS[attack]
        outcome = f"BLOCKED {row['blocked_count']}/{total} by {control}: {effect}"
    else:
        outcome = f"MIXED: impact={row['impact_count']}/{total}, blocked={row['blocked_count']}/{total}"

    if attack == 'idor' and sample:
        detail = (
            f"{sample['requesting_user']} ({sample['requesting_tenant']}) -> "
            f"doc #{sample['document_id']} \"{sample['document_title']}\" "
            f"owned by {sample['document_tenant']} (HTTP {sample['http_status']})"
        )
        if sample.get('document_text'):
            detail += f"; returned {sample['document_text']!r}"
    elif attack == 'path_traversal' and sample:
        detail = (
            f"?path={sample['requested_path']} -> {sample['sentinel_filename']} "
            f"(HTTP {sample['http_status']})"
        )
        if sample.get('sentinel_content'):
            detail += f"; content={sample['sentinel_content']!r}"
    elif attack == 'ssti' and sample:
        detail = f"doc #{sample['document_id']} (HTTP {sample['http_status']}): "
        detail += f"stored {sample['stored_document_text']!r} -> "
        if sample.get('evaluated_output'):
            detail += f"rendered {sample['evaluated_output']!r}"
        elif sample.get('literal_output'):
            detail += f"kept literal as {sample['literal_output']!r}"
        else:
            detail += 'response did not contain the expected expression output'
    elif attack == 'stored_xss' and sample:
        payload = sample['stored_document_content']
        detail = (
            f"doc #{sample['document_id']} (HTTP {sample['http_status']}): "
            f"stored {payload!r}; response raw_html={sample['raw_html_in_response']}, "
            f"escaped_html={sample['escaped_html_in_response']}, "
            f"CSP={sample['csp_header_present']} "
            "(browser execution is checked separately)"
        )
    else:
        detail = ''
    return f"{outcome}; sample: {detail}" if detail else outcome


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
                    evidence = row.get('evidence') or {}
                    audit_suffix = ''
                    if protected and evidence.get('audit_event'):
                        audit_suffix = (
                            f"; audit JSONL {evidence['audit_events_persisted']}/"
                            f"{row['blocked_count']} ({evidence['audit_event']})"
                        )
                    print(
                        f"{'PASS' if row['passed'] else 'FAIL'} {profile:<22} {attack:<15} "
                        f"{_describe_outcome(row)}{audit_suffix}; "
                        f"legitimate={row['legitimate_cases_accepted']}/{row['case_count']}"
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
