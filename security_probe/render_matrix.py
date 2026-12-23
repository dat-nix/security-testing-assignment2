"""Render the observed profile JSON as CSV and a compact PNG heatmap."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path
import shutil
import subprocess

from .profiles import ATTACKS, PROFILES


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / 'security_probe' / 'results'
ATTACK_LABELS = {
    'idor': 'IDOR',
    'path_traversal': 'Path traversal',
    'ssti': 'SSTI',
    'stored_xss': 'Stored XSS',
}
PROFILE_LABELS = {
    'no-defense': 'No defense',
    'idor-only': 'IDOR only',
    'path-traversal-only': 'Path traversal only',
    'ssti-only': 'SSTI only',
    'stored-xss-only': 'Stored XSS only',
    'all-defenses': 'All defenses',
}
RED = '#C96B70'
GREEN = '#8DB9A8'
GRAY = '#E2E5E7'
TEXT = '#25313A'
BORDER = '#52616B'


def _read_observations(source: Path) -> dict[tuple[str, str], dict]:
    result = json.loads(source.read_text(encoding='utf-8'))
    observations = {}
    for row in result.get('results', []):
        profile, attack = row.get('profile'), row.get('attack')
        if profile in PROFILES and attack in ATTACKS:
            observations[(profile, attack)] = row
    return observations


def _write_csv(observations: dict[tuple[str, str], dict], destination: Path) -> None:
    fields = [
        'profile', 'attack', 'case_count', 'impact_count', 'blocked_count',
        'legitimate_cases_accepted', 'expected', 'actual', 'passed',
        'control_id', 'mitigation', 'csp_header_present', 'audit_event',
        'audit_events_persisted', 'errors',
    ]
    with destination.open('w', encoding='utf-8', newline='') as output:
        writer = csv.DictWriter(output, fieldnames=fields, lineterminator='\n')
        writer.writeheader()
        for profile in PROFILES:
            for attack in ATTACKS:
                row = observations.get((profile, attack))
                if row is None:
                    writer.writerow({'profile': profile, 'attack': attack})
                    continue
                evidence = row.get('evidence') or {}
                writer.writerow({
                    'profile': profile,
                    'attack': attack,
                    'case_count': row.get('case_count'),
                    'impact_count': row.get('impact_count'),
                    'blocked_count': row.get('blocked_count'),
                    'legitimate_cases_accepted': row.get('legitimate_cases_accepted'),
                    'expected': row.get('expected'),
                    'actual': row.get('actual'),
                    'passed': row.get('passed'),
                    'control_id': row.get('control_id') or '',
                    'mitigation': row.get('mitigation') or '',
                    'csp_header_present': evidence.get('csp_header_present', ''),
                    'audit_event': evidence.get('audit_event', ''),
                    'audit_events_persisted': evidence.get('audit_events_persisted', ''),
                    'errors': ';'.join(row.get('errors') or []),
                })


def _dot_source(observations: dict[tuple[str, str], dict]) -> str:
    header = ['<TD WIDTH="176"><B>Profile</B></TD>']
    header.extend(f'<TD WIDTH="155"><B>{html.escape(ATTACK_LABELS[a])}</B></TD>' for a in ATTACKS)
    rows = ['<TR>' + ''.join(header) + '</TR>']

    for profile in PROFILES:
        cells = [f'<TD ALIGN="LEFT"><B>{html.escape(PROFILE_LABELS[profile])}</B></TD>']
        for attack in ATTACKS:
            row = observations.get((profile, attack))
            if row is None:
                cells.append(f'<TD HEIGHT="58" BGCOLOR="{GRAY}"><B>Not run</B></TD>')
                continue
            total = int(row.get('case_count') or 0)
            impact = int(row.get('impact_count') or 0)
            blocked = int(row.get('blocked_count') or 0)
            legitimate = int(row.get('legitimate_cases_accepted') or 0)
            color = RED if impact else GREEN
            state = f'Impact {impact}/{total}' if impact else f'Blocked {blocked}/{total}'
            tooltip = html.escape(
                f"expected={row.get('expected')}; observed={row.get('actual')}; "
                f"legitimate={legitimate}/{total}; errors={row.get('errors') or []}; "
                f"control={row.get('control_id') or 'disabled lab control'}; "
                f"audit={row.get('evidence', {}).get('audit_events_persisted', 0)}",
                quote=True,
            )
            cells.append(
                f'<TD HEIGHT="58" BGCOLOR="{color}" TOOLTIP="{tooltip}">'
                f'<B>{state}</B></TD>'
            )
        rows.append('<TR>' + ''.join(cells) + '</TR>')

    table = (
        f'<TABLE BORDER="2" CELLBORDER="1" CELLSPACING="0" CELLPADDING="8" '
        f'COLOR="{BORDER}">' + ''.join(rows) + '</TABLE>'
    )
    return f'''digraph Matrix {{
  graph [rankdir=TB, bgcolor="white", pad=0.10, dpi=160, fontname="DejaVu Sans"];
  node [shape=plain, fontname="DejaVu Sans", fontcolor="{TEXT}"];
  matrix [label=<{table}>];
}}\n'''


def render_matrix(source: Path | str = RESULTS / 'profile-matrix.json') -> tuple[Path, Path]:
    source = Path(source)
    observations = _read_observations(source)
    csv_path = source.with_suffix('.csv')
    png_path = source.with_suffix('.png')
    _write_csv(observations, csv_path)
    dot = shutil.which('dot')
    if dot is None:
        raise RuntimeError('Graphviz `dot` is required to render the matrix PNG.')
    subprocess.run(
        [dot, '-Tpng', '-o', str(png_path)],
        input=_dot_source(observations),
        text=True,
        check=True,
    )
    print(f'Rendered actual results: {csv_path} and {png_path}')
    return csv_path, png_path


if __name__ == '__main__':
    render_matrix()
