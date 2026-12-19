# Security analysis and evaluation

## Attack-to-control map

| Vulnerability | Feature | Control | Test |
|---|---|---|---|
| IDOR / CWE-639 | Document access | Tenant membership and role checks in `project/documents/access.py` and `views.py`. | `project/tests/test_idor.py`, `security_probe/scenarios/idor.py` |
| Path traversal / CWE-22 | Document download | Generated storage IDs and resolved-path containment in `project/documents/storage.py`. | `project/tests/test_path_traversal.py`, `security_probe/scenarios/path_traversal.py` |
| SSTI / CWE-1336 | Document preview | Fixed server template; trusted template source only in `project/documents/preview.py`. | `project/tests/test_ssti.py`, `security_probe/scenarios/ssti.py` |
| Stored XSS / CWE-79 | Browser preview | Jinja autoescaping in `project/templates/documents/preview.html`; CSP is supplementary. | `project/tests/test_stored_xss.py`, `security_probe/scenarios/stored_xss.py` |

SSTI evaluates content on the server. Stored XSS is browser interpretation of stored markup. Jinja autoescaping protects the HTML output context; it does not prevent SSTI. CSP is an additional browser restriction, not a substitute for escaping.

## STRIDE summary

| Category | Example threat | Current relevance |
|---|---|---|
| Spoofing | An attacker uses a stolen or guessed account credential. | Password hashes and Flask-Login exist; MFA and login throttling do not. |
| Tampering | A user changes document content or submits a forged state-changing request. | Authenticated routes, form validation and CSRF protect normal operations; lab profiles deliberately disable selected document controls. |
| Repudiation | A user disputes an action without a complete audit trail. | Selected structured events append to local JSONL and reach the logger; records remain local and mutable, and logging is detective only. |
| Information disclosure | A user changes an object ID or file path to read another tenant’s data. | IDOR and path-traversal controls are implemented and can be enabled in the lab profiles. |
| Denial of service | Repeated requests or unbounded growth exhausts local resources. | Request/document size limits exist; no rate limiting or tenant quota is implemented. |
| Elevation of privilege | Stored content is interpreted as a Jinja template or active browser markup. | Fixed-template rendering and Jinja autoescaping are available controls; the local vulnerable profile intentionally disables them. |

## Test profiles

The normal Docker lab starts with controls off so the four issues can be reproduced manually. `security_probe` creates a temporary instance of the same Flask app and applies controls through `project/security/controls.py`. Profiles are test-only; there is no website switch. `ProductionConfig` keeps all controls on. The path probe uses temporary synthetic sentinels; the Docker-only manual path demo can read files in that disposable container. It cannot access host files because the Compose service has no host mounts.

Run the full matrix and render its observed results:

```sh
uv run python -m security_probe matrix --profile all
uv run python -m security_probe render-matrix
```

The matrix runs 30 distinct synthetic cases for each of four attacks under six profiles, plus ordinary document cases. The runner records actual responses in [JSON](../security_probe/results/profile-matrix.json); [CSV](../security_probe/results/profile-matrix.csv) and [PNG](../security_probe/results/profile-matrix.png) are generated from that JSON. “Stored XSS impact” in the matrix means raw markup appeared in an HTTP response; it does not prove browser execution. The browser alert demo is a separate manual check.

![Observed attack-control matrix](../security_probe/results/profile-matrix.png)

| Profile | Attacks blocked | Attack impacts | Legitimate cases accepted |
|---|---:|---:|---:|
| `no-defense` | 0/4 | 120 | 120/120 |
| Each single-control profile | 1/4 | 90 | 120/120 |
| `all-defenses` | 4/4 | 0 | 120/120 |

Each cell ran 30 attack cases and accepted 30/30 ordinary cases; no errors were recorded. All 240 blocked cases across matching single-control and all-control cells produced their expected JSONL audit event. The separate [Chromium browser observation](../security_probe/results/browser-demo.json) saw the synthetic marker in the no-defense response and no marker with `stored-xss-only`; CSP was absent and present, respectively. The browser check parsed the actual rendered response saved to a temporary local file. It is not a cross-browser test.

## Advantages and limits

Feature-local controls make the code easy to trace from route to policy and test. The profile matrix isolates each control’s effect while keeping one Flask app and its routes. The controls are attack-specific, not four layers of redundancy for every attack. Shared process, database and filesystem boundaries remain. Docker constrains the manual lab to a disposable container, but this is not a production sandbox or a multi-tenant OS boundary. The evaluation uses deterministic synthetic cases, does not establish statistical significance, and does not benchmark performance. JSONL audit records are local and mutable; tamper-evident centralized storage, login throttling, MFA, database row-level security and tenant quotas remain out of scope.
