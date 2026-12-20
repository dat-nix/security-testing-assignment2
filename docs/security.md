# Security analysis and evaluation

## Attack-to-control map

| Vulnerability | Feature and flow | Control | Verification |
|---|---|---|---|
| IDOR / CWE-639 | `GET /documents/<id>` and document operations | Tenant membership lookup and owner/editor role checks in `project/documents/access.py` and `views.py`. | `project/tests/test_idor.py`, `security_probe/scenarios/idor.py` |
| Path traversal / CWE-22 | Document download | Canonical storage-root containment in `project/documents/storage.py`. | `project/tests/test_path_traversal.py`, `security_probe/scenarios/path_traversal.py` |
| SSTI / CWE-1336 | Document preview | Fixed server template; do not compile user content when enabled. | `project/tests/test_ssti.py`, `security_probe/scenarios/ssti.py` |
| Stored XSS / CWE-79 | Upload or enter text, then preview it in a browser | Jinja autoescaping in `project/templates/documents/preview.html`; CSP is supplementary. | `project/tests/test_stored_xss.py`, `security_probe/scenarios/stored_xss.py` |

SSTI evaluates document text in Jinja on the server. Stored XSS stores untrusted text first, then the browser interprets active markup during preview. The probe uses the actual multipart `POST /documents` upload path and a separate same-tenant viewer for the preview phase. The focused tests also cover a Tenant B upload viewed by Tenant A, showing that IDOR can block the chain before preview and that Stored XSS encoding still applies when IDOR is disabled.

## STRIDE summary

| Category | Threat | Current control or gap |
|---|---|---|
| Spoofing | Stolen or guessed credentials impersonate a user. | Bcrypt password hashes and Flask-Login; no MFA or login throttling. |
| Tampering | Forged requests alter document data; stored markup changes a browser DOM. | CSRF and role checks for normal writes; autoescaping protects the HTML sink. |
| Repudiation | A user disputes an action without a complete audit trail. | Selected events go to logger and JSONL; records are local and mutable. |
| Information disclosure | A user changes an object ID or path to read another tenant's data. | Membership-scoped object lookup and storage path containment. |
| Denial of service | Repeated requests or aggregate growth exhaust resources. | Request/document bounds; no rate limiting or tenant quota. |
| Elevation of privilege | Template source or management endpoints are used beyond the caller's rights. | Fixed template source and owner/editor membership checks. |

Audit logging is detective, not preventive. Profiles are selected only by `security_probe` against test app instances. The normal website has no profile switch. The Docker lab uses synthetic data, binds to loopback and has no host mounts.

## Evaluation

The matrix in [profile-matrix.json](../security_probe/results/profile-matrix.json) uses 30 varied cases per attack/profile and 30 ordinary document operations per cell. The generated CSV and PNG come from the saved JSON. In the recorded run, all 24 cells matched their expected outcomes: the no-defense profile reproduced all four impacts; each single-control profile blocked only its matching attack; all-defenses blocked all four. Across the matrix, 480/720 attack cases had their intended synthetic impact, 240/720 were blocked and 720/720 legitimate checks succeeded. Each of the 240 blocked cases had its expected audit event. These deterministic cases do not establish statistical significance.

![Observed attack-control matrix](../security_probe/results/profile-matrix.png)

The HTTP probe checks raw or escaped markup but does not claim JavaScript executed. The separate [Chromium record](../security_probe/results/browser-demo.json) reports the local DOM marker under `no-defense`, no marker under `stored-xss-only`, and the corresponding absence/presence of CSP. This is not a cross-browser suite.

Run the matrix and render its observed results:

```sh
uv run python -m security_probe matrix --profile all
uv run python -m security_probe render-matrix
```

## Advantages and limits

Feature-local controls make the route-to-policy-to-test path easy to follow. The profile matrix shows the contribution of each attack-specific control and the combined result. It does not prove redundant controls for each vulnerability. Tenant authorization, storage containment and rendering all run in one process using shared local stores. Filesystem permissions do not isolate tenants sharing a process identity. CSP does not replace output encoding, and logs do not block requests.

The tests use deterministic synthetic data, a single application process and local storage. The path matrix reads temporary sentinels; only the loopback Docker demo can read paths inside its disposable container. The browser test covers one harmless marker. The project does not evaluate statistical significance, production deployment, arbitrary document formats, external imports, centralized tamper-evident logging, MFA, rate limits or tenant quotas.
