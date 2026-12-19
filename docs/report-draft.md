# DocShield: A Local Defense-in-Depth Study of Multi-Tenant Document Security

**Report draft for an 8–10-page submission.** Final pagination depends on the course template, figures and reference formatting. The student must review the technical claims, apply the course style, and complete the personal declarations and presentation link before submission.

## Abstract

Enterprise software-as-a-service (SaaS) applications commonly serve multiple organizations through shared application code and persistence. This makes authorization and data handling at tenant boundaries important security properties. This project evaluates four weaknesses in one Flask document-management application: authorization bypass through a user-controlled document key (CWE-639), path traversal (CWE-22), server-side template injection (SSTI, CWE-1336), and Stored Cross-Site Scripting (XSS, CWE-79). A local lab profile demonstrates each weakness through the normal routes; test-only profiles enable tenant-scoped lookup, canonical filesystem containment, fixed trusted Jinja templates, and HTML-context autoescaping. A supplementary Content Security Policy (CSP) applies at the browser boundary. STRIDE analysis, a data-flow diagram, focused tests and synthetic probes support the evaluation. The test-only matrix runs 30 varied cases per attack across six control profiles, including legitimate document requests. A separate local browser check demonstrates the harmless Stored XSS marker. The project does not claim independent tenant infrastructure, production readiness or statistical significance. It shows that attack-specific controls are traceable and testable, while sharing one application process, database and filesystem boundary.

**Index Terms—** SaaS security, multi-tenancy, STRIDE, authorization, path traversal, server-side template injection, cross-site scripting, defense in depth.

## I. Introduction and Industry Context

DocShield models an enterprise SaaS document service. A user belongs to an organization, views or modifies documents according to an organization role, and previews stored text through a web interface. Multiple fictional organizations share one Flask process, one SQLite database, and one local filesystem root. All evaluated records and credentials are synthetic.

Multi-tenancy is an architectural choice with isolation tradeoffs, rather than a guarantee that tenants are separated by physical infrastructure. Ochei, Bass, and Petrovski compare tenant-isolation choices in cloud-hosted services and emphasize the need to select a degree of isolation that fits service requirements [1]. Medeiros et al. similarly distinguish data-path, software-resource and hardware-resource isolation strategies in cloud networks [2]. DocShield implements application-level partitioning: tenant IDs, membership joins and roles are evaluated in Python/SQL. It does not have tenant-specific databases, operating-system identities, containers, or database row-level security. The implementation should therefore be understood as a teaching prototype for object-level access control, not evidence of independent infrastructure isolation.

The four selected weaknesses represent different parser and policy boundaries. CWE-639 concerns access to an object after a caller changes its key; opaque or difficult-to-guess identifiers do not establish entitlement [10], [16]. CWE-22 concerns a pathname that resolves beyond its intended parent [11]. CWE-1336 occurs when user-controlled text is interpreted as template source instead of rendered as data [12], [14]. Stored XSS occurs when persisted untrusted content is later inserted into a page without appropriate output encoding, causing the browser to parse attacker-controlled markup [13], [15]. SSTI and Stored XSS are not the same attack: one interprets text in the server’s template engine; the other interprets response content in the browser.

The project documents the architecture and trust boundaries, maps threats using all STRIDE categories, implements one primary control for each selected weakness, and measures whether synthetic attacks are blocked while ordinary document use remains functional. The same application routes are used for vulnerable demonstrations and control profiles. The Docker lab starts with the four controls disabled and remains bound to loopback; test-only profiles select individual controls without adding a website switch.

## II. Method and Threat Model

### A. System model

The application factory in `project/__init__.py` configures Flask, SQLAlchemy, Flask-Migrate, Flask-Bcrypt, Flask-Login and CSRF protection. `project/users/` implements local registration, login and logout; the email-shaped field is a local login name and the app sends no email. `project/documents/` owns tenant-scoped document workflows, a fixed local resource catalog, and storage operations. `project/models.py` defines the user, tenant, membership and document records. Document metadata is in SQLite; document bodies are UTF-8 text files under a private configured root. The upstream per-user `Item` example remains separate.

`User` has a Bcrypt password hash. `Tenant` has many memberships and documents. `Membership` joins a user to a tenant, has a unique `(tenant_id, user_id)` constraint and constrains its role to `owner`, `editor` or `viewer`. `Document` belongs to one tenant and stores a generated document key, creator, title, description and unique storage identifier. The document body is not stored in the metadata row. A user may belong to more than one tenant; access is determined from the membership associated with the requested document.

Entry points include registration and authentication forms, the tenant dashboard, document list/create/import/detail/preview/download/edit/delete routes, and local migration and seed commands. The import catalog in `project/documents/providers.py` is checked-in Python data; it performs no HTTP request and accepts no URL or destination host. SSRF is out of scope. Runtime dependencies are local Python packages, SQLite, the configured filesystem and the browser. Browser requests, the Flask process, local persistence, and trusted template source versus document data are the principal boundaries. Figure 1 is the final threat-model diagram; it shows the implemented components and Stored XSS's two-phase flow, with no remote importer, cloud store or isolated worker.

### B. STRIDE analysis

Threat modeling is a structured design activity that connects architecture elements to security requirements [4], [5]. The STRIDE register is in `docs/security.md`:

- **Spoofing (TM-01):** password guessing, credential reuse or stolen signed session use could impersonate an account. Bcrypt and Flask-Login are implemented; MFA and login throttling are not.
- **Tampering (TM-02, TM-07):** forged state-changing requests could modify documents, while active stored markup could manipulate the browser DOM. CSRF and write-role checks address request tampering; autoescape addresses the browser content sink.
- **Repudiation (TM-03):** a user may dispute an operation because current structured logs cover selected denials and anomalies, not every successful action. Logs are local and mutable, so they do not provide non-repudiation.
- **Information disclosure (TM-04, TM-05):** a cross-tenant document key or an escaping storage path could disclose content. These are the primary IDOR and traversal threats.
- **Denial of service (TM-08):** repeated expensive authentication and unbounded aggregate storage could exhaust resources. Request and document size limits bound individual inputs; quotas and rate limits are absent.
- **Elevation of privilege (TM-06, TM-09):** template evaluation could expose or execute operations available in the server process, and a viewer may attempt management actions. Fixed template source and explicit owner/editor role checks address these cases.

**Fig. 1. DocShield STRIDE threat model and two-phase Stored XSS flow.**

![DocShield STRIDE threat model](diagrams/docshield-threat-model.webp)

The likelihood and impact discussion is qualitative and scoped to local evaluation with synthetic content. It is a prioritization aid, not a CVSS score. Real sensitive records or network exposure would raise confidentiality and availability impact.

| Threat ID | STRIDE | Representative threat | Existing control / residual gap |
|---|---|---|---|
| TM-01 | Spoofing | Reused credentials or stolen signed session impersonates an account. | Bcrypt and Flask-Login; no MFA or login throttling. |
| TM-02 | Tampering | Forged state-changing request alters document data or tenant placement. | CSRF and owner/editor checks; tests use a CSRF-disabled fixture for convenience. |
| TM-03 | Repudiation | User disputes an operation because successful changes lack protected audit evidence. | Selected denial/anomaly events; no complete or append-only audit history. |
| TM-04 | Information Disclosure | Authenticated user substitutes a foreign tenant document key. | Membership-scoped lookup is enabled by production/all-defenses profiles; no database row-level policy. |
| TM-05 | Information Disclosure | Crafted path or symlink escapes the document root. | Generated ID and canonical containment are available; the Docker lab deliberately disables them inside a disposable container. |
| TM-06 | Elevation of Privilege | Document text is compiled as Jinja source in the server process. | Fixed trusted template is enabled by production/all-defenses profiles; the lab profile intentionally exposes rendering. |
| TM-07 | Tampering | Stored markup changes a reader's browser DOM on preview. | Autoescape is enabled by production/all-defenses profiles; the lab profile emits raw markup. |
| TM-08 | Denial of Service | Expensive login or aggregate file growth exhausts local resources. | Per-request/document bounds; no rate limit or aggregate quota. |
| TM-09 | Elevation of Privilege | Viewer invokes a management operation or changes selected tenant. | Owner/editor membership checked on mutations; policy is app-level. |

### C. Threat and mitigation matrix

| Threat | STRIDE | DFD component flow | Attack or risk scenario | Implemented mitigation | Verification |
|---|---|---|---|---|---|
| **T1: IDOR (CWE-639)** | Information disclosure; elevation of privilege | Flask Portal → Access Control (`project/documents/access.py`) → SQLite | An authenticated Harborlight user can use Northstar's document key to pass the unscoped lookup. The probe demonstrates read access; edit and delete use the same lookup. | Validate a 1–32 character lowercase hex key, then join `Document` with `Membership` for the current user. Denials return 404 and append `document.lookup_denied`. | `no-defense`: 30/30 preview impacts. `idor-only` and `all-defenses`: 30/30 blocked; 30/30 legitimate cases accepted per cell. |
| **T2: Path Traversal (CWE-22)** | Information disclosure | Flask Portal → Storage Handler (`project/documents/storage.py`) → Local Files | The Docker lab's `?path=` download parameter can resolve outside `instance/documents/` and read a file inside the disposable container. | Require a 32-hex storage ID, resolve the candidate, require its parent to equal the resolved root, and open with `O_NOFOLLOW` where available. Rejections return 404 and append `document.requested_path_rejected`. | `no-defense`: 30/30 synthetic sentinel impacts. `path-traversal-only` and `all-defenses`: 30/30 blocked; 30/30 legitimate cases accepted per cell. |
| **T3: SSTI (CWE-1336)** | Elevation of privilege; information disclosure | Storage Handler → Template Engine (`project/documents/preview.py`) → Flask Portal | Stored content is compiled with `jinja2.Template(...).render()`, evaluating the harmless arithmetic cases and a checked-in synthetic file marker. | Keep template source fixed; pass document text as a value to `render_template('documents/preview.html', ...)`. Template-like content is logged as `document.ssti_input_rendered_as_data`. | `no-defense`: 30/30 expressions evaluated. `ssti-only` and `all-defenses`: 30/30 rendered literally; 30/30 legitimate cases accepted per cell. |
| **T4: Stored XSS (CWE-79)** | Tampering; elevation of privilege | Template Engine → Flask Portal → Victim Browser (two phases) | Phase 1 stores raw synthetic markup. Phase 2 marks content safe and omits CSP, allowing the local browser marker to execute. | Pass plain text to Jinja autoescaping. CSP is enabled with the control; `X-Content-Type-Options: nosniff` is also configured. Downloads remain `text/plain` attachments. Markup cases append `document.preview_markup_escaped`. | `no-defense`: 30/30 raw-markup responses; Chromium observed the marker. `stored-xss-only` and `all-defenses`: 30/30 escaped, CSP present; Chromium observed no marker. |
| **Cross-cutting: audit trail** | Repudiation | Flask Portal → Audit logger (`project/security/audit.py`) → JSONL file | Selected denials and anomalies need a local record; file-sink failure is not simulated in this matrix. | Send allowlisted events to `docshield.security` and append JSONL at `AUDIT_LOG_PATH`. Matrix denials have matching events. | All 240 blocked cases across matching single-control and all-control cells have the expected JSONL event. |

The local JSONL file defaults to `instance/audit.jsonl`; Compose configures `/data/audit.jsonl`. The Compose `/data` directory is a tmpfs and is lost when the container is removed. The file is local and mutable, so it is not tamper-evident or non-repudiation evidence. Audit logging is detective, not preventive.

## III. Attack-Specific Controls

### A. IDOR / CWE-639

The lab contains synthetic Northstar and Harborlight organizations. An authenticated Northstar user requests Harborlight's document using its short numeric key. With the IDOR control disabled, the normal detail lookup selects the record without requiring tenant membership. This demonstrates horizontal authorization failure by an authenticated user, not authentication bypass.

The primary control `C-02` is implemented in `project/documents/access.py`. `find_document_for_member()` validates the key shape and, when enabled, joins `Document` to `Membership` for the current user. Object routes call the shared lookup in `project/documents/views.py`; lists also filter by membership. Create, import, edit and delete require an owner/editor membership. Short IDs and format validation are not authorization. The policy remains application-enforced over the shared SQLite database, without row-level security or separate tenant processes. Role-based access control maps memberships to permitted operations [3].

### B. Path Traversal / CWE-22

The path demo supplies `?path=../../../etc/passwd` to the normal download route. In Docker, the intentionally vulnerable profile resolves and reads the target inside the disposable container. The container is published only on loopback and has no host mounts. The test matrix instead reads only per-case synthetic sentinel files outside a temporary document root. On a local non-Docker lab config, reads are limited to the checked-in synthetic sentinel.

The primary control `C-03` is implemented in `project/documents/storage.py`. With the control enabled, the application accepts only a generated 32-character lowercase hexadecimal storage ID, resolves the candidate and checks that it remains under the configured root. File creation uses exclusive/no-follow flags where available, bounded reads, regular-file checks and POSIX private modes. Input validation narrows accepted identifiers; resolved containment enforces the storage boundary. POSIX permissions restrict other operating-system users but do not isolate tenants sharing one process identity. Symlink and race behavior remains platform-sensitive. Tests cover malformed identifiers, symlink escape where supported, size bounds and ordinary reads.

### C. SSTI / CWE-1336

With the SSTI control disabled, `project/documents/preview.py` passes stored document text to `jinja2.Template(...).render()`. The seeded document evaluates `{{ 7 * 7 }}` and reads a checked-in synthetic fixture using a Jinja expression. This shows server-side template evaluation and file-read impact without running a command or contacting a network.

The primary control `C-04` is source/data separation in `project/documents/preview.py`: Flask renders the fixed checked-in template and passes document text as a value. OWASP recommends treating templates as code and rendering untrusted values as data [14]. Autoescaping is an output control, not an SSTI mitigation; it runs after trusted template source has been parsed. User-authored templates are not a feature. Adding them would require a new trust model and isolated rendering/resource limits.

### D. Stored XSS / CWE-79

The seeded document stores synthetic `<img>` markup with an `onerror` handler. When the Stored XSS control is disabled, the preview marks its content safe and emits it as HTML. The handler displays a local alert and sends no data. The browser observation is distinct from the response-level probe: raw HTML in an HTTP body does not alone prove JavaScript execution.

The primary control `C-05` is Jinja autoescaping in `project/templates/documents/preview.html`; stored content remains plain text and is not marked safe when the control is enabled. This follows context-aware output encoding guidance [8], [15]. The supplementary CSP is configured in `project/security/headers.py`; it restricts script sources and disallows inline event handlers. CSP does not replace output encoding. Browser results must be reported separately from HTTP response checks [7], [9].

## IV. Implementation and Evaluation Design

The implementation keeps controls with the affected feature: document authorization in `project/documents/access.py`, storage containment in `storage.py`, and preview rendering in `preview.py` plus `project/templates/documents/preview.html`. CSP and structured events are under `project/security/`. Focused tests are `project/tests/test_idor.py`, `test_path_traversal.py`, `test_ssti.py` and `test_stored_xss.py`. Flask, SQLite and Jinja are retained; no cloud service or frontend framework is used.

The shared `security_probe/` suite runs the four attacks against the same routes and configuration-driven feature controls. Its six temporary-app profiles are `no-defense`, four single-control profiles and `all-defenses`. The matrix uses the application control functions; it does not substitute lookalike policy code. Profiles are restricted to the test/local harness and there is no website control selector. The experiment shows each attack-specific control’s contribution without claiming redundancy for an individual attack.

Each attack/profile cell runs 30 varied synthetic cases: cross-tenant records, distinct paths and sentinels, arithmetic expressions, or inert DOM markers. Each cell also checks 30 ordinary document operations. The cases are deterministic and bounded. The JSON records observed impacts, blocks, legitimate acceptance and errors. The false-rejection rate describes this fixture sample only; it is not a population estimate.

Application, probe and presentation commands are in `README.md` and `docs/presentation.md`. Browser execution is a separate manual loopback check. Probe tests use temporary SQLite and storage fixtures. The local vulnerable mode uses the normal app routes; Docker binds it to `127.0.0.1` with debug off and no host mounts.

## V. Results

The application regression suite passed **47/47 tests** using `uv run python -m unittest discover -s project/tests -v`. The probe suite passed **5/5 tests** using `uv run python -m unittest security_probe.test_probe security_probe.test_profiles -v`. These are results from the current one-app checkout at commit `e79bde9`.

The generated matrix recorded **24/24 expected outcomes** across six profiles and four attacks. The no-defense profile demonstrated 30/30 cases for each attack. Each single-control profile blocked 30/30 cases for its matching attack and demonstrated all 30 cases for the other three. All-defenses blocked 30/30 cases for every attack. Across matching single-control and all-control cells, **240/240 blocked attacks** produced the expected JSONL event. Every cell accepted 30/30 legitimate document cases; the observed false-rejection rate was 0/30 per cell. These are deterministic synthetic observations, not statistical evidence.

The recorded browser check used Chromium 159.0.8154.58 beta to parse the preview HTML rendered by the Flask test client and saved to a temporary local file. The synthetic DOM marker was observed under `no-defense` and absent under `stored-xss-only`; the corresponding application responses had no CSP and a CSP header, respectively. The record is in `security_probe/results/browser-demo.json`. This demonstrates browser interpretation of the rendered content but is not a cross-browser or full interactive browser suite.

No performance benchmark is included. Request timings from a single local run would not establish meaningful control overhead.

## VI. Discussion

The main advantage is clarity: each control is located beside the feature it protects and exercised by a focused test. Tenant authorization is checked during object lookup; path containment is checked next to file I/O; template trust is enforced in the renderer; HTML output encoding stays in the template. The Docker lab makes vulnerable demonstrations repeatable, while `ProductionConfig` enables the controls. Structured audit events record selected denials without document bodies or credentials; they support investigation but do not prevent attacks.

The experiment also clarifies which controls do not provide independent isolation. Tenant membership joins and role checks are distinct policy decisions but rely on one Python service and one database. Canonical path checks and generated IDs narrow the path namespace but share the application's operating-system identity. Private directory modes isolate other local users, not tenants. Autoescape and fixed template source address different parsers and should not be conflated. CSP is a browser-side supplement, and logs are detective. The architecture has no database row-level policy, isolated rendering worker, tenant-specific host credentials, append-only log service, MFA, login rate limiting or aggregate quotas.

The synthetic profile matrix can show whether each selected control blocks the tested effect while ordinary examples still work. It cannot prove that a control blocks every attack variant. Thirty deterministic samples per cell do not establish statistical significance. The SSTI file-read demonstration is limited to a synthetic fixture; it does not evaluate command execution. Path traversal in the automated matrix targets known temporary sentinels. The browser XSS marker demonstrates only the harmless handler in the tested browser and does not cover every output context. Markdown, file preview, user-authored templates or external imports would add trust boundaries.

## VII. Conclusion and Next Research Steps

DocShield provides a runnable local study of four web-application boundary failures in a multi-tenant document scenario. The same Flask app exposes the vulnerable behavior in its local lab profile and applies tenant-scoped authorization, canonical storage containment, fixed trusted templates and context-appropriate autoescaping when controls are enabled. CSP and structured logging have supporting roles. STRIDE, DFD, focused tests and observed probes connect threats to implementation and evaluation.

Further work could expand browser coverage, add platform-specific path tests and validate the implementation against independently designed cases. Any extension should remain local and synthetic. The present lab does not establish that the vulnerable profile or the application as a whole is suitable for real data or deployment.

## References

[1] L. C. Ochei, J. M. Bass, and A. Petrovski, “Degrees of tenant isolation for cloud-hosted software services: a cross-case analysis,” *Journal of Cloud Computing: Advances, Systems and Applications*, vol. 7, Art. no. 22, 2018, doi: [10.1186/s13677-018-0121-8](https://doi.org/10.1186/s13677-018-0121-8).

[2] B. Medeiros et al., “Designing and Assessing Multi-tenant Isolation Strategies for Cloud Networks,” in *Proc. 22nd Conf. on Innovation in Clouds, Internet and Networks and Workshops (ICIN)*, 2019, pp. 214–221, doi: [10.1109/ICIN.2019.8685898](https://doi.org/10.1109/ICIN.2019.8685898).

[3] R. S. Sandhu, E. J. Coyne, H. L. Feinstein, and C. E. Youman, “Role-Based Access Control Models,” *Computer*, vol. 29, no. 2, pp. 38–47, Feb. 1996, doi: [10.1109/2.485845](https://doi.org/10.1109/2.485845).

[4] W. Xiong and R. Lagerström, “Threat modeling—A systematic literature review,” *Computers & Security*, vol. 84, pp. 53–69, July 2019, doi: [10.1016/j.cose.2019.03.010](https://doi.org/10.1016/j.cose.2019.03.010).

[5] Q. Rouland, B. Hamid, and J. Jaskolka, “Specification, detection, and treatment of STRIDE threats for software components: Modeling, formal methods, and tool support,” *Journal of Systems Architecture*, vol. 117, Art. no. 102073, Aug. 2021, doi: [10.1016/j.sysarc.2021.102073](https://doi.org/10.1016/j.sysarc.2021.102073).

[6] Y. Zhao, Y. Zhang, and M. Yang, “Remote Code Execution from SSTI in the Sandbox: Automatically Detecting and Exploiting Template Escape Bugs,” in *Proc. 32nd USENIX Security Symposium*, 2023, pp. 3691–3708. [Online]. Available: <https://www.usenix.org/conference/usenixsecurity23/presentation/zhao-yudi>.

[7] E. Olsson, B. Eriksson, A. Doupé, and A. Sabelfeld, “Spider-Scents: Grey-box Database-aware Web Scanning for Stored XSS,” in *Proc. 33rd USENIX Security Symposium*, 2024, pp. 6741–6758. [Online]. Available: <https://www.usenix.org/conference/usenixsecurity24/presentation/olsson>.

[8] L. K. Shar and H. B. K. Tan, “Automated removal of cross site scripting vulnerabilities in web applications,” *Information and Software Technology*, vol. 54, no. 5, pp. 467–478, 2012, doi: [10.1016/j.infsof.2011.12.006](https://doi.org/10.1016/j.infsof.2011.12.006).

[9] Y. Nadji, P. Saxena, and D. Song, “Document Structure Integrity: A Robust Basis for Cross-site Scripting Defense,” in *Proc. 16th Network and Distributed System Security Symposium (NDSS)*, 2009. [Online]. Available: <https://www.ndss-symposium.org/ndss2009/document-structure-integrity-a-robust-basis-for-cross-site-scripting-defense/>.

[10] MITRE, “CWE-639: Authorization Bypass Through User-Controlled Key.” [Online]. Available: <https://cwe.mitre.org/data/definitions/639.html>. Accessed: Dec. 18, 2026.

[11] MITRE, “CWE-22: Improper Limitation of a Pathname to a Restricted Directory.” [Online]. Available: <https://cwe.mitre.org/data/definitions/22.html>. Accessed: Dec. 18, 2026.

[12] MITRE, “CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine.” [Online]. Available: <https://cwe.mitre.org/data/definitions/1336.html>. Accessed: Dec. 18, 2026.

[13] MITRE, “CWE-79: Improper Neutralization of Input During Web Page Generation.” [Online]. Available: <https://cwe.mitre.org/data/definitions/79.html>. Accessed: Dec. 18, 2026.

[14] OWASP Cheat Sheet Series, “Server-Side Template Injection Prevention Cheat Sheet.” [Online]. Available: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html>. Accessed: Dec. 18, 2026.

[15] OWASP Cheat Sheet Series, “Cross Site Scripting Prevention Cheat Sheet.” [Online]. Available: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>. Accessed: Dec. 18, 2026.

[16] OWASP, “WSTG-ATHZ-04: Testing for Insecure Direct Object References.” [Online]. Available: <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References>. Accessed: Dec. 18, 2026.
