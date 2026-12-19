# DocShield

One Flask document app for a local security lab. The Docker demo starts with IDOR, path traversal, SSTI and Stored XSS enabled. It uses fictional data, temporary storage, no host mounts, and publishes only on `127.0.0.1`.

## Run

```sh
docker compose up --build
```

Open <http://127.0.0.1:5000>. Sign in as `alex@northstar.example` / `NorthstarDemo!2026`. Stop with `Ctrl+C`, then run `docker compose down`.

## Try the vulnerabilities

| Issue | Open while signed in as Alex | Result |
|---|---|---|
| IDOR | `/documents/1/preview` | Fictional Harborlight document appears. |
| Path traversal | `/documents/0/download?path=../../../etc/passwd` | Reads a file inside the container. |
| SSTI | `/documents/2/preview` | `{{ 7 * 7 }}` evaluates to `49`; a synthetic file marker is read. |
| Stored XSS | `/documents/3/preview` | Harmless local alert appears; no data is sent. |

SSTI evaluates content on the server. Stored XSS makes the browser interpret stored HTML.

## Enable controls and test

Start the same routes with one profile: `uv run python -m security_probe serve --profile <profile> --port 5001`. Profiles are `no-defense`, `idor-only`, `path-traversal-only`, `ssti-only`, `stored-xss-only`, and `all-defenses`. This temporary test app is loopback-only; the normal app has no profile switch.

```sh
uv run python -m security_probe run --scenario idor --profile no-defense
uv run python -m security_probe run --scenario ssti --profile ssti-only
uv run python -m security_probe matrix --profile all
uv run python -m security_probe render-matrix
uv run python -m unittest discover -s project/tests -v
uv run python -m unittest security_probe.test_probe security_probe.test_profiles -v
```

The matrix runs 30 distinct cases per attack/profile and writes observed JSON, CSV and PNG under `security_probe/results/`.
Probe output includes one sample observation. `PASS` means the selected profile behaved as expected; with `no-defense`, that means the attack reproduced. XSS browser execution is checked separately.
Security events append to `instance/audit.jsonl` locally and `/data/audit.jsonl` in Docker.

## Code and assignment docs

- Controls: `project/documents/access.py`, `storage.py`, `preview.py`, `project/templates/documents/preview.html`
- Probe: `security_probe/scenarios/`
- [Architecture and DFD](docs/architecture.md) · [Security and results](docs/security.md)
- [Report](docs/report-draft.md) · [Presentation outline](docs/presentation.md) · [Student completion templates](docs/student-completion.md)

## Attribution

Based on [flask-app-blueprint](https://github.com/jelmerdejong/flask-app-blueprint), commit `f152e8d715e1330907087d78c4127d66ccdd2887` (Copyright (c) 2017 Jelmer de Jong, MIT; upstream `LICENSE` retained). Reused Flask/auth setup, migrations, the per-user `Item` example and Bootstrap/Jinja patterns; simplified email workflows and added tenant/document features, controls, probes and the local lab. Bootstrap vendor notice: `project/static/vendor/LICENSE.bootstrap.txt`.
