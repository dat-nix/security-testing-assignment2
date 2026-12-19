# 6–7 minute presentation

## Demo setup

Terminal 1:

```sh
docker compose up --build
```

Open <http://127.0.0.1:5000>, sign in as `alex@northstar.example` / `NorthstarDemo!2026`, and keep the page ready. Use only the synthetic demo records.

## Script (about 6:30)

| Time | Show |
|---|---|
| 0:00–0:40 | Introduce DocShield as a fictional multi-tenant enterprise document app. Point out the one Flask app, SQLite metadata and local document files in the DFD. |
| 0:40–1:30 | IDOR: as Alex, open `/documents/1/preview`; explain that the numeric key selects a Harborlight document but the vulnerable lookup does not check membership. |
| 1:30–2:15 | Path traversal: open `/documents/0/download?path=../../../etc/passwd`; note the file is read inside the disposable container, with no host mount. |
| 2:15–3:05 | SSTI: open `/documents/2/preview`. Show `{{ 7 * 7 }}` becoming `49` and the synthetic fixture file marker. Explain this runs in Jinja on the server. |
| 3:05–3:45 | Stored XSS: open `/documents/3/preview`; show the local alert. Explain the browser interprets stored HTML; no data leaves the machine. |
| 3:45–5:40 | Run the single-control probes and the full matrix. Point to actual case counts, observed impacts and blocked counts. Explain the matching control for each attack. |
| 5:40–6:30 | Discuss limits: synthetic deterministic cases, one process and local stores, no production isolation or statistical claim. Conclude that each control must be enforced at the feature boundary it protects. |

For a browser view of a control profile, start `uv run python -m security_probe serve --profile stored-xss-only --port 5001`, sign in with a printed synthetic account and open the printed Stored XSS URL. The escaped text should not alert. Stop with `Ctrl+C`.

## Commands to show results

```sh
uv run python -m security_probe run --scenario idor --profile idor-only
uv run python -m security_probe run --scenario path_traversal --profile path-traversal-only
uv run python -m security_probe run --scenario ssti --profile ssti-only
uv run python -m security_probe run --scenario stored_xss --profile stored-xss-only
uv run python -m security_probe matrix --profile all
uv run python -m security_probe render-matrix
```

Keep the recorded counts tied to the generated JSON/CSV. HTTP markup checks do not prove JavaScript ran; only the local browser observation demonstrates that step.
