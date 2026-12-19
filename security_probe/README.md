# Security probe

The probe runs the same Flask routes and feature controls in a temporary SQLite database and filesystem. It binds browser demos to `127.0.0.1`; the normal app has no profile switch.

```sh
uv run python -m security_probe run --scenario idor --profile no-defense
uv run python -m security_probe run --scenario stored_xss --profile stored-xss-only
uv run python -m security_probe matrix --profile all
uv run python -m security_probe render-matrix
```

Profiles: `no-defense`, `idor-only`, `path-traversal-only`, `ssti-only`, `stored-xss-only`, `all-defenses`. Each scenario runs 30 distinct synthetic cases and ordinary document checks. Results are written to `results/`; the matrix PNG and CSV are rendered from the observed JSON.

Each CLI row includes one observed example (document or sentinel name and content, evaluated template output, or stored HTML). `PASS` means the observation matched the selected profile; under `no-defense`, that means the attack reproduced. Stored XSS CLI evidence reports response markup only; browser execution is checked separately.

For manual browser checks, run `uv run python -m security_probe serve --profile no-defense --port 5001` or replace the profile with a single-control profile. Use the credentials and URLs printed by the command. Stop with `Ctrl+C`.
