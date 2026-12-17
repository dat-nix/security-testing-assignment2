# DocShield security project

The application and research materials are maintained on two branches:

- [`hardened-did`](https://github.com/dat-nix/security-testing-assignment2/tree/hardened-did) — the local DocShield app and its protections. Start here for normal use.
- [`vuln-baseline`](https://github.com/dat-nix/security-testing-assignment2/tree/vuln-baseline) — a synthetic, intentionally vulnerable reference for the local academic demonstration. Keep its demo server on `127.0.0.1`.

The default `main` branch is this landing page. Clone the application branch directly:

```sh
git clone --branch hardened-did https://github.com/dat-nix/security-testing-assignment2.git
cd security-testing-assignment2
uv sync --locked
uv run flask --app project:app db upgrade
uv run flask --app project:app seed-demo
uv run flask --app project:app run --host 127.0.0.1 --port 5000
```

Open <http://127.0.0.1:5000>. Register a local account with no email confirmation, or use the synthetic accounts listed in [`docs/getting-started.md`](https://github.com/dat-nix/security-testing-assignment2/blob/hardened-did/docs/getting-started.md).

## Reading the code

In `project/`, `documents/` contains document routes, preview and storage; `users/` contains local account flows; `security/` contains hardened audit events; and `items/` is the retained upstream example. The four vulnerability scenarios are mapped to their source files in [`docs/project-structure.md`](https://github.com/dat-nix/security-testing-assignment2/blob/hardened-did/docs/project-structure.md).

For tests, security scenarios, the browser demonstration, and presentation commands, read the [`hardened-did` README](https://github.com/dat-nix/security-testing-assignment2/blob/hardened-did/README.md) and [`security_probe/README.md`](https://github.com/dat-nix/security-testing-assignment2/blob/hardened-did/security_probe/README.md).

The repository retains the upstream MIT license and attribution. This is a local academic project, not a production service.
