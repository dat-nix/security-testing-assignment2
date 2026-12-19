# Architecture

DocShield is one Flask app. The `project/` package contains authentication, tenant and document routes; SQLAlchemy models connect users, memberships, tenants and documents. Document text is stored in local files under `DOCUMENT_STORAGE_PATH`, while SQLite stores metadata. Preview uses the Jinja template `project/templates/documents/preview.html`.

The application factory and configuration are in `project/__init__.py` and `config.py`. Document features live in `project/documents/`: `access.py` looks up documents, `storage.py` reads and writes files, `preview.py` renders them, and `seed.py` creates fictional demo accounts and records. The local import catalog in `providers.py` makes no HTTP requests.

`DevelopmentConfig` and the Docker-only `ContainerLabConfig` intentionally disable the four controls for the local demonstration. `ProductionConfig` keeps them enabled. The Docker path demo additionally requires the container marker `/.dockerenv`.

## Data flow and trust boundaries

1. A user signs in and sends authenticated requests to Flask routes.
2. Routes load document metadata from SQLite and file content from the configured storage directory.
3. Preview passes content to a server-owned Jinja template, whose output is returned to the browser.
4. The import route selects an entry from the local synthetic catalog and stores it as a document.

The trust boundary is the Flask process and its local stores. Tenant IDs in the shared database and separate Python modules are not independent isolation. In the Docker lab, the container has no host mounts, uses temporary storage, and its published port is bound to loopback. The custom bridge disables IP masquerading, and the app makes no external requests.

The existing diagram is retained without redrawing at [docshield-dfd.png](diagrams/docshield-dfd.png), with source at [docshield-dfd.dot](diagrams/docshield-dfd.dot). Use the code map above for current module names.

## Data model

| Model | Purpose |
|---|---|
| `User` | Local account with a bcrypt password hash. |
| `Tenant` | Organization workspace. |
| `Membership` | User-to-tenant relationship and owner/editor/viewer role. |
| `Document` | Tenant-owned metadata and generated storage identifier. |
| `Item` | Retained upstream per-user example. |

Run migrations before seeding a local database:

```sh
uv sync --locked
uv run flask --app project:app db upgrade
uv run flask --app project:app seed-demo
```
