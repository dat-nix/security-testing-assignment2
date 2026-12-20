# Architecture

DocShield is one Flask application. `project/__init__.py:create_app()` loads configuration and extensions, then calls `project/views.py:register_portal()` to register the home route, global error handlers and the users, documents and items blueprints.

## Document flow

`project/documents/views.py` handles HTTP requests, authentication and tenant/role decisions. Creation accepts either textarea text or a UTF-8 `.txt` upload. `project/documents/storage.py` owns document persistence: it writes content under `DOCUMENT_STORAGE_PATH` and commits the matching `Document` metadata to SQLite. Update and delete coordinate the metadata row and stored file.

For preview, the document route calls `storage.load_and_render_preview(document)`. Storage reads the document bytes from the local file root, decodes UTF-8 and calls `preview.render_document_preview(document, content)`. The preview module applies the SSTI and Stored XSS profile behavior, renders the fixed Jinja template, and returns HTML to the Flask route. The browser receives the response.

The database stores `User`, `Tenant`, `Membership` and `Document` records. A `Document` has a tenant ID, creator, title, description and generated storage ID; its body is stored as a UTF-8 file. Membership roles are `owner`, `editor` and `viewer`. The local catalog in `project/documents/providers.py` is static Python data and makes no HTTP requests.

## Trust boundaries

- Browser request to Flask routes, including account, document and `.txt` upload data.
- Flask authorization query to shared SQLite metadata.
- Storage handler to files under `DOCUMENT_STORAGE_PATH`.
- Untrusted document text to the server-owned Jinja template and browser HTML parser.
- Security decisions to the logger and configured JSONL audit file.

`DevelopmentConfig` and `ContainerLabConfig` disable the four controls for the local demonstration. Compose selects `ContainerLabConfig`, publishes only on `127.0.0.1`, uses a temporary `/data` filesystem and has no host mounts. The path demo checks `/.dockerenv`. `ProductionConfig` inherits the controls enabled by `Config`. The local import catalog does not perform remote requests.

The diagram at [diagrams/docshield-threat-model.png](diagrams/docshield-threat-model.png) is the finalized DFD/STRIDE view and remains unchanged.

## Setup

```sh
uv sync --locked
uv run flask --app project:app db upgrade
uv run flask --app project:app seed-demo
```
