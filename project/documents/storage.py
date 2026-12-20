import os
import re
import stat
from pathlib import Path
from uuid import uuid4

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from project.extensions import db
from project.models import Document
from project.security.audit import log_security_event
from project.security.controls import control_enabled


MAX_DOCUMENT_BYTES = 500_000
_STORAGE_ID = re.compile(r'^[0-9a-f]{32}$')


def resolve_document_path(configured_root, storage_id):
    if not isinstance(storage_id, str) or not _STORAGE_ID.fullmatch(storage_id):
        raise ValueError('Invalid storage identifier')
    root = Path(configured_root).expanduser()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = root.resolve()
    path = (root / f'{storage_id}.txt').resolve(strict=False)
    if path.parent != root:
        raise ValueError('Storage path is outside the document root')
    return path


def _storage_path(storage_id):
    root = Path(current_app.config['DOCUMENT_STORAGE_PATH']).expanduser()
    if control_enabled('path_traversal'):
        return resolve_document_path(root, storage_id)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root / f'{storage_id}.txt'


def write_document(content):
    if len(content.encode('utf-8')) > MAX_DOCUMENT_BYTES:
        raise ValueError('Document is too large')
    storage_id = uuid4().hex
    path = _storage_path(storage_id)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as document_file:
            document_file.write(content)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return storage_id


def create_stored_document(tenant_id, created_by_id, title, description, content):
    storage_id = write_document(content)
    document = Document(
        tenant_id=tenant_id,
        created_by_id=created_by_id,
        title=title.strip(),
        description=(description or '').strip(),
        storage_id=storage_id,
        content_type='text/plain',
    )
    try:
        db.session.add(document)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        delete_document(storage_id)
        raise
    return document


def update_stored_document(document, tenant_id, title, description, content):
    new_storage_id = write_document(content)
    old_storage_id = document.storage_id
    document.tenant_id = tenant_id
    document.title = title.strip()
    document.description = (description or '').strip()
    document.storage_id = new_storage_id
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        delete_document(new_storage_id)
        raise
    delete_document(old_storage_id)
    return document


def delete_stored_document(document):
    storage_id = document.storage_id
    db.session.delete(document)
    db.session.commit()
    delete_document(storage_id)


def _read_path(path):
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(descriptor, 'rb') as document_file:
        info = os.fstat(document_file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_DOCUMENT_BYTES:
            raise OSError('Unsupported document file')
        content = document_file.read(MAX_DOCUMENT_BYTES + 1)
        if len(content) > MAX_DOCUMENT_BYTES:
            raise OSError('Document is too large')
        return content


def read_document(storage_id):
    return _read_path(_storage_path(storage_id))


def load_and_render_preview(document):
    from .preview import render_document_preview

    content = read_document(document.storage_id).decode('utf-8')
    return render_document_preview(document, content)


def read_requested_path(path_value):
    root = Path(current_app.config['DOCUMENT_STORAGE_PATH']).expanduser()
    if control_enabled('path_traversal'):
        return _read_path(resolve_document_path(root, path_value))
    if not current_app.config.get('DOCSHIELD_LAB_MODE'):
        raise RuntimeError('Unprotected paths are limited to the local lab')

    path = (root / path_value).resolve(strict=False)
    if current_app.config.get('REQUIRE_CONTAINER_LAB'):
        if not Path('/.dockerenv').is_file():
            raise RuntimeError('This path lab requires its Docker container')
    else:
        sentinel = Path(current_app.config['LAB_PATH_SENTINEL']).resolve(strict=True)
        if path != sentinel:
            log_security_event('storage.path_escape_rejected', reason='outside_lab_sentinel')
            raise ValueError('Path is outside the local synthetic fixture')
    return _read_path(path)


def delete_document(storage_id):
    _storage_path(storage_id).unlink(missing_ok=True)
