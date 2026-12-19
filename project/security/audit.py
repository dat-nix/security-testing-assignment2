"""Structured local audit events for security denials and storage anomalies."""

import json
import logging
import os
from pathlib import Path
import threading
from datetime import datetime, timezone

from flask import current_app, has_app_context


_LOGGER = logging.getLogger('docshield.security')
_FILE_LOCK = threading.Lock()
_ALLOWED_FIELDS = {
    'actor_user_id',
    'document_id',
    'tenant_id',
    'endpoint',
    'reason',
    'resource_id',
}


def log_security_event(event: str, **fields) -> None:
    """Emit an allowlisted JSON record; never pass credentials or document text."""
    record = {
        'event': event[:80],
        'timestamp': datetime.now(timezone.utc).isoformat(),
    }
    for name in _ALLOWED_FIELDS.intersection(fields):
        value = fields[name]
        if isinstance(value, (str, int)):
            record[name] = value[:160] if isinstance(value, str) else value
    payload = json.dumps(record, sort_keys=True, separators=(',', ':'))
    _LOGGER.warning(payload)

    if not has_app_context():
        return
    audit_path = current_app.config.get('AUDIT_LOG_PATH')
    if not audit_path:
        return

    try:
        path = Path(audit_path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)
        descriptor = os.open(path, flags, 0o600)
        try:
            data = (payload + '\n').encode('utf-8')
            with _FILE_LOCK:
                view = memoryview(data)
                while view:
                    written = os.write(descriptor, view)
                    view = view[written:]
                os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        _LOGGER.exception('Could not persist DocShield security event to JSONL.')
