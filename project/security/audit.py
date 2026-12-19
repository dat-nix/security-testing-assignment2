"""Structured local audit events for security denials and storage anomalies."""

import json
import logging
from datetime import datetime, timezone


_LOGGER = logging.getLogger('docshield.security')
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
    _LOGGER.warning(json.dumps(record, sort_keys=True, separators=(',', ':')))
