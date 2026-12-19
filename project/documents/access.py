"""Tenant-scoped document lookup and authorization."""

import re

from sqlalchemy import select

from project.extensions import db
from project.models import Document, Membership
from project.security.controls import control_enabled


_DOCUMENT_ID = re.compile(r'^[0-9a-f]{1,32}$')


def find_document_for_member(
    document_id: str,
    user_id: int,
) -> tuple[tuple[Document, Membership] | None, str | None]:
    """Return a document only when the user belongs to its tenant."""
    if not control_enabled('idor'):
        document = db.session.get(Document, document_id)
        if document is None:
            return None, 'not_found'
        # Lab-only profile: model an unscoped object lookup for comparison.
        membership = Membership(
            tenant_id=document.tenant_id,
            user_id=user_id,
            role='owner',
        )
        return (document, membership), None

    if not isinstance(document_id, str) or not _DOCUMENT_ID.fullmatch(document_id):
        return None, 'invalid_id_format'

    result = db.session.execute(
        select(Document, Membership)
        .join(Membership, Membership.tenant_id == Document.tenant_id)
        .where(Document.id == document_id, Membership.user_id == user_id)
    ).first()
    if result is None:
        return None, 'not_found_or_no_membership'
    return result, None
