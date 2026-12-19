"""Trusted-source document preview rendering."""

from flask import render_template, request
from flask_login import current_user
from jinja2 import Template
from markupsafe import Markup

from project.security.audit import log_security_event
from project.security.controls import control_enabled
from .storage import read_document


def render_stored_document(document):
    """Load stored bytes and pass their text through the preview renderer."""
    content = read_document(document.storage_id).decode('utf-8')
    return render_document_preview(document, content)


def render_document_preview(document, content: str):
    """Render document text using the configured local lab controls."""
    if control_enabled('ssti'):
        if any(marker in content for marker in ('{{', '{%', '{#')):
            log_security_event(
                'document.ssti_input_rendered_as_data',
                actor_user_id=current_user.id,
                document_id=document.id,
                tenant_id=document.tenant_id,
                endpoint=request.endpoint,
                reason='template_delimiter_in_document',
            )
    else:
        content = Template(str(content)).render()

    if control_enabled('stored_xss'):
        if '<' in content and '>' in content:
            log_security_event(
                'document.preview_markup_escaped',
                actor_user_id=current_user.id,
                document_id=document.id,
                tenant_id=document.tenant_id,
                endpoint=request.endpoint,
                reason='markup_in_document',
            )
    else:
        content = Markup(content)
    return render_template('documents/preview.html', document=document, content=content)
