"""Trusted-source document preview rendering."""

from flask import render_template
from jinja2 import Template
from markupsafe import Markup

from project.security.controls import control_enabled


def render_document_preview(document, content: str):
    """Render document text using the configured local lab controls."""
    if not control_enabled('ssti'):
        content = Template(str(content)).render()
    if not control_enabled('stored_xss'):
        content = Markup(content)
    return render_template('documents/preview.html', document=document, content=content)
