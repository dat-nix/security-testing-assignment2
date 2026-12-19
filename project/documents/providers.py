"""Fixed local resources used to exercise the import flow without network access."""

MOCK_RESOURCES = {
    'employee-handbook': {
        'title': 'Employee Handbook (Mock Resource)',
        'description': 'Synthetic policy document supplied by the local mock provider.',
        'content': (
            'DocShield sample policy\n\n'
            'This fictional handbook describes a quarterly access review and records '
            'retention process for demonstration purposes.'
        ),
    },
    'incident-response': {
        'title': 'Incident Response Checklist (Mock Resource)',
        'description': 'Synthetic incident checklist supplied by the local mock provider.',
        'content': (
            'DocShield sample checklist\n\n'
            '1. Record the report and time received.\n'
            '2. Notify the designated response lead.\n'
            '3. Preserve relevant evidence and document actions taken.'
        ),
    },
}


def get_mock_resource(resource_id: str) -> dict[str, str] | None:
    """Return a copy of one allowlisted resource, or None for unknown identifiers."""
    resource = MOCK_RESOURCES.get(resource_id)
    return dict(resource) if resource else None
