from . import idor, path_traversal, ssti, stored_xss


SCENARIOS = {
    'idor': {
        'cwe': 'CWE-639',
        'title': 'Cross-tenant document access',
        'feature': 'Document authorization',
        'control': 'C-02 tenant-scoped document lookup',
    },
    'path_traversal': {
        'cwe': 'CWE-22',
        'title': 'Document storage path traversal',
        'feature': 'Document storage and download',
        'control': 'C-03 canonical storage-root containment',
    },
    'ssti': {
        'cwe': 'CWE-1336',
        'title': 'Server-side template injection',
        'feature': 'Document preview',
        'control': 'C-04 fixed trusted preview template',
    },
    'stored_xss': {
        'cwe': 'CWE-79',
        'title': 'Stored cross-site scripting',
        'feature': 'Document preview in the browser',
        'control': 'C-05 Jinja autoescaping',
    },
}

_RUNNERS = {
    'idor': idor.run,
    'path_traversal': path_traversal.run,
    'ssti': ssti.run,
    'stored_xss': stored_xss.run,
}


def run(target, attack: str):
    try:
        scenario = _RUNNERS[attack]
    except KeyError as exc:
        raise KeyError(attack) from exc
    return scenario(target)
