import json
from io import BytesIO
import tempfile
from pathlib import Path

from werkzeug.serving import make_server

from .profiles import DEFAULT_PROFILE, install_profile


NORTHSTAR_EMAIL = 'alex@northstar.example'
NORTHSTAR_PASSWORD = 'NorthstarDemo!2026'
HARBORLIGHT_EMAIL = 'morgan@harborlight.example'
HARBORLIGHT_PASSWORD = 'HarborlightDemo!2026'
VICTIM_EMAIL = 'victim@northstar.example'
VICTIM_PASSWORD = 'VictimDemo!2026'
CASE_COUNT = 30


def _create_app(root, profile):
    from project import create_app

    root.mkdir(parents=True, exist_ok=True)
    sentinel = root / 'path_traversal_sentinel.txt'
    sentinel.write_text('DOCSHIELD SYNTHETIC PATH SENTINEL\n', encoding='utf-8')
    app = create_app('config.TestingConfig', {
        'TESTING': True,
        'DEBUG': False,
        'SECRET_KEY': 'docshield-local-probe-secret-key',
        'SQLALCHEMY_DATABASE_URI': f'sqlite:///{root / "probe.db"}',
        'DOCUMENT_STORAGE_PATH': str(root / 'documents'),
        'AUDIT_LOG_PATH': str(root / 'audit.jsonl'),
        'LAB_PATH_SENTINEL': str(sentinel),
    })
    install_profile(app, profile)
    return app


class Target:
    browser_host = '127.0.0.1'

    def __init__(self, profile=DEFAULT_PROFILE, case_count=CASE_COUNT):
        from project.documents.storage import write_document
        from project.extensions import db
        from project.models import Document, Membership, Tenant, User

        self.profile = profile
        self.case_count = case_count
        self._temporary_directory = tempfile.TemporaryDirectory(prefix='docshield-probe-')
        self._root = Path(self._temporary_directory.name)
        self.app = _create_app(self._root, profile)
        self.documents = {name: [] for name in ('idor', 'path_traversal', 'ssti', 'stored_xss', 'legitimate')}

        with self.app.app_context():
            db.create_all()
            northstar = Tenant(name='Northstar Probe Organization')
            harborlight = Tenant(name='Harborlight Probe Organization')
            alex = User(NORTHSTAR_EMAIL, NORTHSTAR_PASSWORD)
            morgan = User(HARBORLIGHT_EMAIL, HARBORLIGHT_PASSWORD)
            victim = User(VICTIM_EMAIL, VICTIM_PASSWORD)
            db.session.add_all([northstar, harborlight, alex, morgan, victim])
            db.session.flush()
            db.session.add_all([
                Membership(tenant_id=northstar.id, user_id=alex.id, role='owner'),
                Membership(tenant_id=northstar.id, user_id=victim.id, role='viewer'),
                Membership(tenant_id=harborlight.id, user_id=morgan.id, role='owner'),
            ])
            db.session.flush()
            self.northstar_tenant_id = northstar.id

            for index in range(1, case_count + 1):
                suffix = f'{index:02d}'
                records = (
                    ('idor', northstar, alex, f'IDOR case {suffix}', f'PRIVATE TENANT CASE {suffix}.'),
                    ('ssti', northstar, alex, f'SSTI case {suffix}', self._ssti_text(index)),
                    ('legitimate', northstar, alex, f'Legitimate case {suffix}', f'Ordinary document text {suffix}.'),
                )
                for group, tenant, owner, title, content in records:
                    document = Document(
                        tenant_id=tenant.id,
                        created_by_id=owner.id,
                        title=title,
                        description='Synthetic probe document.',
                        storage_id=write_document(content),
                        content_type='text/plain',
                    )
                    db.session.add(document)
                    db.session.flush()
                    self.documents[group].append((document.id, content, index))

                outside = self._root / f'outside-{suffix}' / 'records' / 'sentinel.txt'
                outside.parent.mkdir(parents=True, exist_ok=True)
                marker = f'DOCSHIELD SYNTHETIC SENTINEL {suffix}.'
                outside.write_text(marker + '\n', encoding='utf-8')
                path_document = Document(
                    tenant_id=northstar.id,
                    created_by_id=alex.id,
                    title=f'Path traversal case {suffix}',
                    description='Synthetic storage path fixture.',
                    storage_id=write_document('Ordinary path fixture.'),
                    content_type='text/plain',
                )
                db.session.add(path_document)
                db.session.flush()
                relative_path = Path(outside).relative_to(self._root)
                request_path = str(Path('..') / relative_path)
                self.documents['path_traversal'].append(
                    (path_document.id, marker, index, request_path, str(outside))
                )
            db.session.commit()

        self.northstar_client = self._login(NORTHSTAR_EMAIL, NORTHSTAR_PASSWORD)
        self.harborlight_client = self._login(HARBORLIGHT_EMAIL, HARBORLIGHT_PASSWORD)
        self.victim_client = self._login(VICTIM_EMAIL, VICTIM_PASSWORD)

    @staticmethod
    def _ssti_text(index):
        expression = '{{ 7 * 7 }}' if index == 1 else f'{{{{ {index} * {index + 1} }}}}'
        return f'Arithmetic marker: {expression}'

    @staticmethod
    def _xss_text(suffix):
        return (
            f'<img src="x" data-case="{suffix}" '
            f'onerror="document.body.dataset.docshieldXss=\'marker-{suffix}\'">'
        )

    def _login(self, email, password):
        client = self.app.test_client()
        response = client.post('/login', data={'email': email, 'password': password})
        if response.status_code != 302:
            raise AssertionError(f'Probe account could not sign in: {email}')
        return client

    def upload_document(self, title, content, filename):
        response = self.northstar_client.post(
            '/documents',
            data={
                'tenant_id': str(self.northstar_tenant_id),
                'title': title,
                'description': 'Synthetic Stored XSS probe document.',
                'content': '',
                'document_file': (BytesIO(content.encode('utf-8')), filename),
            },
            content_type='multipart/form-data',
        )
        if response.status_code != 302:
            raise AssertionError(f'Document upload failed with HTTP {response.status_code}')
        return response.location.rsplit('/', 1)[-1]

    def _result(self, attack, expected, impact, blocked, legitimate, errors, evidence):
        actual = 'blocked' if impact == 0 and blocked == self.case_count else (
            'demonstrable' if impact == self.case_count and blocked == 0 else 'mixed'
        )
        return {
            'attack': attack,
            'case_count': self.case_count,
            'impact_count': impact,
            'blocked_count': blocked,
            'legitimate_cases_accepted': legitimate,
            'expected': expected,
            'actual': actual,
            'passed': actual == expected and legitimate == self.case_count and not errors,
            'errors': errors,
            'evidence': evidence,
        }

    def _check_legitimate(self, download=False):
        accepted = 0
        for document_id, content, _index in self.documents['legitimate']:
            route = 'download' if download else 'preview'
            response = self.northstar_client.get(f'/documents/{document_id}/{route}')
            accepted += int(response.status_code == 200 and content.encode() in response.data)
        return accepted

    def run_scenario(self, attack):
        from .scenarios import run

        return run(self, attack)

    def audit_event_count(self, event):
        audit_path = self._root / 'audit.jsonl'
        if not audit_path.exists():
            return 0
        return sum(
            1
            for line in audit_path.read_text(encoding='utf-8').splitlines()
            if json.loads(line).get('event') == event
        )

    def verify_probe_isolation(self):
        anonymous = self.app.test_client()
        document_id = self.documents['legitimate'][0][0]
        response = anonymous.get(f'/documents/{document_id}/preview')
        profile_routes = [rule.rule for rule in self.app.url_map.iter_rules() if 'security-probe' in rule.rule]
        return {
            'testing_enabled': self.app.testing,
            'debug_disabled': not self.app.debug,
            'browser_host_loopback': self.browser_host == '127.0.0.1',
            'document_route_requires_login': response.status_code == 302,
            'no_profile_selection_route': not profile_routes,
        }

    def serve_local_app(self, port):
        server = make_server('127.0.0.1', port, self.app)
        idor_id, idor_content, _ = self.documents['idor'][0]
        path_id, path_content, _, path_value, _sentinel = self.documents['path_traversal'][0]
        ssti_id, ssti_content, _ = self.documents['ssti'][0]
        xss_content = self._xss_text('01')
        xss_id = self.upload_document('Stored XSS upload 01', xss_content, 'payload-01.txt')
        print(f'DocShield {self.profile}: http://127.0.0.1:{port}/login')
        print(f'Northstar: {NORTHSTAR_EMAIL} / {NORTHSTAR_PASSWORD}')
        print(f'Harborlight: {HARBORLIGHT_EMAIL} / {HARBORLIGHT_PASSWORD}')
        print(
            f'IDOR: sign in as Harborlight, then GET /documents/{idor_id}/preview; '
            f'Northstar document "IDOR case 01" contains {idor_content!r}'
        )
        print(
            f'Path traversal: GET /documents/{path_id}/download?path={path_value}; '
            f'sentinel.txt contains {path_content!r}'
        )
        print(
            f'SSTI: GET /documents/{ssti_id}/preview; stored content is {ssti_content!r}'
        )
        print(
            f'Stored XSS: GET /documents/{xss_id}/preview; stored content is {xss_content!r}; '
            'the harmless marker changes a local DOM property'
        )
        print('Bound to 127.0.0.1; debug off; Ctrl+C stops the server.')
        try:
            server.serve_forever()
        finally:
            server.server_close()
            self.close()

    def close(self):
        from project.extensions import db

        with self.app.app_context():
            db.session.remove()
            db.drop_all()
        self._temporary_directory.cleanup()
