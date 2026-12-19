import json
import logging
import os
from pathlib import Path
import stat
import unittest

from project.documents.storage import MAX_DOCUMENT_BYTES, read_document, write_document
from project.extensions import db
from project.models import Document, Membership, Tenant, User
from project.tests.base import BaseTestCase


class SecurityControlTests(BaseTestCase):
    def create_member(self, email, password, tenant_name, role='owner'):
        user = User(email=email, password=password)
        tenant = Tenant(name=tenant_name)
        db.session.add_all([user, tenant])
        db.session.flush()
        db.session.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        db.session.commit()
        return user, tenant

    def test_invalid_document_identifier_is_rejected_and_audited(self):
        user, _tenant = self.create_member(
            'audit@example.com', 'SyntheticPass!2026', 'Audit Test Organization'
        )
        self.app.post('/login', data={'email': user.email, 'password': 'SyntheticPass!2026'})

        with self.assertLogs('docshield.security', level=logging.WARNING) as captured:
            response = self.app.get('/documents/not-a-storage-id')

        self.assertEqual(response.status_code, 404)
        event = json.loads(captured.output[0].split('WARNING:docshield.security:', 1)[1])
        self.assertEqual(event['event'], 'document.lookup_rejected')
        self.assertEqual(event['reason'], 'invalid_id_format')
        self.assertNotIn('SyntheticPass!2026', captured.output[0])
        audit_path = Path(self.test_app.config['AUDIT_LOG_PATH'])
        persisted = json.loads(audit_path.read_text(encoding='utf-8').splitlines()[-1])
        self.assertEqual(persisted, event)

    def test_storage_rejects_traversal_and_symlink_escape(self):
        with self.assertRaises(ValueError):
            read_document('../path_traversal_sentinel.txt')

        root = Path(self._storage_path)
        root.mkdir(parents=True, exist_ok=True)
        sentinel = Path(__file__).parents[2] / 'security_probe' / 'fixtures' / 'path_traversal_sentinel.txt'
        link = root / f'{"b" * 32}.txt'
        link.symlink_to(sentinel.resolve())
        try:
            with self.assertRaises(ValueError):
                read_document('b' * 32)
        finally:
            link.unlink(missing_ok=True)

    def test_storage_enforces_utf8_byte_limit_and_reads_ordinary_unicode(self):
        with self.assertRaises(ValueError):
            write_document('é' * (MAX_DOCUMENT_BYTES // 2 + 1))

        storage_id = write_document('Résumé — synthetic document text.')
        self.assertEqual(read_document(storage_id).decode('utf-8'), 'Résumé — synthetic document text.')

    @unittest.skipUnless(os.name == 'posix', 'POSIX permission bits are not portable')
    def test_storage_root_and_files_use_private_posix_modes(self):
        storage_id = write_document('Synthetic private file.')
        root_mode = stat.S_IMODE(Path(self._storage_path).stat().st_mode)
        file_mode = stat.S_IMODE((Path(self._storage_path) / f'{storage_id}.txt').stat().st_mode)
        self.assertEqual(root_mode, 0o700)
        self.assertEqual(file_mode, 0o600)

    def test_preview_escapes_stored_markup_and_sets_csp(self):
        user, tenant = self.create_member(
            'preview@example.com', 'SyntheticPass!2026', 'Preview Test Organization'
        )
        content = '<img src="x" onerror="document.body.dataset.test=1"> ordinary text'
        storage_id = write_document(content)
        document = Document(
            tenant_id=tenant.id,
            created_by_id=user.id,
            title='Synthetic XSS Test',
            description='Synthetic test content',
            storage_id=storage_id,
        )
        db.session.add(document)
        db.session.commit()
        self.app.post('/login', data={'email': user.email, 'password': 'SyntheticPass!2026'})

        response = self.app.get(f'/documents/{document.id}/preview')

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'&lt;img src=&#34;x&#34; onerror=&#34;', response.data)
        self.assertNotIn(b'<img src="x" onerror=', response.data)
        self.assertIn(b'ordinary text', response.data)
        policy = response.headers.get('Content-Security-Policy', '')
        self.assertIn("script-src 'self'", policy)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", policy)
