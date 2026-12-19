import unittest

from project.documents.storage import write_document
from project.extensions import db
from project.models import Document, Membership, Tenant, User
from project.tests.base import BaseTestCase


class StoredXSSTests(BaseTestCase):
    def test_preview_escapes_markup_sets_csp_and_keeps_plain_text_visible(self):
        user = User('xss@example.com', 'SyntheticPass!2026')
        tenant = Tenant(name='XSS Test Organization')
        db.session.add_all([user, tenant])
        db.session.flush()
        db.session.add(Membership(tenant_id=tenant.id, user_id=user.id, role='owner'))
        content = '<img src="x" onerror="document.body.dataset.case=\'executed\'"> ordinary text'
        document = Document(
            tenant_id=tenant.id,
            created_by_id=user.id,
            title='Stored XSS marker',
            description='',
            storage_id=write_document(content),
        )
        db.session.add(document)
        db.session.commit()
        self.app.post('/login', data={'email': user.email, 'password': 'SyntheticPass!2026'})

        response = self.app.get(f'/documents/{document.id}/preview')

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'&lt;img', response.data)
        self.assertNotIn(b'<img src="x" onerror=', response.data)
        self.assertIn(b'ordinary text', response.data)
        self.assertIn("script-src 'self'", response.headers.get('Content-Security-Policy', ''))


if __name__ == '__main__':
    unittest.main()
