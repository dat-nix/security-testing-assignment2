import unittest

from project.documents.storage import write_document
from project.extensions import db
from project.models import Document, Membership, Tenant, User
from project.tests.base import BaseTestCase


class SSTITests(BaseTestCase):
    def test_document_expression_is_rendered_as_data_not_template_source(self):
        user = User('ssti@example.com', 'SyntheticPass!2026')
        tenant = Tenant(name='SSTI Test Organization')
        db.session.add_all([user, tenant])
        db.session.flush()
        db.session.add(Membership(tenant_id=tenant.id, user_id=user.id, role='owner'))
        document = Document(
            tenant_id=tenant.id,
            created_by_id=user.id,
            title='SSTI marker',
            description='',
            storage_id=write_document('Arithmetic: {{ 7*7 }}'),
        )
        db.session.add(document)
        db.session.commit()
        self.app.post('/login', data={'email': user.email, 'password': 'SyntheticPass!2026'})

        response = self.app.get(f'/documents/{document.id}/preview')

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Arithmetic: {{ 7*7 }}', response.data)
        self.assertNotIn(b'Arithmetic: 49', response.data)


if __name__ == '__main__':
    unittest.main()
