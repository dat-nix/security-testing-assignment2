import unittest

from project.documents.storage import write_document
from project.extensions import db
from project.models import Document, Membership, Tenant, User
from project.tests.base import BaseTestCase


class IDORTests(BaseTestCase):
    def test_foreign_tenant_document_routes_are_denied(self):
        north_user = User('north@idor.example', 'SyntheticPass!2026')
        north_tenant = Tenant(name='North IDOR Test')
        harbor_user = User('harbor@idor.example', 'SyntheticPass!2026')
        harbor_tenant = Tenant(name='Harbor IDOR Test')
        db.session.add_all([north_user, north_tenant, harbor_user, harbor_tenant])
        db.session.flush()
        db.session.add_all([
            Membership(tenant_id=north_tenant.id, user_id=north_user.id, role='owner'),
            Membership(tenant_id=harbor_tenant.id, user_id=harbor_user.id, role='owner'),
        ])
        foreign_document = Document(
            tenant_id=north_tenant.id,
            created_by_id=north_user.id,
            title='North private synthetic note',
            description='',
            storage_id=write_document('NORTH PRIVATE SYNTHETIC BODY'),
        )
        db.session.add(foreign_document)
        db.session.commit()

        self.app.post('/login', data={'email': harbor_user.email, 'password': 'SyntheticPass!2026'})
        self.assertNotIn(b'NORTH PRIVATE SYNTHETIC BODY', self.app.get('/documents').data)
        for suffix in ('', '/preview', '/download', '/edit'):
            with self.subTest(route=suffix):
                self.assertEqual(
                    self.app.get(f'/documents/{foreign_document.id}{suffix}').status_code,
                    404,
                )
        self.assertEqual(self.app.post(f'/documents/{foreign_document.id}/delete').status_code, 404)


if __name__ == '__main__':
    unittest.main()
