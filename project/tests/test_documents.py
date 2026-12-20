import unittest
from io import BytesIO
from pathlib import Path

from sqlalchemy import func, select

from project.documents.seed import seed_demo_data
from project.documents.storage import read_document
from project.extensions import db
from project.models import Document, Membership, Tenant, User
from project.tests.base import BaseTestCase


class DocumentTests(BaseTestCase):
    def create_member(self, email, password, tenant_name, role='owner'):
        user = User(email=email, password=password)
        tenant = Tenant(name=tenant_name)
        db.session.add_all([user, tenant])
        db.session.flush()
        membership = Membership(tenant_id=tenant.id, user_id=user.id, role=role)
        db.session.add(membership)
        db.session.commit()
        return user, tenant, membership

    def login(self, email, password):
        return self.app.post('/login', data={'email': email, 'password': password}, follow_redirects=True)

    def create_document(self, tenant_id, title='Research Notes', content='Synthetic private text'):
        return self.app.post(
            '/documents',
            data={
                'tenant_id': str(tenant_id),
                'title': title,
                'description': 'Synthetic test document',
                'content': content,
            },
            follow_redirects=True,
        )

    def test_authentication_logout_and_protected_documents(self):
        user, tenant, _membership = self.create_member(
            'owner@north.example.com', 'TestPass!2026', 'North Test Organization'
        )
        response = self.app.get('/documents')
        self.assertEqual(response.status_code, 302)
        self.login(user.email, 'TestPass!2026')
        self.assertEqual(self.app.get('/documents').status_code, 200)
        response = self.app.post('/logout', follow_redirects=True)
        self.assertIn(b'Goodbye! You are now logged out.', response.data)
        self.assertEqual(self.app.get('/documents').status_code, 302)

    def test_seeded_tenants_users_and_documents_are_reproducible(self):
        seed_demo_data()
        seed_demo_data()
        self.assertEqual(db.session.scalar(select(func.count(Tenant.id))), 2)
        self.assertEqual(db.session.scalar(select(func.count(User.id))), 4)
        self.assertEqual(db.session.scalar(select(func.count(Membership.id))), 4)
        self.assertEqual(db.session.scalar(select(func.count(Document.id))), 7)
        idor_fixture = db.session.get(Document, '1')
        self.assertEqual(idor_fixture.title, 'Confidential Client Portfolio')
        self.assertIn('riley.example@example.invalid', read_document(idor_fixture.storage_id).decode())
        user = db.session.scalar(select(User).where(User.email == 'alex@northstar.example'))
        self.assertTrue(user.is_correct_password('NorthstarDemo!2026'))
        response = self.login('alex@northstar.example', 'NorthstarDemo!2026')
        self.assertIn(b'Welcome back!', response.data)
        self.assertIn(b'Quarterly Access Review', response.data)

    def test_document_creation_listing_preview_and_download(self):
        user, tenant, _membership = self.create_member(
            'owner@create.example.com', 'TestPass!2026', 'Create Test Organization'
        )
        self.login(user.email, 'TestPass!2026')
        response = self.create_document(
            tenant.id,
            content='Literal template text: {{ 6 * 7 }} and <script>alert(1)</script>',
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Research Notes', response.data)
        document = db.session.scalar(select(Document).where(Document.title == 'Research Notes'))
        self.assertIsNotNone(document)
        self.assertEqual(len(document.id), 32)
        listing = self.app.get('/documents')
        self.assertIn(b'Research Notes', listing.data)

        preview = self.app.get(f'/documents/{document.id}/preview')
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b'{{ 6 * 7 }}', preview.data)
        self.assertNotIn(b'>42<', preview.data)
        self.assertIn(b'&lt;script&gt;', preview.data)

        download = self.app.get(f'/documents/{document.id}/download')
        self.assertEqual(download.status_code, 200)
        self.assertIn('attachment;', download.headers['Content-Disposition'])
        self.assertIn(b'Literal template text: {{ 6 * 7 }}', download.data)

    def test_missing_preview_storage_returns_not_found(self):
        user, tenant, _membership = self.create_member(
            'owner@missing-file.example.com', 'TestPass!2026', 'Missing File Organization'
        )
        self.login(user.email, 'TestPass!2026')
        self.create_document(tenant.id)
        document = db.session.scalar(select(Document).where(Document.title == 'Research Notes'))
        (Path(self._storage_path) / f'{document.storage_id}.txt').unlink()

        response = self.app.get(f'/documents/{document.id}/preview')

        self.assertEqual(response.status_code, 404)

    def test_authorized_edit_and_delete_manage_private_content(self):
        user, tenant, _membership = self.create_member(
            'owner@manage.example.com', 'TestPass!2026', 'Manage Test Organization'
        )
        self.login(user.email, 'TestPass!2026')
        self.create_document(tenant.id, title='Before Edit', content='Old synthetic content')
        document = db.session.scalar(select(Document).where(Document.title == 'Before Edit'))
        old_storage = Path(self._storage_path) / f'{document.storage_id}.txt'
        self.assertTrue(old_storage.exists())

        edited = self.app.post(
            f'/documents/{document.id}/edit',
            data={
                'tenant_id': str(tenant.id),
                'title': 'After Edit',
                'description': 'Updated synthetic description',
                'content': 'New synthetic content',
            },
            follow_redirects=True,
        )
        self.assertEqual(edited.status_code, 200)
        self.assertIn(b'After Edit', edited.data)
        db.session.refresh(document)
        new_storage = Path(self._storage_path) / f'{document.storage_id}.txt'
        self.assertFalse(old_storage.exists())
        self.assertTrue(new_storage.exists())

        deleted = self.app.post(f'/documents/{document.id}/delete', follow_redirects=True)
        self.assertEqual(deleted.status_code, 200)
        self.assertIsNone(db.session.get(Document, document.id))
        self.assertFalse(new_storage.exists())

    def test_document_edit_accepts_utf8_txt_upload(self):
        user, tenant, _membership = self.create_member(
            'owner@upload-edit.example.com', 'TestPass!2026', 'Upload Edit Organization'
        )
        self.login(user.email, 'TestPass!2026')
        self.create_document(tenant.id, title='Upload Edit', content='Initial content')
        document = db.session.scalar(select(Document).where(Document.title == 'Upload Edit'))
        old_storage_id = document.storage_id

        response = self.app.post(
            f'/documents/{document.id}/edit',
            data={
                'tenant_id': str(tenant.id),
                'title': 'Uploaded Edit',
                'description': 'Updated through a text file.',
                'content': '',
                'document_file': (BytesIO('Updated résumé text.'.encode('utf-8')), 'update.txt'),
            },
            content_type='multipart/form-data',
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        db.session.refresh(document)
        self.assertNotEqual(document.storage_id, old_storage_id)
        self.assertEqual(read_document(document.storage_id).decode('utf-8'), 'Updated résumé text.')
        self.assertNotIn(old_storage_id, {path.stem for path in Path(self._storage_path).glob('*.txt')})

    def test_import_uses_only_permitted_local_mock_resource(self):
        user, tenant, _membership = self.create_member(
            'owner@import.example.com', 'TestPass!2026', 'Import Test Organization'
        )
        self.login(user.email, 'TestPass!2026')
        response = self.app.post(
            '/documents/import',
            data={'tenant_id': str(tenant.id), 'resource_id': 'incident-response'},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        document = db.session.scalar(
            select(Document).where(Document.title == 'Incident Response Checklist (Mock Resource)')
        )
        self.assertIsNotNone(document)
        self.assertIn(b'Incident Response Checklist', response.data)

        rejected = self.app.post(
            '/documents/import',
            data={'tenant_id': str(tenant.id), 'resource_id': 'https://127.0.0.1/admin'},
        )
        self.assertEqual(rejected.status_code, 400)

    def test_other_tenant_documents_are_hidden_and_operations_rejected(self):
        owner, tenant_a, _ = self.create_member(
            'owner@a.example.com', 'TestPass!2026', 'Tenant A'
        )
        other_user, tenant_b, _ = self.create_member(
            'owner@b.example.com', 'OtherPass!2026', 'Tenant B'
        )
        self.login(owner.email, 'TestPass!2026')
        self.create_document(tenant_a.id, title='Private A')
        document_a = db.session.scalar(select(Document).where(Document.title == 'Private A'))
        document_b = Document(
            tenant_id=tenant_b.id,
            created_by_id=other_user.id,
            title='Private B',
            description='',
            storage_id='1234567890abcdef1234567890abcdef',
        )
        db.session.add(document_b)
        db.session.commit()

        listing = self.app.get('/documents')
        self.assertIn(b'Private A', listing.data)
        self.assertNotIn(b'Private B', listing.data)
        for suffix in ('', '/preview', '/download', '/edit'):
            self.assertEqual(self.app.get(f'/documents/{document_b.id}{suffix}').status_code, 404)
        self.assertEqual(self.app.post(f'/documents/{document_b.id}/delete').status_code, 404)

        self.assertEqual(self.app.get(f'/documents/{document_a.id}').status_code, 200)

    def test_viewer_cannot_create_edit_or_delete_documents(self):
        owner, tenant, _ = self.create_member(
            'owner@viewer-test.example.com', 'OwnerPass!2026', 'Viewer Test Organization'
        )
        viewer = User(email='viewer@viewer-test.example.com', password='ViewerPass!2026')
        db.session.add(viewer)
        db.session.flush()
        membership = Membership(tenant_id=tenant.id, user_id=viewer.id, role='viewer')
        db.session.add(membership)
        db.session.commit()

        self.login(owner.email, 'OwnerPass!2026')
        self.create_document(tenant.id, title='Owner Document')
        document = db.session.scalar(select(Document).where(Document.title == 'Owner Document'))
        self.app.post('/logout', follow_redirects=True)
        self.login(viewer.email, 'ViewerPass!2026')

        self.assertEqual(
            self.app.post('/documents', data={
                'tenant_id': str(tenant.id), 'title': 'Forbidden', 'content': 'No',
            }).status_code,
            403,
        )
        self.assertEqual(self.app.get(f'/documents/{document.id}/edit').status_code, 403)
        self.assertEqual(self.app.post(f'/documents/{document.id}/delete').status_code, 403)


if __name__ == '__main__':
    unittest.main()
