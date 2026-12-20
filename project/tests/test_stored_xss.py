import unittest
from io import BytesIO

from sqlalchemy import select

from project.documents.storage import MAX_DOCUMENT_BYTES
from project.extensions import db
from project.models import Membership, Tenant, User
from project.security.controls import configure_lab_controls
from project.tests.base import BaseTestCase


class StoredXSSTests(BaseTestCase):
    def _member(self, email, tenant_name, role='owner'):
        user = User(email, 'SyntheticPass!2026')
        tenant = db.session.scalar(select(Tenant).where(Tenant.name == tenant_name))
        if tenant is None:
            tenant = Tenant(name=tenant_name)
            db.session.add(tenant)
            db.session.flush()
        db.session.add(user)
        db.session.flush()
        db.session.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        return user, tenant

    def _login(self, client, user):
        response = client.post('/login', data={
            'email': user.email,
            'password': 'SyntheticPass!2026',
        })
        self.assertEqual(response.status_code, 302)
        return client

    def _upload(self, client, tenant_id, content, filename='payload.txt', title='Uploaded note'):
        return client.post(
            '/documents',
            data={
                'tenant_id': str(tenant_id),
                'title': title,
                'description': 'Synthetic upload test.',
                'content': '',
                'document_file': (BytesIO(content), filename),
            },
            content_type='multipart/form-data',
        )

    def test_txt_upload_then_member_preview_obeys_stored_xss_control(self):
        owner, tenant = self._member('owner@xss.example', 'XSS Upload Test')
        victim, _ = self._member('victim@xss.example', 'XSS Upload Test', 'viewer')
        db.session.commit()
        client = self.test_app.test_client()
        self._login(client, owner)
        content = b'<img src="x" onerror="document.body.dataset.case=\'executed\'"> ordinary text'

        configure_lab_controls(self.test_app, set())
        upload = self._upload(client, tenant.id, content)
        self.assertEqual(upload.status_code, 302)
        document_id = upload.location.rsplit('/', 1)[-1]
        client.post('/logout')
        self._login(client, victim)
        vulnerable = client.get(f'/documents/{document_id}/preview')
        self.assertEqual(vulnerable.status_code, 200)
        self.assertIn(content, vulnerable.data)
        self.assertNotIn('Content-Security-Policy', vulnerable.headers)

        configure_lab_controls(self.test_app, {'stored_xss'})
        protected = client.get(f'/documents/{document_id}/preview')
        self.assertEqual(protected.status_code, 200)
        self.assertIn(b'&lt;img', protected.data)
        self.assertNotIn(content, protected.data)
        self.assertIn(b'ordinary text', protected.data)
        self.assertIn("script-src 'self'", protected.headers.get('Content-Security-Policy', ''))

    def test_cross_tenant_stored_xss_chain_obeys_idor_and_xss_controls(self):
        tenant_a_user, tenant_a = self._member('victim@tenant-a.example', 'Tenant A')
        tenant_b_user, tenant_b = self._member('attacker@tenant-b.example', 'Tenant B')
        db.session.commit()
        client = self.test_app.test_client()
        self._login(client, tenant_b_user)
        payload = b'<img src="x" onerror="document.body.dataset.case=\'executed\'">'

        configure_lab_controls(self.test_app, set())
        upload = self._upload(client, tenant_b.id, payload, title='Tenant B upload')
        self.assertEqual(upload.status_code, 302)
        document_id = upload.location.rsplit('/', 1)[-1]

        client.post('/logout')
        self._login(client, tenant_a_user)
        vulnerable = client.get(f'/documents/{document_id}/preview')
        self.assertEqual(vulnerable.status_code, 200)
        self.assertIn(payload, vulnerable.data)

        configure_lab_controls(self.test_app, {'idor'})
        self.assertEqual(client.get(f'/documents/{document_id}/preview').status_code, 404)

        configure_lab_controls(self.test_app, {'stored_xss'})
        encoded = client.get(f'/documents/{document_id}/preview')
        self.assertEqual(encoded.status_code, 200)
        self.assertIn(b'&lt;img', encoded.data)
        self.assertNotIn(payload, encoded.data)
        self.assertIn("script-src 'self'", encoded.headers.get('Content-Security-Policy', ''))

    def test_upload_rejects_non_txt_invalid_utf8_and_oversized_files(self):
        owner, tenant = self._member('owner@upload.example', 'Upload Validation Test')
        db.session.commit()
        client = self.test_app.test_client()
        self._login(client, owner)

        wrong_type = self._upload(client, tenant.id, b'plain text', filename='payload.html')
        invalid_utf8 = self._upload(client, tenant.id, b'\xff\xfe', title='Invalid UTF-8')
        too_large = self._upload(
            client, tenant.id, b'a' * (MAX_DOCUMENT_BYTES + 1), title='Oversized upload'
        )
        missing_content = client.post(
            '/documents',
            data={'tenant_id': str(tenant.id), 'title': 'Empty document', 'content': ''},
        )

        self.assertEqual(wrong_type.status_code, 400)
        self.assertEqual(invalid_utf8.status_code, 400)
        self.assertEqual(too_large.status_code, 400)
        self.assertEqual(missing_content.status_code, 400)


if __name__ == '__main__':
    unittest.main()
