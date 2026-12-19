import unittest

from sqlalchemy import select

from project.extensions import db
from project.models import Membership, Tenant, User
from project.tests.base import BaseTestCase


class UserTests(BaseTestCase):
    def register(self, email, password, confirm):
        return self.app.post(
            '/register',
            data={'email': email, 'password': password, 'confirm': confirm},
            follow_redirects=True,
        )

    def login(self, email, password):
        return self.app.post(
            '/login', data={'email': email, 'password': password}, follow_redirects=True
        )

    def create_user(self, email='member@example.com', password='TestPass!2026', role='user'):
        user = User(email=email, password=password)
        user.role = role
        db.session.add(user)
        db.session.commit()
        return user

    def test_registration_form_displays_without_mail_workflow(self):
        response = self.app.get('/register')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Create your account', response.data)
        self.assertNotIn(b'confirm your email', response.data.lower())

    def test_registration_creates_workspace_and_logs_in_immediately(self):
        response = self.register('new@example.com', 'TestPass!2026', 'TestPass!2026')
        user = db.session.scalar(select(User).where(User.email == 'new@example.com'))
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Account and workspace created.', response.data)
        self.assertIn(b'new@example.com', response.data)
        self.assertIsNotNone(user)
        self.assertTrue(user.is_authenticated)
        membership = db.session.scalar(select(Membership).where(Membership.user_id == user.id))
        self.assertIsNotNone(membership)
        self.assertEqual(membership.role, 'owner')
        self.assertEqual(membership.tenant.name, 'new@example.com Workspace')

    def test_duplicate_account_name_is_rejected(self):
        self.register('member@example.com', 'TestPass!2026', 'TestPass!2026')
        response = self.register('member@example.com', 'TestPass!2026', 'TestPass!2026')
        self.assertEqual(response.status_code, 400)
        self.assertIn(b'already registered', response.data)
        self.assertEqual(db.session.scalar(select(db.func.count(Tenant.id))), 1)

    def test_registration_requires_matching_password_confirmation(self):
        response = self.register('new@example.com', 'TestPass!2026', 'WrongPass!2026')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Field must be equal to password.', response.data)
        self.assertIsNone(db.session.scalar(select(User).where(User.email == 'new@example.com')))

    def test_login_page_has_no_password_reset_flow(self):
        response = self.app.get('/login')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Sign in', response.data)
        self.assertNotIn(b'Forgot your password', response.data)

    def test_login_works_for_local_account(self):
        self.create_user()
        response = self.login('member@example.com', 'TestPass!2026')
        self.assertIn(b'Welcome back!', response.data)
        self.assertIn(b'member@example.com', response.data)
        self.assertEqual(self.app.get('/').status_code, 200)

    def test_invalid_login_is_rejected(self):
        response = self.login('missing@example.com', 'WrongPass!2026')
        self.assertIn(b'Incorrect login credentials.', response.data)
        self.assertEqual(self.app.get('/').status_code, 302)

    def test_logout_ends_authenticated_session(self):
        self.create_user()
        self.login('member@example.com', 'TestPass!2026')
        response = self.app.post('/logout', follow_redirects=True)
        self.assertIn(b'You are now logged out.', response.data)
        self.assertEqual(self.app.get('/').status_code, 302)

    def test_logout_requires_authentication(self):
        response = self.app.post('/logout', follow_redirects=True)
        self.assertIn(b'Sign in', response.data)

    def test_profile_requires_authentication(self):
        response = self.app.get('/user_profile')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login?next=%2Fuser_profile', response.headers['Location'])

    def test_profile_and_password_change_work_for_authenticated_user(self):
        self.create_user()
        self.login('member@example.com', 'TestPass!2026')
        profile = self.app.get('/user_profile')
        self.assertEqual(profile.status_code, 200)
        self.assertIn(b'Account Actions', profile.data)
        self.assertNotIn(b'Change Email', profile.data)
        changed = self.app.post(
            '/password_change',
            data={'password': 'NewPass!2026'},
            follow_redirects=True,
        )
        self.assertEqual(changed.status_code, 200)
        self.assertIn(b'Password has been updated!', changed.data)
        user = db.session.scalar(select(User).where(User.email == 'member@example.com'))
        self.assertTrue(user.is_correct_password('NewPass!2026'))

    def test_password_change_requires_authentication(self):
        response = self.app.get('/password_change')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login?next=%2Fpassword_change', response.headers['Location'])

    def test_admin_pages_remain_role_gated(self):
        admin = self.create_user('admin@example.com', 'AdminPass!2026', role='admin')
        self.login(admin.email, 'AdminPass!2026')
        response = self.app.get('/admin_dashboard')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Total Accounts', response.data)
        self.assertIn(b'Admin: All Users', self.app.get('/admin_view_users').data)

    def test_email_routes_are_removed(self):
        for path in ('/confirm/token', '/reset', '/reset/token', '/email_change'):
            with self.subTest(path=path):
                self.assertEqual(self.app.get(path).status_code, 404)


if __name__ == '__main__':
    unittest.main()
