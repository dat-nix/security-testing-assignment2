from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import CheckConstraint, ForeignKey, LargeBinary, String, UniqueConstraint
from sqlalchemy.ext.hybrid import hybrid_method, hybrid_property
from sqlalchemy.orm import Mapped, mapped_column, relationship

from project.extensions import bcrypt, db
from project.time_utils import utc_now


class User(db.Model):
    __tablename__ = 'users'
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    _password: Mapped[bytes] = mapped_column(LargeBinary(60), nullable=False)
    authenticated: Mapped[bool] = mapped_column(default=False, nullable=True)
    registered_on: Mapped[datetime | None]
    last_logged_in: Mapped[datetime | None]
    current_logged_in: Mapped[datetime | None]
    role: Mapped[str] = mapped_column(String, default='user', nullable=True)
    items: Mapped[list[Item]] = relationship(back_populates='user')
    memberships: Mapped[list[Membership]] = relationship(back_populates='user')

    def __init__(
        self,
        email: str,
        password: str,
        role: str = 'user',
    ) -> None:
        self.email = email
        self.password = password
        self.authenticated = False
        self.registered_on = utc_now()
        self.last_logged_in = None
        self.current_logged_in = utc_now()
        self.role = role

    @hybrid_property
    def password(self) -> bytes:
        return self._password

    @password.setter
    def password(self, password: str) -> None:
        self._password = bcrypt.generate_password_hash(password)

    @hybrid_method
    def is_correct_password(self, password: str) -> bool:
        return bcrypt.check_password_hash(self.password, password)

    @property
    def is_authenticated(self):
        """Return True if the user is authenticated."""
        return self.authenticated

    @property
    def is_active(self):
        """Always True, as all users are active."""
        return True

    @property
    def is_anonymous(self):
        """Always False, as anonymous users aren't supported."""
        return False

    def get_id(self) -> str:
        """Return the user's ID as a string for Flask-Login."""
        return str(self.id)

    def __repr__(self) -> str:
        return '<User {}>'.format(self.email)


class Item(db.Model):
    __tablename__ = 'items'
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    notes: Mapped[str | None]
    user_id: Mapped[int | None] = mapped_column(ForeignKey('users.id'))
    user: Mapped[User | None] = relationship(back_populates='items')

    def __init__(self, name: str, notes: str | None, user_id: int) -> None:
        self.name = name
        self.notes = notes
        self.user_id = user_id

    def __repr__(self) -> str:
        return '<Item {}>'.format(self.id)


class Tenant(db.Model):
    __tablename__ = 'tenants'

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(default=utc_now, nullable=False)
    memberships: Mapped[list[Membership]] = relationship(back_populates='tenant')
    documents: Mapped[list[Document]] = relationship(back_populates='tenant')

    def __repr__(self) -> str:
        return f'<Tenant {self.name}>'


class Membership(db.Model):
    __tablename__ = 'memberships'
    __table_args__ = (
        UniqueConstraint('tenant_id', 'user_id', name='uq_membership_tenant_user'),
        CheckConstraint("role IN ('owner', 'editor', 'viewer')", name='ck_membership_role'),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey('tenants.id', ondelete='CASCADE'), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default='viewer')
    created_at: Mapped[datetime] = mapped_column(default=utc_now, nullable=False)
    tenant: Mapped[Tenant] = relationship(back_populates='memberships')
    user: Mapped[User] = relationship(back_populates='memberships')

    def can_manage_documents(self) -> bool:
        return self.role in {'owner', 'editor'}


class Document(db.Model):
    __tablename__ = 'documents'

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid4().hex)
    tenant_id: Mapped[int] = mapped_column(ForeignKey('tenants.id', ondelete='CASCADE'), nullable=False, index=True)
    created_by_id: Mapped[int] = mapped_column(ForeignKey('users.id'), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(String(500), nullable=False, default='')
    storage_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    content_type: Mapped[str] = mapped_column(String(80), nullable=False, default='text/plain')
    created_at: Mapped[datetime] = mapped_column(default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now, nullable=False)
    tenant: Mapped[Tenant] = relationship(back_populates='documents')
    created_by: Mapped[User] = relationship()

    def __repr__(self) -> str:
        return f'<Document {self.id}>'
