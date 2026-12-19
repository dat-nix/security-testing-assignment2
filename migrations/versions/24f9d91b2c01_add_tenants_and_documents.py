"""Add tenant memberships and private document metadata.

Revision ID: 24f9d91b2c01
Revises: 783d98209305
Create Date: 2026-12-17
"""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = '24f9d91b2c01'
down_revision = '783d98209305'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'tenants',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name'),
    )
    op.create_table(
        'memberships',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('tenant_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('role', sa.String(length=20), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'user_id', name='uq_membership_tenant_user'),
        sa.CheckConstraint("role IN ('owner', 'editor', 'viewer')", name='ck_membership_role'),
    )
    op.create_table(
        'documents',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.Integer(), nullable=False),
        sa.Column('created_by_id', sa.Integer(), nullable=False),
        sa.Column('title', sa.String(length=200), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=False),
        sa.Column('storage_id', sa.String(length=32), nullable=False),
        sa.Column('content_type', sa.String(length=80), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['created_by_id'], ['users.id']),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('storage_id'),
    )
    op.create_index('ix_documents_tenant_id', 'documents', ['tenant_id'], unique=False)

    # Give every account already in the starter database a private workspace.
    bind = op.get_bind()
    metadata = sa.MetaData()
    users = sa.Table('users', metadata, autoload_with=bind)
    tenants = sa.Table('tenants', metadata, autoload_with=bind)
    memberships = sa.Table('memberships', metadata, autoload_with=bind)
    created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    for user_id, email in bind.execute(sa.select(users.c.id, users.c.email)):
        tenant_name = f'{email[:120]} Workspace {user_id}'
        tenant_id = bind.execute(
            sa.insert(tenants).values(name=tenant_name, created_at=created_at)
        ).inserted_primary_key[0]
        bind.execute(
            sa.insert(memberships).values(
                tenant_id=tenant_id,
                user_id=user_id,
                role='owner',
                created_at=created_at,
            )
        )


def downgrade():
    op.drop_index('ix_documents_tenant_id', table_name='documents')
    op.drop_table('documents')
    op.drop_table('memberships')
    op.drop_table('tenants')
