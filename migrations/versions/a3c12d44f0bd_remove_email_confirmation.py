"""Remove unused email-confirmation state from local accounts.

Revision ID: a3c12d44f0bd
Revises: 24f9d91b2c01
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa


revision = 'a3c12d44f0bd'
down_revision = '24f9d91b2c01'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('users') as batch_op:
        batch_op.drop_column('email_confirmation_sent_on')
        batch_op.drop_column('email_confirmed')
        batch_op.drop_column('email_confirmed_on')


def downgrade():
    with op.batch_alter_table('users') as batch_op:
        batch_op.add_column(sa.Column('email_confirmation_sent_on', sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column('email_confirmed', sa.Boolean(), nullable=True))
        batch_op.add_column(sa.Column('email_confirmed_on', sa.DateTime(), nullable=True))
