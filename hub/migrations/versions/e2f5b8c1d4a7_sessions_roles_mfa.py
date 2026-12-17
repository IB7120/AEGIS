"""admin sessions, roles and TOTP

Revision ID: e2f5b8c1d4a7
Revises: d1e4a7b9c2f3
Create Date: 2026-12-17 07:00:00
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'e2f5b8c1d4a7'
down_revision: Union[str, Sequence[str], None] = 'd1e4a7b9c2f3'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing accounts keep full rights; new ones get the role they're created with
    op.add_column('admin_users', sa.Column('role', sa.String(length=16), server_default='admin', nullable=False))
    op.add_column('admin_users', sa.Column('totp_secret', sa.String(length=255), nullable=True))
    op.add_column('admin_users', sa.Column('totp_last_counter', sa.Integer(), nullable=True))
    op.create_table(
        'admin_sessions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('token_sha256', sa.String(length=64), nullable=False),
        sa.Column('username', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('client_ip', sa.String(length=45), nullable=True),
        sa.Column('user_agent', sa.String(length=255), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_admin_sessions_token_sha256'), 'admin_sessions', ['token_sha256'], unique=True)
    op.create_index(op.f('ix_admin_sessions_username'), 'admin_sessions', ['username'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_admin_sessions_username'), table_name='admin_sessions')
    op.drop_index(op.f('ix_admin_sessions_token_sha256'), table_name='admin_sessions')
    op.drop_table('admin_sessions')
    op.drop_column('admin_users', 'totp_last_counter')
    op.drop_column('admin_users', 'totp_secret')
    op.drop_column('admin_users', 'role')
