"""security_events: attack watch against the hub & store networks

Revision ID: a9e4c7f1d2b6
Revises: f3a6c9d2e5b8
Create Date: 2026-12-18 10:00:00
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'a9e4c7f1d2b6'
down_revision: Union[str, Sequence[str], None] = 'f3a6c9d2e5b8'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'security_events',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('kind', sa.String(length=24), nullable=False),
        sa.Column('source_key', sa.String(length=128), nullable=False),
        sa.Column('source_ip', sa.String(length=45), nullable=True),
        sa.Column('source_mac', sa.String(length=17), nullable=True),
        sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('score', sa.Integer(), nullable=False),
        sa.Column('hits', sa.Integer(), nullable=False),
        sa.Column('indicators', sa.JSON(), nullable=True),
        sa.Column('samples', sa.JSON(), nullable=True),
        sa.Column('user_agents', sa.JSON(), nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('window_start', sa.DateTime(timezone=True), nullable=False),
        sa.Column('alerted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('blocked_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('dismissed_by', sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('site_id', 'kind', 'source_key', name='uq_security_event_source'),
    )
    op.create_index(op.f('ix_security_events_site_id'), 'security_events', ['site_id'], unique=False)
    op.create_index(op.f('ix_security_events_kind'), 'security_events', ['kind'], unique=False)
    op.create_index(op.f('ix_security_events_blocked_until'), 'security_events', ['blocked_until'], unique=False)
    op.create_index(op.f('ix_security_events_status'), 'security_events', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_security_events_status'), table_name='security_events')
    op.drop_index(op.f('ix_security_events_blocked_until'), table_name='security_events')
    op.drop_index(op.f('ix_security_events_kind'), table_name='security_events')
    op.drop_index(op.f('ix_security_events_site_id'), table_name='security_events')
    op.drop_table('security_events')
