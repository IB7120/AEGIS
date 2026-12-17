"""assets: banner-only CPEs and confirmed IP moves

Revision ID: d1e4a7b9c2f3
Revises: b5d2f0a8c613
Create Date: 2026-12-17 06:30:00
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'd1e4a7b9c2f3'
down_revision: Union[str, Sequence[str], None] = 'b5d2f0a8c613'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('assets', sa.Column('banner_cpes', sa.JSON(), nullable=True))
    op.add_column('assets', sa.Column('ip_seen_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('assets', sa.Column('pending_ip', sa.String(length=45), nullable=True))
    op.add_column('assets', sa.Column('pending_ip_since', sa.DateTime(timezone=True), nullable=True))
    op.add_column('assets', sa.Column('ip_changed_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('assets', sa.Column('ip_conflict_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for col in ('ip_conflict_at', 'ip_changed_at', 'pending_ip_since', 'pending_ip', 'ip_seen_at', 'banner_cpes'):
        op.drop_column('assets', col)
