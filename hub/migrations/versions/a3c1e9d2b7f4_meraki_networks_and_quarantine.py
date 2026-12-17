"""meraki networks and quarantine requests

Revision ID: a3c1e9d2b7f4
Revises: a7c3e91f0b12
Create Date: 2026-12-17 04:40:00
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'a3c1e9d2b7f4'
down_revision: Union[str, Sequence[str], None] = 'a7c3e91f0b12'
branch_labels = None
depends_on = None

STATUS = sa.Enum('PENDING', 'APPLIED', 'FAILED', 'REJECTED', 'RELEASED', name='quarantinestatus')


def upgrade() -> None:
    op.create_table(
        'meraki_networks',
        sa.Column('network_id', sa.String(length=64), nullable=False),
        sa.Column('org_id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('network_id'),
    )
    op.create_index(op.f('ix_meraki_networks_site_id'), 'meraki_networks', ['site_id'], unique=False)
    op.create_table(
        'quarantine_requests',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('asset_id', sa.Integer(), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('mac_address', sa.String(length=17), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('cve_ids', sa.JSON(), nullable=True),
        sa.Column('status', STATUS, nullable=False),
        sa.Column('requested_by', sa.String(length=64), nullable=False),
        sa.Column('requested_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('decided_by', sa.String(length=64), nullable=True),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('network_id', sa.String(length=64), nullable=True),
        sa.Column('policy', sa.String(length=64), nullable=True),
        sa.Column('result', sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_quarantine_requests_asset_id'), 'quarantine_requests', ['asset_id'], unique=False)
    op.create_index(op.f('ix_quarantine_requests_site_id'), 'quarantine_requests', ['site_id'], unique=False)
    op.create_index(op.f('ix_quarantine_requests_status'), 'quarantine_requests', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_quarantine_requests_status'), table_name='quarantine_requests')
    op.drop_index(op.f('ix_quarantine_requests_site_id'), table_name='quarantine_requests')
    op.drop_index(op.f('ix_quarantine_requests_asset_id'), table_name='quarantine_requests')
    op.drop_table('quarantine_requests')
    op.drop_index(op.f('ix_meraki_networks_site_id'), table_name='meraki_networks')
    op.drop_table('meraki_networks')
    STATUS.drop(op.get_bind(), checkfirst=True)
