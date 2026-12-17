"""vendor devices (overwatch: SentinelOne and NinjaOne records)

Revision ID: a7c3e91f0b12
Revises: f8478f104cc6
Create Date: 2026-12-17 04:40:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'a7c3e91f0b12'
down_revision: Union[str, Sequence[str], None] = 'f8478f104cc6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('vendor_devices',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('source', sa.String(length=32), nullable=False),
    sa.Column('external_id', sa.String(length=128), nullable=False),
    sa.Column('site_id', sa.String(length=64), nullable=False),
    sa.Column('hostname', sa.String(length=255), nullable=True),
    sa.Column('mac_address', sa.String(length=17), nullable=True),
    sa.Column('data', sa.JSON(), nullable=True),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
    sa.Column('pulled_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('source', 'external_id', name='uq_vendor_device')
    )
    op.create_index(op.f('ix_vendor_devices_source'), 'vendor_devices', ['source'], unique=False)
    op.create_index(op.f('ix_vendor_devices_site_id'), 'vendor_devices', ['site_id'], unique=False)
    op.create_index(op.f('ix_vendor_devices_mac_address'), 'vendor_devices', ['mac_address'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_vendor_devices_mac_address'), table_name='vendor_devices')
    op.drop_index(op.f('ix_vendor_devices_site_id'), table_name='vendor_devices')
    op.drop_index(op.f('ix_vendor_devices_source'), table_name='vendor_devices')
    op.drop_table('vendor_devices')
