"""cameras and VLAN changes: CAMERA role, device health columns, vlan_changes table

Revision ID: b7e3d1f9a2c4
Revises: a9e4c7f1d2b6
Create Date: 2026-12-18 15:30:00
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'b7e3d1f9a2c4'
down_revision: Union[str, Sequence[str], None] = 'a9e4c7f1d2b6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == 'postgresql':
        # ALTER TYPE ... ADD VALUE can't run inside a transaction block
        with op.get_context().autocommit_block():
            op.execute("ALTER TYPE assetrole ADD VALUE IF NOT EXISTS 'CAMERA'")
    op.add_column('assets', sa.Column('device_status', sa.String(length=16), nullable=True))
    op.add_column('assets', sa.Column('device_status_at', sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        'vlan_changes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('asset_id', sa.Integer(), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('mac_address', sa.String(length=17), nullable=False),
        sa.Column('to_vlan', sa.Integer(), nullable=False),
        sa.Column('to_label', sa.String(length=64), nullable=True),
        sa.Column('from_vlan', sa.Integer(), nullable=True),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('requested_by', sa.String(length=64), nullable=False),
        sa.Column('requested_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('decided_by', sa.String(length=64), nullable=True),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('network_id', sa.String(length=64), nullable=True),
        sa.Column('switch_serial', sa.String(length=32), nullable=True),
        sa.Column('switch_name', sa.String(length=255), nullable=True),
        sa.Column('port_id', sa.String(length=16), nullable=True),
        sa.Column('result', sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_vlan_changes_asset_id', 'vlan_changes', ['asset_id'])
    op.create_index('ix_vlan_changes_site_id', 'vlan_changes', ['site_id'])
    op.create_index('ix_vlan_changes_status', 'vlan_changes', ['status'])


def downgrade() -> None:
    # Postgres can't drop an enum value; CAMERA rows keep it
    op.drop_index('ix_vlan_changes_status', table_name='vlan_changes')
    op.drop_index('ix_vlan_changes_site_id', table_name='vlan_changes')
    op.drop_index('ix_vlan_changes_asset_id', table_name='vlan_changes')
    op.drop_table('vlan_changes')
    op.drop_column('assets', 'device_status_at')
    op.drop_column('assets', 'device_status')
