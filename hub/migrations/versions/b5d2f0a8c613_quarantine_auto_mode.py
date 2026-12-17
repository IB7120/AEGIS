"""quarantine: trigger column and DRY_RUN status

Revision ID: b5d2f0a8c613
Revises: a3c1e9d2b7f4
Create Date: 2026-12-17 05:20:00
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'b5d2f0a8c613'
down_revision: Union[str, Sequence[str], None] = 'a3c1e9d2b7f4'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('quarantine_requests', sa.Column('trigger', sa.String(length=16), nullable=True))
    if op.get_bind().dialect.name == 'postgresql':
        # ALTER TYPE ... ADD VALUE can't run inside a transaction block
        with op.get_context().autocommit_block():
            op.execute("ALTER TYPE quarantinestatus ADD VALUE IF NOT EXISTS 'DRY_RUN'")


def downgrade() -> None:
    # Postgres can't drop an enum value; DRY_RUN rows are left as they are
    op.drop_column('quarantine_requests', 'trigger')
