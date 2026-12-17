"""audit_events: hash chain and an append-only trigger

Revision ID: f3a6c9d2e5b8
Revises: e2f5b8c1d4a7
Create Date: 2026-12-17 07:30:00
"""
import json
from datetime import datetime
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'f3a6c9d2e5b8'
down_revision: Union[str, Sequence[str], None] = 'e2f5b8c1d4a7'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('audit_events', sa.Column('prev_hash', sa.String(length=64), nullable=True))
    op.add_column('audit_events', sa.Column('row_hash', sa.String(length=64), nullable=True))
    op.create_index(op.f('ix_audit_events_row_hash'), 'audit_events', ['row_hash'], unique=False)

    # Chain the rows that already exist, oldest first
    from app.database import GENESIS_HASH, audit_row_hash
    bind = op.get_bind()
    rows = bind.execute(sa.text(
        "SELECT id, at, actor, action, target, client_ip, detail FROM audit_events ORDER BY id")).fetchall()
    prev = GENESIS_HASH
    for r in rows:
        detail = json.loads(r.detail) if isinstance(r.detail, str) else r.detail
        at = datetime.fromisoformat(r.at) if isinstance(r.at, str) else r.at
        h = audit_row_hash(prev, at, r.actor, r.action, r.target, r.client_ip, detail)
        bind.execute(sa.text("UPDATE audit_events SET prev_hash = :p, row_hash = :h WHERE id = :i"),
                     {"p": prev, "h": h, "i": r.id})
        prev = h

    if bind.dialect.name == 'postgresql':
        # The app only ever inserts. This stops an UPDATE or DELETE by anyone short of a
        # superuser who drops the trigger first, and the hash chain shows if they did.
        op.execute("""
            CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger AS $$
            BEGIN
              RAISE EXCEPTION 'audit_events is append-only';
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("""
            CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
        """)
        op.execute("""
            CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
            FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();
        """)


def downgrade() -> None:
    if op.get_bind().dialect.name == 'postgresql':
        op.execute("DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events")
        op.execute("DROP TRIGGER IF EXISTS audit_events_no_change ON audit_events")
        op.execute("DROP FUNCTION IF EXISTS audit_events_append_only()")
    op.drop_index(op.f('ix_audit_events_row_hash'), table_name='audit_events')
    op.drop_column('audit_events', 'row_hash')
    op.drop_column('audit_events', 'prev_hash')
