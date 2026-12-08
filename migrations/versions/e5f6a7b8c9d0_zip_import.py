"""zip import: a zip of emails uploaded from the tracker (D-053)

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-08 10:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "e5f6a7b8c9d0"
down_revision: str | None = "d4e5f6a7b8c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STATUSES = ("QUEUED", "RUNNING", "DONE", "FAILED", "DISCARDED")


def upgrade() -> None:
    status = postgresql.ENUM(*_STATUSES, name="zipimportstatus_enum")
    status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "zip_import",
        sa.Column("filename", sa.Text(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("entry_count", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            postgresql.ENUM(*_STATUSES, name="zipimportstatus_enum", create_type=False),
            nullable=False,
        ),
        sa.Column("next_entry", sa.Integer(), server_default="0", nullable=False),
        sa.Column("uncompressed_bytes", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("ingested", sa.Integer(), server_default="0", nullable=False),
        sa.Column("duplicates", sa.Integer(), server_default="0", nullable=False),
        sa.Column("failed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("queued", sa.Integer(), server_default="0", nullable=False),
        sa.Column("skipped", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "problems",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default="[]",
            nullable=False,
        ),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_by_id", sa.UUID(), nullable=True),
        sa.Column("created_by_label", sa.String(length=320), nullable=True),
        sa.Column("created_by_ip", postgresql.INET(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["created_by_id"],
            ["user_account.id"],
            name=op.f("fk_zip_import_created_by_id_user_account"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_zip_import")),
    )
    op.create_index(op.f("ix_zip_import_created_at"), "zip_import", ["created_at"])
    op.create_index(op.f("ix_zip_import_status"), "zip_import", ["status"])


def downgrade() -> None:
    op.drop_index(op.f("ix_zip_import_status"), table_name="zip_import")
    op.drop_index(op.f("ix_zip_import_created_at"), table_name="zip_import")
    op.drop_table("zip_import")
    # drop_table() leaves the native enum behind (D-023).
    op.execute("DROP TYPE IF EXISTS zipimportstatus_enum")
