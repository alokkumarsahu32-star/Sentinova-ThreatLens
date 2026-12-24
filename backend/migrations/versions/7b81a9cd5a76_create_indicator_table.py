
"""create indicator table

Revision ID: 7b81a9cd5a76
Revises: 59e3c49eb359
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "7b81a9cd5a76"
down_revision: Union[str, Sequence[str], None] = "59e3c49eb359"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "indicators",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column(
            "type",
            sa.Enum(
                "ip", "domain", "url",
                "hash_md5", "hash_sha1", "hash_sha256",
                "email", "cve",
                name="indicator_type",
            ),
            nullable=False,
        ),
        sa.Column("severity_score", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column(
            "tlp",
            sa.Enum("clear", "green", "amber", "red", name="tlp_level"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "active", "expired", "whitelisted", "under_review",
                name="indicator_status",
            ),
            nullable=False,
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 100",
            name="ck_indicators_confidence",
        ),
        sa.CheckConstraint(
            "severity_score >= 0 AND severity_score <= 100",
            name="ck_indicators_severity_score",
        ),
        sa.UniqueConstraint(
            "type",
            "value",
            name="uq_indicators_type_value",
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_index(
        op.f("ix_indicators_value"),
        "indicators",
        ["value"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_indicators_value"),
        table_name="indicators",
    )
    op.drop_table("indicators")
