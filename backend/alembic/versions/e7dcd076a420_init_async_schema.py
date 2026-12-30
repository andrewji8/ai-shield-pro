"""init async schema

Revision ID: e7dcd076a420
Revises:
Create Date: 2026-09-27 08:14:31.110798

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e7dcd076a420'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "threats",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("file_id", sa.String(length=64), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=True),
        sa.Column("type", sa.String(length=255), nullable=True),
        sa.Column("severity", sa.String(length=50), nullable=True),
        sa.Column("path", sa.String(length=1024), nullable=True),
        sa.Column("status", sa.String(length=50), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("created_at", sa.String(length=64), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("yara_matches", sa.String(length=1024), nullable=True),
        sa.Column("sandbox_behavior", sa.String(length=1024), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threats_created_at", "threats", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_threats_created_at", table_name="threats")
    op.drop_table("threats")
