
"""add target type classification

Revision ID: 0ba50762bbaf
Revises: 012a9876dc84
"""

from typing import Sequence, Union
import ipaddress

import tldextract
import sqlalchemy as sa
from alembic import op


# Revision identifiers
revision: str = "0ba50762bbaf"
down_revision: Union[str, Sequence[str], None] = "012a9876dc84"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Offline public suffix extraction (no network requests)
_domain_extractor = tldextract.TLDExtract(suffix_list_urls=())


def classify_existing_target(value: str) -> str:
    """Classify an existing target without network access."""

    value = value.strip().lower()

    # Check IPv4 and IPv6 addresses
    try:
        ipaddress.ip_address(value)
        return "ip_address"
    except ValueError:
        pass

    # Classify domain or subdomain
    extracted = _domain_extractor(value)

    if not extracted.domain or not extracted.suffix:
        raise ValueError(
            f"Cannot reliably classify existing target: {value}"
        )

    return "subdomain" if extracted.subdomain else "root_domain"


def upgrade() -> None:
    # 1. Add target_type as nullable initially.
    op.add_column(
        "targets",
        sa.Column(
            "target_type",
            sa.String(length=20),
            nullable=True,
        ),
    )

    # 2. Retrieve existing target records.
    connection = op.get_bind()

    rows = connection.execute(
        sa.text("SELECT id, domain FROM targets")
    ).fetchall()

    # 3. Classify and backfill existing records.
    for row in rows:
        value = row.domain.strip().lower()

        target_type = classify_existing_target(value)

        connection.execute(
            sa.text(
                "UPDATE targets "
                "SET target_type = :target_type "
                "WHERE id = :target_id"
            ),
            {
                "target_type": target_type,
                "target_id": row.id,
            },
        )

    # 4. Enforce NOT NULL after successful backfill.
    op.alter_column(
        "targets",
        "target_type",
        existing_type=sa.String(length=20),
        nullable=False,
    )


def downgrade() -> None:
    # Remove only the newly added column.
    op.drop_column("targets", "target_type")
