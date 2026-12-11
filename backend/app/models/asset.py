
from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base


class Asset(Base):

    __tablename__ = "assets"

    __table_args__ = (
        UniqueConstraint(
            "target_id",
            "asset_type",
            "value",
            "port",
            name="uq_asset_target_type_value_port"
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    target_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    asset_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )

    value: Mapped[str] = mapped_column(
        String(500),
        nullable=False
    )

    ip_address: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True
    )

    port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    protocol: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True
    )

    # Network scanning information
    port_state: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    service_name: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True
    )

    product: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True
    )

    version: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True
    )

    detection_method: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True
    )

    detection_confidence: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    # Software identification and package information
    vendor: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True
    )

    package_name: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True
    )

    package_version: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True
    )

    # CPE identification status
    cpe: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    cpe_status: Mapped[str] = mapped_column(
        String(30),
        default="unmapped",
        nullable=False
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="active",
        nullable=False
    )

    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
