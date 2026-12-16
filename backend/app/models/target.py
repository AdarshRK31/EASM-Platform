
import ipaddress
import re
from datetime import datetime, timezone

import tldextract
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base


# Avoid network requests when retrieving public suffix information.
_domain_extractor = tldextract.TLDExtract(suffix_list_urls=())


def classify_target(value: str) -> str:
    """Classify a validated target as a root domain, subdomain, or IP."""

    try:
        ipaddress.ip_address(value)
        return "ip_address"
    except ValueError:
        pass

    extracted = _domain_extractor(value)

    if not extracted.domain or not extracted.suffix:
        raise ValueError("A valid public domain suffix is required")

    return "subdomain" if extracted.subdomain else "root_domain"


class TargetCreate(BaseModel):

    domain: str = Field(
        ...,
        min_length=3,
        max_length=253,
        description="Authorized domain, subdomain, or IP address",
    )

    authorization_confirmed: bool = Field(
        ...,
        description="Confirms permission to assess this target",
    )

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        value = value.strip().lower()

        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass

        pattern = (
            r"^(?=.{1,253}$)"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z]{2,63}$"
        )

        if not re.fullmatch(pattern, value):
            raise ValueError(
                "Please enter a valid domain, subdomain, IPv4, or IPv6 address"
            )

        classify_target(value)
        return value

    @field_validator("authorization_confirmed")
    @classmethod
    def check_authorization(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError(
                "Authorization must be confirmed before registering a target"
            )
        return value


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    domain: Mapped[str] = mapped_column(
        String(253),
        unique=True,
        nullable=False,
        index=True,
    )

    target_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="root_domain",
    )

    authorization_confirmed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
