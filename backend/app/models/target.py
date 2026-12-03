
import re
from datetime import datetime

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base


# Pydantic model: validates incoming API data
class TargetCreate(BaseModel):

    domain: str = Field(
        ...,
        min_length=3,
        max_length=253,
        description="Authorized domain to assess"
    )

    authorization_confirmed: bool = Field(
        ...,
        description="Confirms permission to assess this target"
    )

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        value = value.strip().lower()

        pattern = r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"

        if not re.fullmatch(pattern, value):
            raise ValueError("Please enter a valid domain name")

        return value

    @field_validator("authorization_confirmed")
    @classmethod
    def check_authorization(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError(
                "Authorization must be confirmed before registering a target"
            )

        return value


# SQLAlchemy model: stores targets in PostgreSQL
class Target(Base):

    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    domain: Mapped[str] = mapped_column(
        String(253),
        unique=True,
        nullable=False,
        index=True
    )

    authorization_confirmed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.now
    )
