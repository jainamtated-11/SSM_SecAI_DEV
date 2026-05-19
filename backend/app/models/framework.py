from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class Framework(Base):
    __tablename__ = "frameworks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )

    controls: Mapped[list["Control"]] = relationship(
        "Control", back_populates="framework", cascade="all, delete-orphan"
    )


class Control(Base):
    __tablename__ = "controls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    framework_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("frameworks.id"), nullable=False
    )
    control_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(100), nullable=False)
    category: Mapped[str | None] = mapped_column(String(20), nullable=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    automated: Mapped[bool] = mapped_column(Boolean, default=False)
    wazuh_rule_groups: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    applicability: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    circular_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    section_ref: Mapped[str | None] = mapped_column(String(50), nullable=True)

    framework: Mapped["Framework"] = relationship("Framework", back_populates="controls")
    compliance_records: Mapped[list["ComplianceRecord"]] = relationship(
        "ComplianceRecord", back_populates="control", cascade="all, delete-orphan"
    )
