from sqlalchemy import Column, Integer, String, Float, ForeignKey, Text, DateTime
from sqlalchemy.sql import func
from app.database import Base


class Finding(Base):
    """A single security finding discovered during a scan."""

    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    category = Column(String(120), nullable=True)
    owasp_category = Column(String(50), nullable=True)
    severity = Column(String(20), nullable=False)
    status = Column(String(30), default="OBSERVED", nullable=False)
    confidence = Column(Float, default=0.9)
    evidence = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())