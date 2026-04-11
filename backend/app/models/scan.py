import uuid
from sqlalchemy import Column, Integer, String, ForeignKey, DateTime, text, JSON
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.database import Base

class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target = Column(String, nullable=False)
    target_type = Column(String) # 'url', 'ip', 'domain'
    risk_score = Column(Integer) # 0-100
    severity = Column(String) # 'SAFE', 'SUSPICIOUS', 'MALICIOUS'
    ai_summary = Column(String, nullable=True)
    recommended_actions = Column(JSON, nullable=True)
    scanned_at = Column(DateTime(timezone=True), server_default=func.now())

    # Relationships
    verdicts = relationship("ScanVerdict", back_populates="scan", cascade="all, delete-orphan")
    iocs = relationship("ScanIOC", back_populates="scan", cascade="all, delete-orphan")
    mitre_tactics = relationship("ScanMitre", back_populates="scan", cascade="all, delete-orphan")

class ScanVerdict(Base):
    __tablename__ = "scan_verdicts"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"))
    source = Column(String, nullable=False)
    verdict = Column(String, nullable=False)
    detail = Column(String, nullable=True)

    # Relationship
    scan = relationship("Scan", back_populates="verdicts")

class ScanIOC(Base):
    __tablename__ = "scan_iocs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"))
    ioc_type = Column(String) # 'ip', 'domain', 'hash'
    value = Column(String, nullable=False)

    # Relationship
    scan = relationship("Scan", back_populates="iocs")

class ScanMitre(Base):
    __tablename__ = "scan_mitre"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"))
    tactic_id = Column(String)
    tactic_name = Column(String)
    tactic_type = Column(String)

    # Relationship
    scan = relationship("Scan", back_populates="mitre_tactics")
