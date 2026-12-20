from datetime import datetime, timezone
from sqlalchemy import DateTime, Integer, String, Text, create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class ScanReport(Base):
    __tablename__ = "scan_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(220), nullable=False)
    verdict: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "target": self.target,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "findings_count": self.findings_count,
            "summary": self.summary,
            "evidence_digest": self.evidence_digest,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="TRIAGE", index=True)
    source_target: Mapped[str] = mapped_column(String(160), nullable=False)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "incident_code": self.incident_code,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "source_target": self.source_target,
            "analyst_notes": self.analyst_notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


SEED_INCIDENTS = [
    {
        "incident_code": "INC-2026-0041",
        "title": "Repeated OpenSSH Pre-Auth Handshake Anomalies on EDGE-GW-01",
        "severity": "CRITICAL",
        "status": "TRIAGE",
        "source_target": "edge-gw-01.warden.internal",
        "analyst_notes": "Detected burst connection resets matching CVE-2025-31042 probe pattern from external scanner range 198.51.100.66.",
    },
    {
        "incident_code": "INC-2026-0042",
        "title": "Suspicious Partial PUT Probes Against Tomcat Servlet Context",
        "severity": "HIGH",
        "status": "CONTAINED",
        "source_target": "app-core-02.warden.internal",
        "analyst_notes": "WAF rate-limiting engaged; temporary write-lock verified while patch rollout completes.",
    },
    {
        "incident_code": "INC-2026-0043",
        "title": "Automated Credential Stuffing Burst Against Bastion Endpoint",
        "severity": "MEDIUM",
        "status": "RESOLVED",
        "source_target": "bastion-04.warden.internal",
        "analyst_notes": "Source ASN blocked at perimeter ACL; key-only auth policy confirmed intact.",
    },
]


def init_db(database_url: str, seed: bool = True):
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, pool_pre_ping=True, connect_args=connect_args)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    is_postgres = database_url.startswith("postgresql")
    if is_postgres:
        with engine.connect() as lock_conn:
            lock_conn.execute(text("SELECT pg_advisory_lock(884202)"))
            lock_conn.commit()
            try:
                Base.metadata.create_all(engine)
                if seed:
                    with session_factory() as session:
                        seed_initial_data(session)
            finally:
                lock_conn.execute(text("SELECT pg_advisory_unlock(884202)"))
                lock_conn.commit()
    else:
        Base.metadata.create_all(engine)
        if seed:
            with session_factory() as session:
                seed_initial_data(session)

    return engine, session_factory


def seed_initial_data(session: Session) -> None:
    try:
        existing = session.execute(select(Incident.id).limit(1)).first()
        if not existing:
            for item in SEED_INCIDENTS:
                session.add(Incident(**item))
            session.commit()
    except IntegrityError:
        session.rollback()
