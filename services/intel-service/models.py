from datetime import datetime, timezone
from sqlalchemy import DateTime, Float, Integer, String, Text, create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    affected_component: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False)
    attack_vector: Mapped[str] = mapped_column(String(32), nullable=False, default="NETWORK")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN", index=True)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "cve_id": self.cve_id,
            "title": self.title,
            "affected_component": self.affected_component,
            "severity": self.severity,
            "cvss_score": round(self.cvss_score, 1),
            "attack_vector": self.attack_vector,
            "status": self.status,
            "remediation": self.remediation,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class MonitoredAsset(Base):
    __tablename__ = "monitored_assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    zone: Mapped[str] = mapped_column(String(40), nullable=False)
    software_stack: Mapped[str] = mapped_column(String(200), nullable=False)
    exposure: Mapped[str] = mapped_column(String(24), nullable=False, default="EXTERNAL")
    owner: Mapped[str] = mapped_column(String(64), nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "asset_code": self.asset_code,
            "hostname": self.hostname,
            "zone": self.zone,
            "software_stack": self.software_stack,
            "exposure": self.exposure,
            "owner": self.owner,
        }


SEED_VULNERABILITIES = [
    {
        "cve_id": "CVE-2025-31042",
        "title": "OpenSSH Pre-Auth Session State Desynchronization",
        "affected_component": "openssh",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "attack_vector": "NETWORK",
        "status": "OPEN",
        "remediation": "Upgrade OpenSSH to >= 9.9p2 and enforce key-only authentication on bastion hosts.",
    },
    {
        "cve_id": "CVE-2025-24813",
        "title": "Apache Tomcat Partial PUT Deserialization RCE",
        "affected_component": "tomcat",
        "severity": "CRITICAL",
        "cvss_score": 9.4,
        "attack_vector": "NETWORK",
        "status": "MITIGATING",
        "remediation": "Disable default servlet write access and upgrade Tomcat to 10.1.35 or newer.",
    },
    {
        "cve_id": "CVE-2024-6387",
        "title": "OpenSSH Signal Handler Race Condition (regreSSHion)",
        "affected_component": "openssh",
        "severity": "HIGH",
        "cvss_score": 8.1,
        "attack_vector": "NETWORK",
        "status": "OPEN",
        "remediation": "Set LoginGraceTime=0 as temporary mitigation and apply vendor glibc/OpenSSH patches.",
    },
    {
        "cve_id": "CVE-2025-19204",
        "title": "NGINX HTTP/3 Header Smuggling via Malformed Authority",
        "affected_component": "nginx",
        "severity": "HIGH",
        "cvss_score": 7.8,
        "attack_vector": "NETWORK",
        "status": "OPEN",
        "remediation": "Upgrade NGINX ingress controllers to 1.27.4+ and enable strict host validation.",
    },
    {
        "cve_id": "CVE-2025-11088",
        "title": "PostgreSQL PL/pgSQL Role Escalation Under Parallel Workers",
        "affected_component": "postgresql",
        "severity": "MEDIUM",
        "cvss_score": 6.5,
        "attack_vector": "ADJACENT",
        "status": "MITIGATING",
        "remediation": "Restrict untrusted function execution and apply PostgreSQL 16.6 minor release.",
    },
    {
        "cve_id": "CVE-2024-45337",
        "title": "Go x/crypto SSH PublicKeyCallback Authorization Bypass",
        "affected_component": "golang-ssh",
        "severity": "HIGH",
        "cvss_score": 8.6,
        "attack_vector": "NETWORK",
        "status": "PATCHED",
        "remediation": "Update golang.org/x/crypto to v0.31.0 and rebuild ingress gateway binaries.",
    },
    {
        "cve_id": "CVE-2025-07419",
        "title": "Redis Lua Sandbox Integer Truncation Disclosure",
        "affected_component": "redis",
        "severity": "LOW",
        "cvss_score": 3.7,
        "attack_vector": "LOCAL",
        "status": "PATCHED",
        "remediation": "Restrict EVAL commands via ACL profiles and update Redis to 7.4.2.",
    },
]

SEED_ASSETS = [
    {
        "asset_code": "EDGE-GW-01",
        "hostname": "edge-gw-01.warden.internal",
        "zone": "DMZ-NORTH",
        "software_stack": "nginx, openssh, golang-ssh",
        "exposure": "EXTERNAL",
        "owner": "NetSec-Alpha",
    },
    {
        "asset_code": "APP-CORE-02",
        "hostname": "app-core-02.warden.internal",
        "zone": "PROD-APP",
        "software_stack": "tomcat, nginx, redis",
        "exposure": "EXTERNAL",
        "owner": "AppSec-Ops",
    },
    {
        "asset_code": "DB-VAULT-03",
        "hostname": "db-vault-03.warden.internal",
        "zone": "DATA-RESTRICTED",
        "software_stack": "postgresql, openssh",
        "exposure": "INTERNAL",
        "owner": "DataSec-Core",
    },
    {
        "asset_code": "BASTION-04",
        "hostname": "bastion-04.warden.internal",
        "zone": "MGMT-TIER",
        "software_stack": "openssh, golang-ssh",
        "exposure": "EXTERNAL",
        "owner": "IAM-Defense",
    },
]


def init_db(database_url: str, seed: bool = True):
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, pool_pre_ping=True, connect_args=connect_args)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    is_postgres = database_url.startswith("postgresql")
    if is_postgres:
        with engine.connect() as lock_conn:
            lock_conn.execute(text("SELECT pg_advisory_lock(884201)"))
            lock_conn.commit()
            try:
                Base.metadata.create_all(engine)
                if seed:
                    with session_factory() as session:
                        seed_initial_data(session)
            finally:
                lock_conn.execute(text("SELECT pg_advisory_unlock(884201)"))
                lock_conn.commit()
    else:
        Base.metadata.create_all(engine)
        if seed:
            with session_factory() as session:
                seed_initial_data(session)

    return engine, session_factory


def seed_initial_data(session: Session) -> None:
    try:
        existing_cves = session.execute(select(Vulnerability.id).limit(1)).first()
        if not existing_cves:
            for item in SEED_VULNERABILITIES:
                session.add(Vulnerability(**item))

        existing_assets = session.execute(select(MonitoredAsset.id).limit(1)).first()
        if not existing_assets:
            for item in SEED_ASSETS:
                session.add(MonitoredAsset(**item))

        session.commit()
    except IntegrityError:
        session.rollback()
