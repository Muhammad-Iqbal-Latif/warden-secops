import os
import time
from flask import Flask, Response, g, jsonify, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError, OperationalError

from models import MonitoredAsset, Vulnerability, init_db

SERVICE_NAME = "intel-service"
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_STATUSES = {"OPEN", "MITIGATING", "PATCHED"}
VALID_VECTORS = {"NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"}

HTTP_REQUESTS = Counter(
    "warden_http_requests_total",
    "Total HTTP requests served by WARDEN microservices",
    ["service", "method", "endpoint", "status"],
)
HTTP_DURATION = Histogram(
    "warden_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["service", "method", "endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
OPEN_VULNS_GAUGE = Gauge(
    "warden_open_vulnerabilities_total",
    "Current count of unpatched vulnerabilities by severity",
    ["severity"],
)


def _init_db_with_retry(database_url: str, seed: bool = True, retries: int = 15, delay: float = 1.5):
    last_error = None
    for _ in range(retries):
        try:
            return init_db(database_url, seed=seed)
        except OperationalError as exc:
            last_error = exc
            time.sleep(delay)
    raise last_error


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    database_url = (
        test_config.get("DATABASE_URL")
        if test_config and "DATABASE_URL" in test_config
        else os.getenv("DATABASE_URL", "sqlite:///intel_local.db")
    )
    should_seed = test_config.get("SEED_DATA", True) if test_config else True
    retries = 1 if database_url.startswith("sqlite") else 20

    engine, session_factory = _init_db_with_retry(database_url, seed=should_seed, retries=retries)
    app.config["ENGINE"] = engine
    app.config["SESSION_FACTORY"] = session_factory

    def refresh_vuln_metrics() -> None:
        try:
            with session_factory() as session:
                counts = {sev: 0 for sev in VALID_SEVERITIES}
                rows = session.execute(
                    select(Vulnerability.severity, func.count(Vulnerability.id))
                    .where(Vulnerability.status != "PATCHED")
                    .group_by(Vulnerability.severity)
                ).all()
                for sev, cnt in rows:
                    if sev in counts:
                        counts[sev] = cnt
                for sev, cnt in counts.items():
                    OPEN_VULNS_GAUGE.labels(severity=sev).set(cnt)
        except Exception:
            pass

    refresh_vuln_metrics()

    @app.before_request
    def start_timer():
        g.start_time = time.perf_counter()

    @app.after_request
    def record_metrics(response):
        if request.path != "/metrics":
            endpoint = request.url_rule.rule if request.url_rule else request.path
            elapsed = time.perf_counter() - getattr(g, "start_time", time.perf_counter())
            HTTP_REQUESTS.labels(
                service=SERVICE_NAME,
                method=request.method,
                endpoint=endpoint,
                status=str(response.status_code),
            ).inc()
            HTTP_DURATION.labels(
                service=SERVICE_NAME,
                method=request.method,
                endpoint=endpoint,
            ).observe(elapsed)
        return response

    @app.get("/health")
    def health():
        return jsonify({"status": "healthy", "service": SERVICE_NAME}), 200

    @app.get("/ready")
    def ready():
        try:
            with session_factory() as session:
                session.execute(text("SELECT 1"))
            return jsonify({"status": "ready", "service": SERVICE_NAME, "database": "connected"}), 200
        except Exception as exc:
            return jsonify({"status": "not_ready", "service": SERVICE_NAME, "error": str(exc)}), 503

    @app.get("/metrics")
    def metrics():
        refresh_vuln_metrics()
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

    @app.get("/api/summary")
    def summary():
        with session_factory() as session:
            vulns = session.scalars(select(Vulnerability)).all()
            assets = session.scalars(select(MonitoredAsset)).all()

            by_severity = {sev: 0 for sev in VALID_SEVERITIES}
            by_status = {st: 0 for st in VALID_STATUSES}
            for v in vulns:
                if v.severity in by_severity:
                    by_severity[v.severity] += 1
                if v.status in by_status:
                    by_status[v.status] += 1

            open_unpatched = [v for v in vulns if v.status != "PATCHED"]
            weighted_penalty = sum(
                {"CRITICAL": 16, "HIGH": 9, "MEDIUM": 4, "LOW": 1}.get(v.severity, 2)
                for v in open_unpatched
            )
            posture_score = max(12, min(100, 100 - weighted_penalty))

            return jsonify(
                {
                    "total_vulnerabilities": len(vulns),
                    "open_vulnerabilities": by_status["OPEN"],
                    "mitigating_vulnerabilities": by_status["MITIGATING"],
                    "patched_vulnerabilities": by_status["PATCHED"],
                    "by_severity": by_severity,
                    "by_status": by_status,
                    "total_assets": len(assets),
                    "posture_score": posture_score,
                }
            ), 200

    @app.get("/api/vulnerabilities")
    def list_vulnerabilities():
        severity = request.args.get("severity", "").strip().upper()
        status = request.args.get("status", "").strip().upper()
        query_text = request.args.get("q", "").strip()
        component = request.args.get("component", "").strip().lower()

        stmt = select(Vulnerability)
        if severity in VALID_SEVERITIES:
            stmt = stmt.where(Vulnerability.severity == severity)
        if status in VALID_STATUSES:
            stmt = stmt.where(Vulnerability.status == status)
        if component:
            stmt = stmt.where(func.lower(Vulnerability.affected_component).contains(component))
        if query_text:
            like_pattern = f"%{query_text}%"
            stmt = stmt.where(
                or_(
                    Vulnerability.cve_id.ilike(like_pattern),
                    Vulnerability.title.ilike(like_pattern),
                    Vulnerability.affected_component.ilike(like_pattern),
                )
            )

        stmt = stmt.order_by(Vulnerability.cvss_score.desc(), Vulnerability.id.desc())
        with session_factory() as session:
            rows = session.scalars(stmt).all()
            return jsonify([row.to_dict() for row in rows]), 200

    @app.post("/api/vulnerabilities")
    def create_vulnerability():
        payload = request.get_json(silent=True) or {}
        cve_id = str(payload.get("cve_id", "")).strip().upper()
        title = str(payload.get("title", "")).strip()
        affected_component = str(payload.get("affected_component", "")).strip().lower()
        severity = str(payload.get("severity", "HIGH")).strip().upper()
        attack_vector = str(payload.get("attack_vector", "NETWORK")).strip().upper()
        status = str(payload.get("status", "OPEN")).strip().upper()
        remediation = str(payload.get("remediation", "")).strip()

        try:
            cvss_score = float(payload.get("cvss_score", 7.5))
        except (TypeError, ValueError):
            return jsonify({"error": "cvss_score must be a number between 0.0 and 10.0"}), 400

        if not cve_id or not title or not affected_component or not remediation:
            return jsonify(
                {"error": "cve_id, title, affected_component, and remediation are required"}
            ), 400
        if severity not in VALID_SEVERITIES:
            return jsonify({"error": f"severity must be one of {sorted(VALID_SEVERITIES)}"}), 400
        if status not in VALID_STATUSES:
            return jsonify({"error": f"status must be one of {sorted(VALID_STATUSES)}"}), 400
        if attack_vector not in VALID_VECTORS:
            return jsonify({"error": f"attack_vector must be one of {sorted(VALID_VECTORS)}"}), 400
        if not (0.0 <= cvss_score <= 10.0):
            return jsonify({"error": "cvss_score must be between 0.0 and 10.0"}), 400

        record = Vulnerability(
            cve_id=cve_id,
            title=title,
            affected_component=affected_component,
            severity=severity,
            cvss_score=cvss_score,
            attack_vector=attack_vector,
            status=status,
            remediation=remediation,
        )
        with session_factory() as session:
            session.add(record)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                return jsonify({"error": f"Advisory {cve_id} already exists"}), 409
            session.refresh(record)
            refresh_vuln_metrics()
            return jsonify(record.to_dict()), 201

    @app.patch("/api/vulnerabilities/<int:vuln_id>")
    def update_vulnerability(vuln_id: int):
        payload = request.get_json(silent=True) or {}
        with session_factory() as session:
            record = session.get(Vulnerability, vuln_id)
            if not record:
                return jsonify({"error": "Vulnerability not found"}), 404

            if "status" in payload:
                new_status = str(payload["status"]).strip().upper()
                if new_status not in VALID_STATUSES:
                    return jsonify({"error": f"status must be one of {sorted(VALID_STATUSES)}"}), 400
                record.status = new_status

            if "severity" in payload:
                new_severity = str(payload["severity"]).strip().upper()
                if new_severity not in VALID_SEVERITIES:
                    return jsonify({"error": f"severity must be one of {sorted(VALID_SEVERITIES)}"}), 400
                record.severity = new_severity

            if "remediation" in payload and str(payload["remediation"]).strip():
                record.remediation = str(payload["remediation"]).strip()

            session.commit()
            session.refresh(record)
            refresh_vuln_metrics()
            return jsonify(record.to_dict()), 200

    @app.delete("/api/vulnerabilities/<int:vuln_id>")
    def delete_vulnerability(vuln_id: int):
        with session_factory() as session:
            record = session.get(Vulnerability, vuln_id)
            if not record:
                return jsonify({"error": "Vulnerability not found"}), 404
            session.delete(record)
            session.commit()
            refresh_vuln_metrics()
            return jsonify({"deleted": True, "id": vuln_id}), 200

    @app.get("/api/assets")
    def list_assets():
        with session_factory() as session:
            assets = session.scalars(select(MonitoredAsset).order_by(MonitoredAsset.asset_code)).all()
            return jsonify([a.to_dict() for a in assets]), 200

    @app.post("/api/assets")
    def create_asset():
        payload = request.get_json(silent=True) or {}
        asset_code = str(payload.get("asset_code", "")).strip().upper()
        hostname = str(payload.get("hostname", "")).strip().lower()
        zone = str(payload.get("zone", "PROD-APP")).strip().upper()
        software_stack = str(payload.get("software_stack", "")).strip().lower()
        exposure = str(payload.get("exposure", "INTERNAL")).strip().upper()
        owner = str(payload.get("owner", "SecOps")).strip()

        if not asset_code or not hostname or not software_stack:
            return jsonify({"error": "asset_code, hostname, and software_stack are required"}), 400

        asset = MonitoredAsset(
            asset_code=asset_code,
            hostname=hostname,
            zone=zone,
            software_stack=software_stack,
            exposure=exposure,
            owner=owner,
        )
        with session_factory() as session:
            session.add(asset)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                return jsonify({"error": f"Asset {asset_code} already exists"}), 409
            session.refresh(asset)
            return jsonify(asset.to_dict()), 201

    return app


app = create_app() if os.getenv("SKIP_AUTO_INIT", "0") != "1" else None

if __name__ == "__main__":
    application = create_app()
    application.run(host="0.0.0.0", port=int(os.getenv("PORT", "5001")))
