import os
import time
import uuid
import requests
from flask import Flask, Response, g, jsonify, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError

from analyzer import evaluate_asset_audit, inspect_indicator
from models import Incident, ScanReport, init_db

SERVICE_NAME = "scanner-service"
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_INCIDENT_STATUSES = {"TRIAGE", "CONTAINED", "RESOLVED"}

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
SCANS_EXECUTED = Counter(
    "warden_scans_executed_total",
    "Total security audits and IOC inspections executed",
    ["scan_type", "verdict"],
)
ACTIVE_INCIDENTS_GAUGE = Gauge(
    "warden_active_incidents_total",
    "Current count of non-resolved security incidents",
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
        else os.getenv("DATABASE_URL", "sqlite:///scanner_local.db")
    )
    intel_service_url = (
        test_config.get("INTEL_SERVICE_URL")
        if test_config and "INTEL_SERVICE_URL" in test_config
        else os.getenv("INTEL_SERVICE_URL", "http://intel-service:5001")
    )
    should_seed = test_config.get("SEED_DATA", True) if test_config else True
    retries = 1 if database_url.startswith("sqlite") else 20

    engine, session_factory = _init_db_with_retry(database_url, seed=should_seed, retries=retries)
    app.config["ENGINE"] = engine
    app.config["SESSION_FACTORY"] = session_factory
    app.config["INTEL_SERVICE_URL"] = intel_service_url.rstrip("/")

    def refresh_incident_metrics() -> None:
        try:
            with session_factory() as session:
                active = session.scalar(
                    select(func.count(Incident.id)).where(Incident.status != "RESOLVED")
                ) or 0
                ACTIVE_INCIDENTS_GAUGE.set(active)
        except Exception:
            pass

    refresh_incident_metrics()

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

    def fetch_intel_vulnerabilities() -> list[dict]:
        resp = requests.get(
            f"{app.config['INTEL_SERVICE_URL']}/api/vulnerabilities",
            timeout=5,
        )
        resp.raise_for_status()
        return resp.json()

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
        refresh_incident_metrics()
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

    @app.get("/api/stats")
    def stats():
        with session_factory() as session:
            total_scans = session.scalar(select(func.count(ScanReport.id))) or 0
            critical_scans = (
                session.scalar(
                    select(func.count(ScanReport.id)).where(ScanReport.verdict == "CRITICAL")
                )
                or 0
            )
            total_incidents = session.scalar(select(func.count(Incident.id))) or 0
            active_incidents = (
                session.scalar(
                    select(func.count(Incident.id)).where(Incident.status != "RESOLVED")
                )
                or 0
            )
            triage_incidents = (
                session.scalar(
                    select(func.count(Incident.id)).where(Incident.status == "TRIAGE")
                )
                or 0
            )
            return jsonify(
                {
                    "total_scans": total_scans,
                    "critical_scans": critical_scans,
                    "total_incidents": total_incidents,
                    "active_incidents": active_incidents,
                    "triage_incidents": triage_incidents,
                }
            ), 200

    @app.get("/api/scans")
    def list_scans():
        limit = min(int(request.args.get("limit", 25)), 100)
        with session_factory() as session:
            rows = session.scalars(
                select(ScanReport).order_by(ScanReport.id.desc()).limit(limit)
            ).all()
            return jsonify([r.to_dict() for r in rows]), 200

    @app.post("/api/scans/audit")
    def run_asset_audit():
        payload = request.get_json(silent=True) or {}
        target_host = str(payload.get("target_host", "")).strip()
        software_stack = str(payload.get("software_stack", "")).strip()
        exposure = str(payload.get("exposure", "EXTERNAL")).strip().upper()
        deep_scan = bool(payload.get("deep_scan", False))

        if not target_host or not software_stack:
            return jsonify({"error": "target_host and software_stack are required"}), 400

        try:
            vulnerabilities = fetch_intel_vulnerabilities()
        except requests.RequestException as exc:
            return jsonify({"error": f"Failed to reach intel-service: {exc}"}), 502

        result = evaluate_asset_audit(
            target_host=target_host,
            software_stack=software_stack,
            exposure=exposure,
            vulnerabilities=vulnerabilities,
            deep_scan=deep_scan,
        )

        matched_ids = ", ".join(v["cve_id"] for v in result["matched_cves"]) or "None"
        summary_text = (
            f"Matched {result['findings_count']} active advisories ({matched_ids}) "
            f"across [{', '.join(result['components'])}] ({result['exposure']})."
        )

        report = ScanReport(
            scan_type="ASSET_AUDIT",
            target=target_host,
            verdict=result["verdict"],
            risk_score=result["risk_score"],
            findings_count=result["findings_count"],
            summary=summary_text,
            evidence_digest=result["evidence_digest"],
        )
        with session_factory() as session:
            session.add(report)
            session.commit()
            session.refresh(report)

        SCANS_EXECUTED.labels(scan_type="ASSET_AUDIT", verdict=result["verdict"]).inc()
        response_payload = report.to_dict()
        response_payload["matched_cves"] = result["matched_cves"]
        return jsonify(response_payload), 201

    @app.post("/api/scans/ioc")
    def run_ioc_inspection():
        payload = request.get_json(silent=True) or {}
        indicator = str(payload.get("indicator", "")).strip()
        deep_scan = bool(payload.get("deep_scan", False))
        auto_escalate = bool(payload.get("auto_escalate", False))

        if not indicator:
            return jsonify({"error": "indicator is required"}), 400

        result = inspect_indicator(indicator, deep_scan=deep_scan)
        rule_labels = ", ".join(r["rule_id"] for r in result["matched_rules"]) or "CLEAN"
        summary_text = (
            f"Type={result['indicator_type']} | Rules={rule_labels} | "
            f"{result['recommended_action']}"
        )

        report = ScanReport(
            scan_type="IOC_INSPECT",
            target=indicator[:220],
            verdict=result["verdict"],
            risk_score=result["risk_score"],
            findings_count=result["findings_count"],
            summary=summary_text,
            evidence_digest=result["evidence_digest"],
        )
        created_incident = None
        with session_factory() as session:
            session.add(report)
            if auto_escalate and result["verdict"] in {"CRITICAL", "ELEVATED"}:
                code = f"INC-2026-{uuid.uuid4().hex[:4].upper()}"
                incident = Incident(
                    incident_code=code,
                    title=f"Auto-Escalated {result['verdict']} {result['indicator_type']} Detection",
                    severity="CRITICAL" if result["verdict"] == "CRITICAL" else "HIGH",
                    status="TRIAGE",
                    source_target=indicator[:150],
                    analyst_notes=summary_text,
                )
                session.add(incident)
                session.commit()
                session.refresh(incident)
                created_incident = incident.to_dict()
            else:
                session.commit()
            session.refresh(report)

        SCANS_EXECUTED.labels(scan_type="IOC_INSPECT", verdict=result["verdict"]).inc()
        refresh_incident_metrics()

        response_payload = report.to_dict()
        response_payload["indicator_type"] = result["indicator_type"]
        response_payload["matched_rules"] = result["matched_rules"]
        response_payload["recommended_action"] = result["recommended_action"]
        response_payload["escalated_incident"] = created_incident
        return jsonify(response_payload), 201

    @app.get("/api/incidents")
    def list_incidents():
        status = request.args.get("status", "").strip().upper()
        stmt = select(Incident)
        if status in VALID_INCIDENT_STATUSES:
            stmt = stmt.where(Incident.status == status)
        stmt = stmt.order_by(Incident.id.desc())
        with session_factory() as session:
            rows = session.scalars(stmt).all()
            return jsonify([row.to_dict() for row in rows]), 200

    @app.post("/api/incidents")
    def create_incident():
        payload = request.get_json(silent=True) or {}
        title = str(payload.get("title", "")).strip()
        severity = str(payload.get("severity", "HIGH")).strip().upper()
        source_target = str(payload.get("source_target", "")).strip()
        analyst_notes = str(payload.get("analyst_notes", "")).strip()

        if not title or not source_target or not analyst_notes:
            return jsonify({"error": "title, source_target, and analyst_notes are required"}), 400
        if severity not in VALID_SEVERITIES:
            return jsonify({"error": f"severity must be one of {sorted(VALID_SEVERITIES)}"}), 400

        code = str(payload.get("incident_code", "")).strip().upper() or f"INC-2026-{uuid.uuid4().hex[:4].upper()}"
        record = Incident(
            incident_code=code,
            title=title,
            severity=severity,
            status="TRIAGE",
            source_target=source_target,
            analyst_notes=analyst_notes,
        )
        with session_factory() as session:
            session.add(record)
            session.commit()
            session.refresh(record)
            refresh_incident_metrics()
            return jsonify(record.to_dict()), 201

    @app.patch("/api/incidents/<int:incident_id>")
    def update_incident(incident_id: int):
        payload = request.get_json(silent=True) or {}
        with session_factory() as session:
            record = session.get(Incident, incident_id)
            if not record:
                return jsonify({"error": "Incident not found"}), 404

            if "status" in payload:
                new_status = str(payload["status"]).strip().upper()
                if new_status not in VALID_INCIDENT_STATUSES:
                    return jsonify(
                        {"error": f"status must be one of {sorted(VALID_INCIDENT_STATUSES)}"}
                    ), 400
                record.status = new_status

            if "analyst_notes" in payload and str(payload["analyst_notes"]).strip():
                record.analyst_notes = str(payload["analyst_notes"]).strip()

            session.commit()
            session.refresh(record)
            refresh_incident_metrics()
            return jsonify(record.to_dict()), 200

    return app


app = create_app() if os.getenv("SKIP_AUTO_INIT", "0") != "1" else None

if __name__ == "__main__":
    application = create_app()
    application.run(host="0.0.0.0", port=int(os.getenv("PORT", "5002")))
