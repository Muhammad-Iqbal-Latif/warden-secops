import os
import time
import requests
from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

SERVICE_NAME = "web-portal"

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


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.getenv("SECRET_KEY", "warden-secops-session-key")
    app.config["INTEL_SERVICE_URL"] = (
        test_config.get("INTEL_SERVICE_URL")
        if test_config and "INTEL_SERVICE_URL" in test_config
        else os.getenv("INTEL_SERVICE_URL", "http://intel-service:5001")
    ).rstrip("/")
    app.config["SCANNER_SERVICE_URL"] = (
        test_config.get("SCANNER_SERVICE_URL")
        if test_config and "SCANNER_SERVICE_URL" in test_config
        else os.getenv("SCANNER_SERVICE_URL", "http://scanner-service:5002")
    ).rstrip("/")
    app.config["APP_VERSION"] = (
        test_config.get("APP_VERSION")
        if test_config and "APP_VERSION" in test_config
        else os.getenv("APP_VERSION", "v1.0.0")
    )

    def api_get(base_url: str, path: str, params: dict | None = None, default=None):
        try:
            resp = requests.get(f"{base_url}{path}", params=params, timeout=5)
            resp.raise_for_status()
            return resp.json(), None
        except requests.RequestException as exc:
            return default, str(exc)

    def api_send(method: str, base_url: str, path: str, payload: dict | None = None):
        try:
            resp = requests.request(
                method,
                f"{base_url}{path}",
                json=payload,
                timeout=10,
            )
            data = resp.json() if resp.content else {}
            if resp.status_code >= 400:
                return None, data.get("error", f"Upstream returned HTTP {resp.status_code}"), resp.status_code
            return data, None, resp.status_code
        except requests.RequestException as exc:
            return None, f"Upstream service unreachable: {exc}", 502

    def check_dependencies() -> dict:
        intel_ready, intel_err = api_get(app.config["INTEL_SERVICE_URL"], "/ready", default={})
        scanner_ready, scanner_err = api_get(app.config["SCANNER_SERVICE_URL"], "/ready", default={})
        intel_ok = bool(intel_ready and intel_ready.get("status") == "ready")
        scanner_ok = bool(scanner_ready and scanner_ready.get("status") == "ready")
        db_ok = intel_ok or scanner_ok
        return {
            "intel": {"ok": intel_ok, "error": intel_err},
            "scanner": {"ok": scanner_ok, "error": scanner_err},
            "database": {"ok": db_ok},
        }

    @app.context_processor
    def inject_globals():
        return {
            "app_version": app.config["APP_VERSION"],
            "service_health": check_dependencies(),
        }

    @app.before_request
    def start_timer():
        g.start_time = time.perf_counter()

    @app.after_request
    def record_metrics(response):
        if request.path != "/metrics" and not request.path.startswith("/static/"):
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
        return jsonify(
            {
                "status": "healthy",
                "service": SERVICE_NAME,
                "version": app.config["APP_VERSION"],
            }
        ), 200

    @app.get("/ready")
    def ready():
        deps = check_dependencies()
        all_ok = deps["intel"]["ok"] and deps["scanner"]["ok"]
        code = 200 if all_ok else 503
        return jsonify(
            {
                "status": "ready" if all_ok else "degraded",
                "service": SERVICE_NAME,
                "version": app.config["APP_VERSION"],
                "dependencies": deps,
            }
        ), code

    @app.get("/metrics")
    def metrics():
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

    @app.get("/")
    def dashboard():
        intel_summary, intel_err = api_get(
            app.config["INTEL_SERVICE_URL"],
            "/api/summary",
            default={
                "total_vulnerabilities": 0,
                "open_vulnerabilities": 0,
                "mitigating_vulnerabilities": 0,
                "patched_vulnerabilities": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "total_assets": 0,
                "posture_score": 0,
            },
        )
        scanner_stats, scanner_err = api_get(
            app.config["SCANNER_SERVICE_URL"],
            "/api/stats",
            default={
                "total_scans": 0,
                "critical_scans": 0,
                "total_incidents": 0,
                "active_incidents": 0,
                "triage_incidents": 0,
            },
        )
        vulns, _ = api_get(app.config["INTEL_SERVICE_URL"], "/api/vulnerabilities", default=[])
        assets, _ = api_get(app.config["INTEL_SERVICE_URL"], "/api/assets", default=[])
        incidents, _ = api_get(app.config["SCANNER_SERVICE_URL"], "/api/incidents", default=[])
        scans, _ = api_get(app.config["SCANNER_SERVICE_URL"], "/api/scans", params={"limit": 5}, default=[])

        priority_vulns = [v for v in vulns if v.get("status") != "PATCHED"][:5]
        active_incidents = [i for i in incidents if i.get("status") != "RESOLVED"][:5]

        return render_template(
            "dashboard.html",
            active_nav="dashboard",
            intel_summary=intel_summary,
            scanner_stats=scanner_stats,
            priority_vulns=priority_vulns,
            assets=assets,
            active_incidents=active_incidents,
            recent_scans=scans,
            upstream_warning=intel_err or scanner_err,
        )

    @app.get("/vulnerabilities")
    def vulnerabilities_page():
        severity = request.args.get("severity", "").strip().upper()
        status = request.args.get("status", "").strip().upper()
        q = request.args.get("q", "").strip()
        params = {}
        if severity:
            params["severity"] = severity
        if status:
            params["status"] = status
        if q:
            params["q"] = q

        vulns, err = api_get(
            app.config["INTEL_SERVICE_URL"],
            "/api/vulnerabilities",
            params=params,
            default=[],
        )
        return render_template(
            "vulnerabilities.html",
            active_nav="vulnerabilities",
            vulnerabilities=vulns,
            filters={"severity": severity, "status": status, "q": q},
            upstream_warning=err,
        )

    @app.post("/vulnerabilities/create")
    def create_vulnerability_action():
        payload = {
            "cve_id": request.form.get("cve_id", ""),
            "title": request.form.get("title", ""),
            "affected_component": request.form.get("affected_component", ""),
            "severity": request.form.get("severity", "HIGH"),
            "cvss_score": request.form.get("cvss_score", "7.5"),
            "attack_vector": request.form.get("attack_vector", "NETWORK"),
            "status": "OPEN",
            "remediation": request.form.get("remediation", ""),
        }
        data, err, _ = api_send("POST", app.config["INTEL_SERVICE_URL"], "/api/vulnerabilities", payload)
        if err:
            flash(f"Failed to register advisory: {err}", "error")
        else:
            flash(f"Advisory {data['cve_id']} logged in Threat Ledger.", "success")
        return redirect(url_for("vulnerabilities_page"))

    @app.post("/vulnerabilities/<int:vuln_id>/status")
    def update_vulnerability_status_action(vuln_id: int):
        new_status = request.form.get("status", "PATCHED")
        data, err, _ = api_send(
            "PATCH",
            app.config["INTEL_SERVICE_URL"],
            f"/api/vulnerabilities/{vuln_id}",
            {"status": new_status},
        )
        if err:
            flash(f"Status update failed: {err}", "error")
        else:
            flash(f"{data['cve_id']} transitioned to {data['status']}.", "success")
        return redirect(url_for("vulnerabilities_page"))

    @app.post("/vulnerabilities/<int:vuln_id>/delete")
    def delete_vulnerability_action(vuln_id: int):
        _, err, _ = api_send("DELETE", app.config["INTEL_SERVICE_URL"], f"/api/vulnerabilities/{vuln_id}")
        if err:
            flash(f"Removal failed: {err}", "error")
        else:
            flash(f"Advisory #{vuln_id} purged from Threat Ledger.", "success")
        return redirect(url_for("vulnerabilities_page"))

    @app.route("/scanner", methods=["GET", "POST"])
    def scanner_page():
        audit_result = None
        ioc_result = None

        if request.method == "POST":
            action = request.form.get("action", "")
            if action == "audit":
                payload = {
                    "target_host": request.form.get("target_host", ""),
                    "software_stack": request.form.get("software_stack", ""),
                    "exposure": request.form.get("exposure", "EXTERNAL"),
                    "deep_scan": request.form.get("deep_scan") == "on",
                }
                data, err, _ = api_send("POST", app.config["SCANNER_SERVICE_URL"], "/api/scans/audit", payload)
                if err:
                    flash(f"Asset audit failed: {err}", "error")
                else:
                    audit_result = data
                    flash(
                        f"Audit completed for {data['target']} — Verdict: {data['verdict']} (Risk {data['risk_score']}/100).",
                        "success",
                    )
            elif action == "ioc":
                payload = {
                    "indicator": request.form.get("indicator", ""),
                    "deep_scan": request.form.get("deep_scan") == "on",
                    "auto_escalate": request.form.get("auto_escalate") == "on",
                }
                data, err, _ = api_send("POST", app.config["SCANNER_SERVICE_URL"], "/api/scans/ioc", payload)
                if err:
                    flash(f"IOC inspection failed: {err}", "error")
                else:
                    ioc_result = data
                    msg = f"IOC Verdict: {data['verdict']} ({data['indicator_type']}, Risk {data['risk_score']}/100)."
                    if data.get("escalated_incident"):
                        msg += f" Escalated as {data['escalated_incident']['incident_code']}."
                    flash(msg, "success")

        assets, assets_err = api_get(app.config["INTEL_SERVICE_URL"], "/api/assets", default=[])
        scans, scans_err = api_get(
            app.config["SCANNER_SERVICE_URL"], "/api/scans", params={"limit": 15}, default=[]
        )
        prefill_host = request.args.get("host", "")
        prefill_stack = request.args.get("stack", "")
        prefill_exposure = request.args.get("exposure", "EXTERNAL")

        return render_template(
            "scanner.html",
            active_nav="scanner",
            assets=assets,
            scans=scans,
            audit_result=audit_result,
            ioc_result=ioc_result,
            prefill={"host": prefill_host, "stack": prefill_stack, "exposure": prefill_exposure},
            upstream_warning=assets_err or scans_err,
        )

    @app.get("/incidents")
    def incidents_page():
        status_filter = request.args.get("status", "").strip().upper()
        params = {"status": status_filter} if status_filter else None
        incidents, err = api_get(
            app.config["SCANNER_SERVICE_URL"], "/api/incidents", params=params, default=[]
        )
        return render_template(
            "incidents.html",
            active_nav="incidents",
            incidents=incidents,
            status_filter=status_filter,
            upstream_warning=err,
        )

    @app.post("/incidents/create")
    def create_incident_action():
        payload = {
            "title": request.form.get("title", ""),
            "severity": request.form.get("severity", "HIGH"),
            "source_target": request.form.get("source_target", ""),
            "analyst_notes": request.form.get("analyst_notes", ""),
        }
        data, err, _ = api_send("POST", app.config["SCANNER_SERVICE_URL"], "/api/incidents", payload)
        if err:
            flash(f"Incident creation failed: {err}", "error")
        else:
            flash(f"Incident {data['incident_code']} opened in TRIAGE.", "success")
        return redirect(url_for("incidents_page"))

    @app.post("/incidents/<int:incident_id>/status")
    def update_incident_status_action(incident_id: int):
        new_status = request.form.get("status", "CONTAINED")
        data, err, _ = api_send(
            "PATCH",
            app.config["SCANNER_SERVICE_URL"],
            f"/api/incidents/{incident_id}",
            {"status": new_status},
        )
        if err:
            flash(f"Incident update failed: {err}", "error")
        else:
            flash(f"{data['incident_code']} marked {data['status']}.", "success")
        return redirect(url_for("incidents_page"))

    # JSON Gateway Endpoints (used by Locust load tests & external API consumers)
    @app.get("/api/overview")
    def api_overview():
        summary, err1 = api_get(app.config["INTEL_SERVICE_URL"], "/api/summary", default={})
        stats, err2 = api_get(app.config["SCANNER_SERVICE_URL"], "/api/stats", default={})
        if err1 or err2:
            return jsonify({"error": err1 or err2, "intel": summary, "scanner": stats}), 502
        return jsonify(
            {
                "version": app.config["APP_VERSION"],
                "intel": summary,
                "scanner": stats,
            }
        ), 200

    @app.post("/api/audit")
    def api_audit_proxy():
        payload = request.get_json(silent=True) or {}
        data, err, code = api_send("POST", app.config["SCANNER_SERVICE_URL"], "/api/scans/audit", payload)
        if err:
            return jsonify({"error": err}), code
        return jsonify(data), code

    @app.post("/api/ioc")
    def api_ioc_proxy():
        payload = request.get_json(silent=True) or {}
        data, err, code = api_send("POST", app.config["SCANNER_SERVICE_URL"], "/api/scans/ioc", payload)
        if err:
            return jsonify({"error": err}), code
        return jsonify(data), code

    return app


app = create_app() if os.getenv("SKIP_AUTO_INIT", "0") != "1" else None

if __name__ == "__main__":
    application = create_app()
    application.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
