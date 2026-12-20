# WARDEN // Cyber Operations Desk — DevOps CI/CD, Kubernetes & Monitoring Suite

**Course:** CSC418 – DevOps for Cloud Computing (COMSATS University, Islamabad)  
**Architecture:** 3 Interdependent Python Microservices + PostgreSQL 16 + Jenkins 8-Stage CI/CD + Minikube (PV/PVC, HPA, Rolling Updates) + Prometheus/Grafana + Selenium WebDriver + Locust

---

## Architecture Overview

| Component | Port | Responsibility | Dependencies |
|---|---:|---|---|
| **`web-portal`** | `5000` (K8s NodePort `30080`) | WARDEN SecOps Command UI (Navy `#0B1D39`, Sand White `#F5EFE6`, Tangerine `#F26419`) & API Gateway | `intel-service`, `scanner-service` |
| **`intel-service`** | `5001` (`ClusterIP`) | Threat Intelligence CVE Ledger & Monitored Asset Registry | `PostgreSQL 16` |
| **`scanner-service`** | `5002` (`ClusterIP`) | Cross-Service Asset Vulnerability Auditor (PBKDF2-SHA256 attestation), OWASP/IOC Payload Inspector & Incident Desk | `intel-service`, `PostgreSQL 16` |
| **`postgres`** | `5432` (`ClusterIP`) | Persistent relational storage via explicit Kubernetes `PersistentVolume` + `PersistentVolumeClaim` | HostPath PV (`1Gi`) |

All three microservices expose `/health`, `/ready`, and Prometheus `/metrics` (`warden_http_requests_total`, `warden_http_request_duration_seconds`, `warden_open_vulnerabilities_total`, `warden_scans_executed_total`, `warden_active_incidents_total`).

---

## 1. Run Locally on Fedora

```bash
# Start full WARDEN stack cleanly
docker compose up --build -d

# Open WARDEN Cyber Operations Desk in browser:
# http://localhost:5000
```

Stop and clean up safely (without affecting Minikube or any unrelated containers):
```bash
./scripts/cleanup-local.sh
```

---

## 2. Run Automated Tests Locally

### Unit Tests (Stages 2 & 3 — runs inside Docker build agent)
```bash
for svc in intel-service scanner-service web-portal; do
  docker run --rm -v "$(pwd):/app" -w /app python:3.11-slim bash -c \
    "pip install -q -r services/${svc}/requirements.txt && pytest -v services/${svc}/tests"
done
```

### Selenium WebDriver Functional Tests (Stage 5 — with automatic screenshot on failure)
```bash
docker compose -p warden-staging -f docker-compose.test.yml up -d
docker run --rm --network warden-staging_default \
  -v "$(pwd):/workspace" -w /workspace \
  -e APP_BASE_URL="http://web-portal:5000" \
  -e SELENIUM_REMOTE_URL="http://selenium:4444/wd/hub" \
  -e SCREENSHOT_DIR="/workspace/screenshots" \
  python:3.11-slim bash -c \
  "pip install -q -r tests/functional/requirements.txt && pytest -v tests/functional/test_e2e_workflows.py --junitxml=reports/functional-tests.xml"
docker compose -p warden-staging -f docker-compose.test.yml down -v
```

---

## 3. Deploy Full CI/CD Pipeline on AWS EC2 (Recommended for Full Marks)

1. **Launch EC2 Instance:**
   - **OS:** Ubuntu 22.04 or 24.04 LTS
   - **Instance Type:** `t3.large` (2 vCPU, 8 GB RAM) — do NOT use `t2.micro` (1 GB RAM cannot run Minikube + Jenkins + Monitoring)
   - **Storage:** 30 GB `gp3`
   - **Security Group Inbound Ports:** `22` (SSH), `8080` (Jenkins + GitHub Webhook), `30080` (WARDEN), `30090` (Prometheus), `30300` (Grafana)
2. **Push this project to GitHub** and create a **DockerHub** account.
3. **SSH into EC2 and run the bootstrap script:**
   ```bash
   git clone <YOUR_GITHUB_REPO_URL>
   cd <YOUR_REPO_DIR>
   chmod +x scripts/*.sh
   ./scripts/ec2-bootstrap.sh
   ```
4. **Configure Jenkins (`http://<EC2-IP>:8080`):**
   - Install plugins: `Git`, `Pipeline`, `Docker Pipeline`, `JUnit`, `Credentials Binding`.
   - Add DockerHub username + password/token under *Manage Jenkins → Credentials* with ID **`dockerhub-creds`**.
   - Create a **Pipeline** job → *Pipeline script from SCM* → point to your GitHub repo (`Jenkinsfile`) → check **GitHub hook trigger for GITScm polling**.
5. **Configure GitHub Webhook:**
   - Repo → *Settings → Webhooks → Add webhook*
   - Payload URL: `http://<EC2-IP>:8080/github-webhook/`
   - Content type: `application/json`, Event: `Just the push event`.
6. **Run Pipeline with Parameters:**
   - Set `DOCKERHUB_USER` to your DockerHub username.
   - Set `CLEANUP_DELAY_SECONDS` (e.g., `1800` while running Locust experiments & capturing Grafana screenshots, or `120` to demonstrate automated Stage 8 cleanup).
7. **Expose Minikube services on EC2 Public IP (for browser access):**
   ```bash
   kubectl port-forward --address 0.0.0.0 svc/web-portal -n warden-secops 30080:5000 &
   kubectl port-forward --address 0.0.0.0 svc/prometheus -n monitoring 30090:9090 &
   kubectl port-forward --address 0.0.0.0 svc/grafana -n monitoring 30300:3000 &
   ```
   - **WARDEN App:** `http://<EC2-IP>:30080`
   - **Prometheus:** `http://<EC2-IP>:30090`
   - **Grafana:** `http://<EC2-IP>:30300` (`admin` / `warden123` — pre-loaded with **WARDEN SecOps — Kubernetes & Application Telemetry** dashboard!)

---

## 4. Running Experiments for the Report (Stages 6b, 6c, 6d & 7c)

### Experiment A: Before vs. After HPA Load Testing (Locust)
```bash
source ~/locust-venv/bin/activate

# 1. Baseline (Normal load: 10 users)
locust -f loadtest/locustfile.py --host http://127.0.0.1:30080 -u 10 -r 2 -t 2m --headless --csv=reports/load_normal

# 2. High load WITHOUT HPA (fixed 1 replica)
kubectl delete hpa scanner-service-hpa -n warden-secops --ignore-not-found
kubectl scale deployment/scanner-service -n warden-secops --replicas=1
locust -f loadtest/locustfile.py --host http://127.0.0.1:30080 -u 60 -r 10 -t 3m --headless --csv=reports/load_high_no_hpa

# 3. High load WITH HPA (scales 1 -> 5 replicas automatically!)
kubectl apply -f k8s/07-hpa.yaml
locust -f loadtest/locustfile.py --host http://127.0.0.1:30080 -u 60 -r 10 -t 3m --headless --csv=reports/load_high_with_hpa
```

### Experiment B: Fault Tolerance & Pod Recovery (Stage 6c)
```bash
APP_URL=http://127.0.0.1:30080 ./scripts/verify-experiments.sh fault-tolerance
```

### Experiment C: Zero-Downtime Rolling Update (Stage 6d)
```bash
APP_URL=http://127.0.0.1:30080 ./scripts/verify-experiments.sh rolling-update v2.0.0
```
