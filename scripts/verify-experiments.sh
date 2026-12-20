#!/usr/bin/env bash
# ==============================================================================
# WARDEN SecOps — Experiment Verification Helpers (Stages 6b, 6c, 6d, 7c)
# ==============================================================================
set -euo pipefail

APP_URL="${APP_URL:-http://$(minikube ip 2>/dev/null || echo localhost):30080}"

case "${1:-help}" in
  fault-tolerance)
    echo ">>> [Stage 6c] Simulating unexpected pod termination while verifying availability..."
    TARGET_POD=$(kubectl get pods -n warden-secops -l app=web-portal -o jsonpath='{.items[0].metadata.name}')
    echo "Deleting pod: ${TARGET_POD}"
    (
      for i in $(seq 1 25); do
        CODE=$(curl -s -o /dev/null -w "%{http_code}" "${APP_URL}/health" || echo "ERR")
        echo "[$(date -u +%H:%M:%S)] GET ${APP_URL}/health -> HTTP ${CODE}"
        sleep 1
      done
    ) &
    POLL_PID=$!
    sleep 3
    kubectl delete pod "${TARGET_POD}" -n warden-secops --grace-period=0 --force || true
    sleep 5
    kubectl get pods -n warden-secops -l app=web-portal
    wait "${POLL_PID}"
    ;;

  rolling-update)
    NEW_VER="${2:-v2.0.0}"
    echo ">>> [Stage 6d] Triggering zero-downtime Rolling Update to ${NEW_VER}..."
    (
      for i in $(seq 1 35); do
        BODY=$(curl -s "${APP_URL}/health" || echo "ERR")
        echo "[$(date -u +%H:%M:%S)] ${BODY}"
        sleep 1
      done
    ) &
    POLL_PID=$!
    sleep 2
    kubectl patch configmap warden-config -n warden-secops \
      --type merge -p "{\"data\":{\"APP_VERSION\":\"${NEW_VER}\"}}"
    kubectl rollout restart deployment/web-portal -n warden-secops
    kubectl rollout status deployment/web-portal -n warden-secops --timeout=180s
    wait "${POLL_PID}"
    ;;

  hpa-watch)
    echo ">>> [Stage 6b] Watching HPA & scanner-service replicas (Ctrl+C to stop)..."
    kubectl get hpa,pods -n warden-secops -w
    ;;

  *)
    echo "Usage: APP_URL=http://<IP>:30080 $0 {fault-tolerance|rolling-update [v2.0.0]|hpa-watch}"
    ;;
esac
