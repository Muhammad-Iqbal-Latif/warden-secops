#!/usr/bin/env bash
# Safely stops and removes ONLY WARDEN SecOps containers/volumes (never touches Minikube or other apps)
set -euo pipefail

docker compose -p warden-staging -f docker-compose.test.yml down -v --remove-orphans 2>/dev/null || true
docker compose -p warden-secops -f docker-compose.yml down -v --remove-orphans 2>/dev/null || true

EXTRA=$(docker ps -aq --filter "label=com.warden.project=warden-secops")
if [ -n "${EXTRA}" ]; then
  docker rm -f ${EXTRA}
fi

echo "WARDEN local containers and volumes cleaned safely."
