#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/tools/e2e-compose.yml"

KEEP_CONTAINERS=false
ONLY_PROFILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep)
      KEEP_CONTAINERS=true
      shift
      ;;
    --profile)
      if [[ $# -lt 2 ]]; then
        echo "--profile requires a value (redis-std, redis-ha, redis-cluster, memcached, ldap, authelia, mailpit)" >&2
        exit 2
      fi
      ONLY_PROFILE="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1 (supported: --keep, --profile <name>)" >&2
      exit 2
      ;;
  esac
done

if [[ "$KEEP_CONTAINERS" == "true" && -z "$ONLY_PROFILE" ]]; then
  echo "[container_e2e] ERROR: --keep requires --profile <name> so only one service profile remains running." >&2
  exit 2
fi

COMPOSE_PROJECT_NAME="ots-e2e-$$-$(date +%s)"
OTS_E2E_DIR="/tmp/${COMPOSE_PROJECT_NAME}"
export COMPOSE_PROJECT_NAME

e2e_cleanup() {
  local rc=$?
  if [[ "$KEEP_CONTAINERS" == "true" ]]; then
    echo "[container_e2e] --keep enabled: retaining project ${COMPOSE_PROJECT_NAME} and ${OTS_E2E_DIR}" >&2
    return "$rc"
  fi
  if [[ -f "${OTS_E2E_DIR}/.env.e2e" ]]; then
    docker compose --profile '*' --env-file "${OTS_E2E_DIR}/.env.e2e" -f "${COMPOSE_FILE}" -p "${COMPOSE_PROJECT_NAME}" \
      down -v --remove-orphans > /dev/null 2>&1 || true
  else
    docker compose --profile '*' -f "${COMPOSE_FILE}" -p "${COMPOSE_PROJECT_NAME}" \
      down -v --remove-orphans > /dev/null 2>&1 || true
  fi
  rm -rf "${OTS_E2E_DIR}"

  local leftover_containers
  leftover_containers="$(docker ps -aq --filter "name=${COMPOSE_PROJECT_NAME}" 2> /dev/null || true)"
  if [[ -n "$leftover_containers" ]]; then
    echo "[container_e2e] ERROR: leftover containers detected for ${COMPOSE_PROJECT_NAME}: ${leftover_containers}" >&2
    return 1
  fi
  return "$rc"
}

e2e_prep() {
  docker info > /dev/null 2>&1 || {
    echo "[container_e2e] ERROR: Docker daemon is not reachable in this environment." >&2
    exit 1
  }
  docker compose version > /dev/null 2>&1 || {
    echo "[container_e2e] ERROR: docker compose v2+ is required." >&2
    exit 1
  }

  mkdir -p "${OTS_E2E_DIR}"
  chmod 0755 "${OTS_E2E_DIR}"

  echo "[container_e2e] Generating ephemeral TLS/CA, SecretProtector keys, and service configs in ${OTS_E2E_DIR}..."
  (cd "${REPO_ROOT}" && go run ./tools/e2eprep generate --dir "${OTS_E2E_DIR}")
  if [[ -f "${OTS_E2E_DIR}/docker-config/config.json" ]]; then
    export DOCKER_CONFIG="${OTS_E2E_DIR}/docker-config"
  fi
}

run_profile() {
  local profile="$1"
  local test_regex="$2"

  echo "[container_e2e] Starting service profile '${profile}' (${COMPOSE_PROJECT_NAME})..."
  docker compose --profile "${profile}" --env-file "${OTS_E2E_DIR}/.env.e2e" -f "${COMPOSE_FILE}" -p "${COMPOSE_PROJECT_NAME}" up -d

  echo "[container_e2e] Waiting for protocol readiness for profile '${profile}'..."
  local exports
  if ! exports="$(cd "${REPO_ROOT}" && go run ./tools/e2eprep wait \
    --dir "${OTS_E2E_DIR}" \
    --compose-file "${COMPOSE_FILE}" \
    --project "${COMPOSE_PROJECT_NAME}" \
    --profile "${profile}")"; then
    docker compose --profile "${profile}" --env-file "${OTS_E2E_DIR}/.env.e2e" -f "${COMPOSE_FILE}" -p "${COMPOSE_PROJECT_NAME}" logs --tail=80 || true
    return 1
  fi

  echo "[container_e2e] Running container tests matching '^(${test_regex})\$'..."
  if ! (eval "${exports}" && go test -v -count=1 -tags=container_e2e -race -run "^(${test_regex})\$" .); then
    docker compose --profile "${profile}" --env-file "${OTS_E2E_DIR}/.env.e2e" -f "${COMPOSE_FILE}" -p "${COMPOSE_PROJECT_NAME}" logs --tail=80 || true
    return 1
  fi

  if [[ "$KEEP_CONTAINERS" != "true" ]]; then
    echo "[container_e2e] Tearing down profile '${profile}'..."
    docker compose --profile "${profile}" --env-file "${OTS_E2E_DIR}/.env.e2e" -f "${COMPOSE_FILE}" -p "${COMPOSE_PROJECT_NAME}" \
      down -v --remove-orphans > /dev/null 2>&1
  fi
}

trap e2e_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "${REPO_ROOT}"
e2e_prep

declare -a PROFILE_SPECS=(
  "redis-std:TestContainerRedisStandaloneE2E"
  "redis-ha:TestContainerRedisSentinelHAE2E"
  "redis-cluster:TestContainerRedisClusterE2E"
  "memcached:TestContainerDualMemcachedE2E"
  "ldap:TestContainerDualOpenLDAPLDAPSAndStartTLSE2E"
  "authelia:TestContainerAutheliaOIDCAndForwardAuthE2E"
  "mailpit:TestContainerMailpitSTARTTLSE2E"
)

ran_any=false
for spec in "${PROFILE_SPECS[@]}"; do
  prof="${spec%%:*}"
  regex="${spec#*:}"
  if [[ -n "$ONLY_PROFILE" && "$ONLY_PROFILE" != "$prof" ]]; then
    continue
  fi
  ran_any=true
  run_profile "$prof" "$regex"
done

if [[ "$ran_any" != "true" ]]; then
  echo "[container_e2e] ERROR: unknown --profile '${ONLY_PROFILE}'" >&2
  exit 2
fi

if [[ -z "$ONLY_PROFILE" ]]; then
  echo "[container_e2e] Running cmd/ots-cli Linux symlink and CLI regression suite..."
  (cd "${REPO_ROOT}/cmd/ots-cli" && go test -v -count=1 -race .)

  echo "[container_e2e] Running hermetic -tags=e2e -race regression suite..."
  go test -count=1 -tags=e2e -race ./...
fi
