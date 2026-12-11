#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

read_target_server_image() {
    awk -F'=' '
        /^\[package\.metadata\.hubuum\]$/ {
            in_metadata = 1
            next
        }
        /^\[/ {
            if (in_metadata) {
                exit
            }
        }
        in_metadata {
            key = $1
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
            if (key == "server-image") {
                value = substr($0, index($0, "=") + 1)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
                gsub(/^"/, "", value)
                gsub(/"$/, "", value)
                print value
                exit
            }
        }
    ' Cargo.toml
}

read_postgres_image() {
    awk '$1 == "FROM" { print $2; exit }' \
        tests/container_integration/fixtures/postgres/Dockerfile
}

DB_USER="${HUBUUM_INTEGRATION_DB_USER:-hubuum}"
DB_PASSWORD="${HUBUUM_INTEGRATION_DB_PASSWORD:-hubuum_password}"
DB_NAME="${HUBUUM_INTEGRATION_DB_NAME:-hubuum}"
DB_IMAGE="${HUBUUM_INTEGRATION_DB_IMAGE:-$(read_postgres_image)}"
SERVER_IMAGE="${HUBUUM_INTEGRATION_SERVER_IMAGE:-$(read_target_server_image)}"
LDAP_IMAGE="${HUBUUM_INTEGRATION_LDAP_IMAGE:-ghcr.io/rroemhild/docker-test-openldap@sha256:3470e15c60119a1c0392cc162cdce71edfb42b55affdc69da574012f956317cd}"
AUTH_CONFIG="${HUBUUM_INTEGRATION_AUTH_CONFIG:-tests/container_integration/fixtures/auth-providers.toml}"
LDAP_CERTIFICATE_SCRIPT="tests/container_integration/fixtures/generate-ldap-certificates.sh"
CLIENT_ALLOWLIST="${HUBUUM_CLIENT_ALLOWLIST:-*}"
STACK_TIMEOUT_SECS="${HUBUUM_INTEGRATION_STACK_TIMEOUT_SECS:-300}"
KEEP_CONTAINERS="${HUBUUM_INTEGRATION_KEEP_CONTAINERS:-0}"
CONTAINER_RUNTIME="${HUBUUM_INTEGRATION_CONTAINER_RUNTIME:-}"

if [[ -z "${SERVER_IMAGE}" ]]; then
    echo "Cargo.toml is missing [package.metadata.hubuum].server-image" >&2
    exit 1
fi

if [[ -z "${DB_IMAGE}" ]]; then
    echo "PostgreSQL fixture Dockerfile is missing its FROM image" >&2
    exit 1
fi

DEFAULT_SEED_SQL="tests/container_integration/seed/init.sql"
SEED_SQL="${HUBUUM_INTEGRATION_SEED_SQL:-${DEFAULT_SEED_SQL}}"
SEED_MODE="auto"

TEST_ARGS=()
RUN_E2E_CLIENT="0"
E2E_ONLY="0"

usage() {
    cat <<'USAGE'
Usage: scripts/run-integration-tests.sh [options] [-- <test-binary-args...>]

Options:
  --seed <path>      Apply SQL seed file after server startup (fails if file is missing).
  --skip-seed        Do not apply any SQL seed.
  --with-e2e-client  Run e2e_client integration tests in addition to library integration tests.
  --e2e-only         Run only e2e_client integration tests.
  --keep             Keep containers and network after run.
  -h, --help         Show this help text.

Examples:
  scripts/run-integration-tests.sh
  scripts/run-integration-tests.sh --seed tests/container_integration/seed/init.sql
  scripts/run-integration-tests.sh -- --test-threads=1
USAGE
}

while (($# > 0)); do
    case "$1" in
    --seed)
        if (($# < 2)); then
            echo "missing argument for --seed" >&2
            exit 1
        fi
        SEED_SQL="$2"
        SEED_MODE="on"
        shift 2
        ;;
    --skip-seed)
        SEED_MODE="off"
        shift
        ;;
    --with-e2e-client)
        RUN_E2E_CLIENT="1"
        shift
        ;;
    --e2e-only)
        E2E_ONLY="1"
        RUN_E2E_CLIENT="1"
        shift
        ;;
    --keep)
        KEEP_CONTAINERS="1"
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    --)
        shift
        TEST_ARGS+=("$@")
        break
        ;;
    *)
        TEST_ARGS+=("$1")
        shift
        ;;
    esac
done

detect_container_runtime() {
    if [[ -n "${CONTAINER_RUNTIME}" ]]; then
        if ! command -v "${CONTAINER_RUNTIME}" >/dev/null 2>&1; then
            echo "Configured container runtime not found: ${CONTAINER_RUNTIME}" >&2
            exit 1
        fi
        return
    fi

    if command -v docker >/dev/null 2>&1; then
        CONTAINER_RUNTIME="docker"
    elif command -v podman >/dev/null 2>&1; then
        CONTAINER_RUNTIME="podman"
    else
        echo "Neither docker nor podman was found. Set HUBUUM_INTEGRATION_CONTAINER_RUNTIME." >&2
        exit 1
    fi
}

container() {
    "${CONTAINER_RUNTIME}" "$@"
}

detect_container_runtime

suffix="$(date +%s)-$$-${RANDOM}"
NETWORK_NAME="hubuum-it-net-${suffix}"
DB_CONTAINER="hubuum-it-db-${suffix}"
SERVER_CONTAINER="hubuum-it-server-${suffix}"
RESTORE_EXECUTOR_CONTAINER="hubuum-it-restore-executor-${suffix}"
LDAP_CONTAINER="hubuum-it-ldap-${suffix}"
LDAP_CERT_VOLUME="hubuum-it-ldap-certs-${suffix}"

is_true() {
    case "$1" in
    1 | true | TRUE | True | yes | YES | Yes | on | ON | On) return 0 ;;
    *) return 1 ;;
    esac
}

print_db_diagnostics() {
    echo "DB diagnostics for ${DB_CONTAINER}:"
    container inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${DB_CONTAINER}" || true
    container logs --tail 120 "${DB_CONTAINER}" || true
}

print_server_diagnostics() {
    echo "Server diagnostics for ${SERVER_CONTAINER}:"
    container inspect -f '{{.State.Status}}' "${SERVER_CONTAINER}" || true
    container logs --tail 120 "${SERVER_CONTAINER}" || true
}

cleanup() {
    if [[ -n "${QUERY_USAGE_PROBE_FILE:-}" ]]; then
        rm -f -- "${QUERY_USAGE_PROBE_FILE}"
    fi
    if [[ -n "${RESTORE_PROBE_FILE:-}" ]]; then
        rm -f -- "${RESTORE_PROBE_FILE}"
    fi
    if is_true "${KEEP_CONTAINERS}"; then
        echo "Keeping integration containers/network:"
        echo "  server=${SERVER_CONTAINER}"
        echo "  restore_executor=${RESTORE_EXECUTOR_CONTAINER}"
        echo "  db=${DB_CONTAINER}"
        echo "  ldap=${LDAP_CONTAINER}"
        echo "  ldap_certs=${LDAP_CERT_VOLUME}"
        echo "  network=${NETWORK_NAME}"
        return
    fi

    container rm -f "${RESTORE_EXECUTOR_CONTAINER}" "${SERVER_CONTAINER}" "${DB_CONTAINER}" "${LDAP_CONTAINER}" >/dev/null 2>&1 || true
    container volume rm "${LDAP_CERT_VOLUME}" >/dev/null 2>&1 || true
    container network rm "${NETWORK_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

wait_for_db() {
    local deadline=$((SECONDS + STACK_TIMEOUT_SECS))
    while ((SECONDS < deadline)); do
        local status
        local health
        status="$(container inspect -f '{{.State.Status}}' "${DB_CONTAINER}" 2>/dev/null || true)"
        health="$(container inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${DB_CONTAINER}" 2>/dev/null || true)"

        if container exec "${DB_CONTAINER}" pg_isready -h 127.0.0.1 -U "${DB_USER}" -d "${DB_NAME}" >/dev/null 2>&1; then
            return 0
        fi

        if [[ "${status}" == "exited" || "${health}" == "unhealthy" ]]; then
            print_db_diagnostics
            return 1
        fi
        sleep 1
    done

    echo "Timed out waiting for DB container health after ${STACK_TIMEOUT_SECS}s."
    print_db_diagnostics
    return 1
}

wait_for_ldap() {
    local deadline=$((SECONDS + STACK_TIMEOUT_SECS))
    while ((SECONDS < deadline)); do
        local status
        status="$(container inspect -f '{{.State.Status}}' "${LDAP_CONTAINER}" 2>/dev/null || true)"

        if container exec "${LDAP_CONTAINER}" \
            ldapsearch -x -H ldap://127.0.0.1:10389 \
            -D 'cn=admin,dc=planetexpress,dc=com' \
            -w GoodNewsEveryone \
            -b 'ou=people,dc=planetexpress,dc=com' \
            -s base '(objectClass=organizationalUnit)' dn >/dev/null 2>&1; then
            return 0
        fi

        if [[ "${status}" == "exited" ]]; then
            container logs --tail 120 "${LDAP_CONTAINER}" || true
            return 1
        fi
        sleep 1
    done

    echo "Timed out waiting for LDAP container health after ${STACK_TIMEOUT_SECS}s." >&2
    container logs --tail 120 "${LDAP_CONTAINER}" || true
    return 1
}

initialize_ldap_certificates() {
    container run --rm \
        --entrypoint sh \
        --mount "type=volume,source=${LDAP_CERT_VOLUME},target=/certs" \
        --mount "type=bind,source=${LDAP_CERTIFICATE_SCRIPT},target=/generate-ldap-certificates.sh,readonly" \
        "${LDAP_IMAGE}" /generate-ldap-certificates.sh
}

extract_admin_password() {
    container logs "${SERVER_CONTAINER}" 2>&1 \
        | grep '"message":"Created admin user"' \
        | sed -n 's/.*"password":"\([^"]*\)".*/\1/p' \
        | tail -n 1
}

extract_admin_password_from_text() {
    sed -n -E \
        -e 's/.*"password":"([^\"]+)".*/\1/p' \
        -e 's/.*"password"[[:space:]]*:[[:space:]]*"([^\"]+)".*/\1/p' \
        -e 's/.*[Pp]assword for user [^[:space:]]+ reset to:[[:space:]]*([^[:space:]]+).*/\1/p' \
        -e 's/.*[Pp]assword:[[:space:]]*([^[:space:]]+).*/\1/p' \
        | sed -E 's/^"(.*)"$/\1/' \
        | tail -n 1
}

reset_admin_password() {
    local deadline=$((SECONDS + STACK_TIMEOUT_SECS))

    while ((SECONDS < deadline)); do
        local output
        local password
        output="$(container exec "${SERVER_CONTAINER}" hubuum-admin --reset-password admin 2>&1 || true)"
        password="$(printf '%s\n' "${output}" | extract_admin_password_from_text || true)"

        if [[ -n "${password}" ]]; then
            printf '%s' "${password}"
            return 0
        fi

        sleep 1
    done

    echo "Timed out resetting admin password via hubuum-admin after ${STACK_TIMEOUT_SECS}s." >&2
    print_server_diagnostics
    return 1
}

resolve_admin_password() {
    local password
    password="$(extract_admin_password || true)"
    if [[ -n "${password}" ]]; then
        printf '%s' "${password}"
        return 0
    fi

    echo "Admin password not present in logs; resetting admin password via hubuum-admin." >&2
    reset_admin_password
}

wait_for_server_readiness() {
    local base_url="$1"
    local deadline=$((SECONDS + STACK_TIMEOUT_SECS))

    while ((SECONDS < deadline)); do
        local status
        status="$(curl -sS -o /dev/null -w '%{http_code}' \
            -X POST "${base_url}/api/v0/auth/login" \
            -H 'content-type: application/json' \
            -d '{"name":"__readiness__","username":"__readiness__","password":"__readiness__"}' || true)"

        if [[ "${status}" =~ ^[0-9]{3}$ ]] && [[ "${status}" != "000" ]]; then
            local category="${status:0:1}"
            if [[ "${category}" == "2" || "${category}" == "4" ]]; then
                return 0
            fi
        fi
        sleep 1
    done

    echo "Timed out waiting for server readiness after ${STACK_TIMEOUT_SECS}s." >&2
    print_server_diagnostics
    return 1
}

apply_seed_if_requested() {
    if [[ "${SEED_MODE}" == "off" ]]; then
        echo "Skipping SQL seed (explicitly disabled)."
        return 0
    fi

    if [[ ! -f "${SEED_SQL}" ]]; then
        if [[ "${SEED_MODE}" == "on" ]]; then
            echo "Seed file not found: ${SEED_SQL}" >&2
            return 1
        fi
        echo "Seed file not found, skipping: ${SEED_SQL}"
        return 0
    fi

    echo "Applying SQL seed: ${SEED_SQL}"
    container exec -i "${DB_CONTAINER}" \
        psql -v ON_ERROR_STOP=1 -U "${DB_USER}" -d "${DB_NAME}" \
        <"${SEED_SQL}"
}

echo "Using container runtime: ${CONTAINER_RUNTIME}"
echo "Refreshing PostgreSQL image: ${DB_IMAGE}"
container pull "${DB_IMAGE}"
echo "Refreshing Hubuum server image: ${SERVER_IMAGE}"
container pull "${SERVER_IMAGE}"
echo "Refreshing LDAP fixture image: ${LDAP_IMAGE}"
container pull "${LDAP_IMAGE}"

echo "Creating integration container network: ${NETWORK_NAME}"
container network create "${NETWORK_NAME}" >/dev/null

if [[ ! -f "${AUTH_CONFIG}" ]]; then
    echo "Auth provider config not found: ${AUTH_CONFIG}" >&2
    exit 1
fi
AUTH_CONFIG="$(cd -- "$(dirname -- "${AUTH_CONFIG}")" && pwd)/$(basename -- "${AUTH_CONFIG}")"
LDAP_CERTIFICATE_SCRIPT="$(cd -- "$(dirname -- "${LDAP_CERTIFICATE_SCRIPT}")" && pwd)/$(basename -- "${LDAP_CERTIFICATE_SCRIPT}")"

echo "Creating LDAP certificate volume: ${LDAP_CERT_VOLUME}"
container volume create "${LDAP_CERT_VOLUME}" >/dev/null
initialize_ldap_certificates

echo "Starting LDAP provider: ${LDAP_CONTAINER} (${LDAP_IMAGE})"
container run -d \
    --name "${LDAP_CONTAINER}" \
    --network "${NETWORK_NAME}" \
    --network-alias planetexpress.com \
    --mount "type=volume,source=${LDAP_CERT_VOLUME},target=/etc/ldap/ssl" \
    "${LDAP_IMAGE}" >/dev/null

wait_for_ldap

echo "Starting DB container: ${DB_CONTAINER} (${DB_IMAGE})"
container run -d \
    --name "${DB_CONTAINER}" \
    --network "${NETWORK_NAME}" \
    --health-cmd "pg_isready -U ${DB_USER} -d ${DB_NAME}" \
    --health-interval 1s \
    --health-timeout 5s \
    --health-retries 30 \
    -e "POSTGRES_USER=${DB_USER}" \
    -e "POSTGRES_PASSWORD=${DB_PASSWORD}" \
    -e "POSTGRES_DB=${DB_NAME}" \
    "${DB_IMAGE}" >/dev/null

wait_for_db

DATABASE_URL="postgres://${DB_USER}:${DB_PASSWORD}@${DB_CONTAINER}/${DB_NAME}"
HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE="base64:$(openssl rand -base64 32)"
export HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE

echo "Applying Hubuum schema migrations with the target server image"
container run --rm \
    --network "${NETWORK_NAME}" \
    -e "HUBUUM_DATABASE_URL=${DATABASE_URL}" \
    --entrypoint hubuum-admin \
    "${SERVER_IMAGE}" --migrate

echo "Starting server container: ${SERVER_CONTAINER} (${SERVER_IMAGE})"
container run -d \
    --name "${SERVER_CONTAINER}" \
    --network "${NETWORK_NAME}" \
    -p "127.0.0.1::8080" \
    -e "HUBUUM_BIND_IP=0.0.0.0" \
    -e "HUBUUM_BIND_PORT=8080" \
    -e "HUBUUM_CLIENT_ALLOWLIST=${CLIENT_ALLOWLIST}" \
    -e "HUBUUM_LOG_LEVEL=debug" \
    -e "HUBUUM_SESSION_ACCESS_SECONDS=30" \
    -e "HUBUUM_QUERY_OBSERVATIONS_ENABLED=true" \
    -e "HUBUUM_QUERY_OBSERVATIONS_SAMPLE_EVERY=1" \
    -e "HUBUUM_AUTH_CONFIG_PATH=/etc/hubuum/auth-providers.toml" \
    -e "HUBUUM_AUTH_RUNTIME_ALLOW_PRIVATE_TARGETS=true" \
    -e "HUBUUM_RUNTIME_SETTINGS_ENCRYPTION_KEY_REF=fixture" \
    -e HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE \
    -e "HUBUUM_DATABASE_URL=${DATABASE_URL}" \
    -e "DATABASE_URL=${DATABASE_URL}" \
    -e "SSL_CERT_FILE=/etc/hubuum/ldap-certs/ca.crt" \
    --mount "type=bind,source=${AUTH_CONFIG},target=/etc/hubuum/auth-providers.toml,readonly" \
    --mount "type=volume,source=${LDAP_CERT_VOLUME},target=/etc/hubuum/ldap-certs,readonly" \
    "${SERVER_IMAGE}" >/dev/null

if ! MAPPED_PORT="$(container port "${SERVER_CONTAINER}" 8080/tcp | awk -F: 'END {print $NF}')" || [[ -z "${MAPPED_PORT}" ]]; then
    echo "Failed to resolve mapped server port." >&2
    print_server_diagnostics
    exit 1
fi
BASE_URL="http://127.0.0.1:${MAPPED_PORT}"

wait_for_server_readiness "${BASE_URL}"
ADMIN_PASSWORD="$(resolve_admin_password)"
apply_seed_if_requested

echo "Starting restore executor: ${RESTORE_EXECUTOR_CONTAINER}"
container run -d \
    --name "${RESTORE_EXECUTOR_CONTAINER}" \
    --network "${NETWORK_NAME}" \
    -e "HUBUUM_DATABASE_URL=${DATABASE_URL}" \
    -e "HUBUUM_RUNTIME_SETTINGS_ENCRYPTION_KEY_REF=fixture" \
    -e HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE \
    --entrypoint hubuum-admin \
    "${SERVER_IMAGE}" --restore-executor >/dev/null

export HUBUUM_INTEGRATION_BASE_URL="${BASE_URL}"
export HUBUUM_INTEGRATION_ADMIN_PASSWORD="${ADMIN_PASSWORD}"
export HUBUUM_INTEGRATION_LDAP_CONTAINER="${LDAP_CONTAINER}"

echo "Running integration tests against external stack: ${BASE_URL}"

if [[ "${E2E_ONLY}" != "1" ]]; then
    CMD=(
        cargo test
        --locked
        --no-default-features
        --features "async,blocking,integration-tests"
        --test container_integration
        --
        --ignored
        --nocapture
    )
    if ((${#TEST_ARGS[@]} > 0)); then
        CMD+=("${TEST_ARGS[@]}")
    fi

    "${CMD[@]}"
fi

if [[ "${RUN_E2E_CLIENT}" == "1" ]]; then
    E2E_CMD=(
        cargo test
        --locked
        -p e2e_client
        --features integration-tests,session-tests
        --
        --ignored
        --nocapture
    )
    if ((${#TEST_ARGS[@]} > 0)); then
        E2E_CMD+=("${TEST_ARGS[@]}")
    fi

    "${E2E_CMD[@]}"

    # Exercise native preparation and cleanup outside the API using the same
    # pinned image. Each phase observes the result through the public client API.
    QUERY_USAGE_PROBE_FILE="$(mktemp)"
    export HUBUUM_INTEGRATION_QUERY_USAGE_PROBE_FILE="${QUERY_USAGE_PROBE_FILE}"
    for query_usage_phase in prepare inspect_and_withdraw inspect_cleanup; do
        cargo test --locked -p e2e_client --features query-usage-native-tests \
            --test query_usage_native -- --ignored --exact "${query_usage_phase}" --test-threads=1
        if [[ "${query_usage_phase}" != "inspect_cleanup" ]]; then
            container run --rm --network "${NETWORK_NAME}" \
                -e "HUBUUM_DATABASE_URL=${DATABASE_URL}" --entrypoint hubuum-admin \
                "${SERVER_IMAGE}" --reconcile-query-usage
        fi
    done

    # These tests replace the entire database. Run them only after all ordinary
    # suites finish, and only against the disposable stack created above.
    export HUBUUM_INTEGRATION_DISPOSABLE_BASE_URL="${BASE_URL}"
    RESTORE_PROBE_FILE="$(mktemp)"
    export HUBUUM_INTEGRATION_RESTORE_PROBE_FILE="${RESTORE_PROBE_FILE}"
    for restore_case in \
        blocking_restore_confirmation::with_history \
        blocking_restore_confirmation::without_history \
        async_restore_confirmation::with_history \
        async_restore_confirmation::without_history; do
        # Earlier suites and each restore/recovery pair stage restores as the
        # same administrator. Allow the server's admission window to expire.
        echo "Waiting for restore admission window before ${restore_case}"
        sleep 61
        # Validated stages from earlier checks occupy durable capacity. The
        # wrapper owns this disposable database and no restore is in flight.
        container exec "${DB_CONTAINER}" \
            psql -v ON_ERROR_STOP=1 -U "${DB_USER}" -d "${DB_NAME}" \
            -c "DELETE FROM restore_jobs WHERE status = 'validated'"
        ADMIN_PASSWORD="$(reset_admin_password)"
        export HUBUUM_INTEGRATION_ADMIN_PASSWORD="${ADMIN_PASSWORD}"
        cargo test --locked -p e2e_client \
            --features integration-tests,restore-tests --test restore \
            -- --ignored --exact "${restore_case}" --test-threads=1
        # Formats 6 and 7 deliberately exclude password hashes and bearer tokens.
        ADMIN_PASSWORD="$(reset_admin_password)"
        export HUBUUM_INTEGRATION_ADMIN_PASSWORD="${ADMIN_PASSWORD}"
        cargo test --locked -p e2e_client \
            --features integration-tests,restore-tests --test restore \
            -- --ignored --exact restore_recovery --test-threads=1
    done
fi
