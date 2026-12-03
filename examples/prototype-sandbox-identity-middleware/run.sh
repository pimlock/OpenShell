#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# PROTOTYPE, throwaway. Brings up Postgres, an HTTP data API in front of it,
# the sandbox-identity supervisor middleware and a local Docker-driver gateway
# built from this checkout. Then creates two sandboxes whose requests the
# middleware stamps with signed identity headers, and shows what each one can
# do in Postgres.
#
#   ./run.sh           run the demo, keep the stack up until Ctrl-C
#   ./run.sh --exit    run the demo, then tear everything down
#
# Set SBXID_SKIP_BUILD=1 to reuse binaries and the supervisor image.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
RUN="$DIR/.run" # PROTOTYPE state, wipe me
EXIT_AFTER_DEMO=0
[[ "${1:-}" == "--exit" ]] && EXIT_AFTER_DEMO=1

SUPERVISOR_IMAGE="localhost/openshell-sbx-identity/supervisor:proto"
# Needs curl; the default ubuntu image has none.
SANDBOX_IMAGE="ghcr.io/nvidia/openshell-community/sandboxes/base:latest"
# Must match policy.yaml.
DATA_API_PORT=18491
PG_PORT=55433
MIDDLEWARE_PORT=50061
GATEWAY_PORT=18192
HEALTH_PORT=18193
GATEWAY="http://127.0.0.1:$GATEWAY_PORT"
SANDBOXES=(sbx-mw-a sbx-mw-b)
PIDS=()

# The gateway hands this endpoint to supervisors, which run in containers.
HOST_IP="$(ip route get 1.1.1.1 | awk '{ for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit } }')"

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
cli() { env -u OPENSHELL_SANDBOX_POLICY "$ROOT/target/debug/openshell" --gateway-endpoint "$GATEWAY" "$@"; }

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ "$status" != 0 && "${SBXID_KEEP_ON_FAIL:-0}" == 1 ]]; then
    echo "failed; stack left running (SBXID_KEEP_ON_FAIL=1). pids: ${PIDS[*]}"
    return
  fi
  step "cleanup"
  for name in "${SANDBOXES[@]}"; do
    cli sandbox delete "$name" >/dev/null 2>&1 || true
  done
  for pid in "${PIDS[@]}"; do pkill -P "$pid" 2>/dev/null || true; kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  docker rm -f sbxmw-postgres >/dev/null 2>&1 || true
  echo "logs kept in $RUN/logs"
}

wait_for() {
  local what="$1"
  shift
  for _ in $(seq 1 60); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "timed out waiting for $what" >&2
  exit 1
}

# ---------------------------------------------------------------- build
if [[ "${SBXID_SKIP_BUILD:-0}" != 1 ]]; then
  step "build gateway, Docker driver, CLI, middleware, supervisor image"
  (cd "$ROOT" && cargo build -q -p openshell-gateway --bin openshell-gateway && cargo build -q -p openshell-driver-docker && cargo build -q -p openshell-cli --bin openshell)
  (cd "$DIR/identity-middleware" && cargo build -q)
  (cd "$ROOT" && env -u CI -u DOCKER_PLATFORM -u DOCKER_PUSH -u DOCKER_OUTPUT \
    CONTAINER_ENGINE=docker PREBUILT_AUTO_STAGE=1 \
    IMAGE_REGISTRY=localhost/openshell-sbx-identity IMAGE_TAG=proto \
    mise run docker:build:supervisor)
fi

docker rm -f sbxmw-postgres >/dev/null 2>&1 || true
rm -rf "$RUN"
mkdir -p "$RUN/logs" "$RUN/jwt"
trap cleanup EXIT INT TERM

ROLE_PASSWORD_SECRET="$(openssl rand -hex 32)"
MIDDLEWARE_HMAC_KEY="$(openssl rand -hex 32)"
export ROLE_PASSWORD_SECRET MIDDLEWARE_HMAC_KEY

# ---------------------------------------------------------------- postgres
step "postgres"
docker run -d --name sbxmw-postgres \
  -p "127.0.0.1:$PG_PORT:5432" \
  -e POSTGRES_USER=sbxid -e POSTGRES_PASSWORD=sbxid -e POSTGRES_DB=sbxid \
  -v "$DIR/schema.sql:/docker-entrypoint-initdb.d/schema.sql:ro" \
  postgres:17 >/dev/null
wait_for postgres docker exec sbxmw-postgres psql -U sbxid -d sbxid -c 'select 1 from notes limit 1'

# ---------------------------------------------------------------- data api
step "data API on :$DATA_API_PORT"
PORT=$DATA_API_PORT PG_PORT=$PG_PORT uv run -q "$DIR/data_api.py" >"$RUN/logs/data-api.log" 2>&1 &
PIDS+=($!)
wait_for "data API" curl -fsS "http://127.0.0.1:$DATA_API_PORT/healthz"

# ---------------------------------------------------------------- middleware
step "identity middleware on $HOST_IP:$MIDDLEWARE_PORT"
"$DIR/identity-middleware/target/debug/sandbox-identity-middleware" \
  --bind "0.0.0.0:$MIDDLEWARE_PORT" >"$RUN/logs/middleware.log" 2>&1 &
PIDS+=($!)
wait_for middleware bash -c "exec 3<>/dev/tcp/$HOST_IP/$MIDDLEWARE_PORT"

# ---------------------------------------------------------------- gateway
step "gateway on :$GATEWAY_PORT (docker driver)"
openssl genpkey -algorithm ed25519 -out "$RUN/jwt/signing.pem" 2>/dev/null
openssl pkey -in "$RUN/jwt/signing.pem" -pubout -out "$RUN/jwt/public.pem" 2>/dev/null
echo sbxid-mw >"$RUN/jwt/kid"
cat >"$RUN/gateway.toml" <<EOF
[openshell]
version = 2

[openshell.gateway.auth]
allow_unauthenticated_users = true

[openshell.gateway.gateway_jwt]
signing_key_path = "$RUN/jwt/signing.pem"
public_key_path = "$RUN/jwt/public.pem"
kid_path = "$RUN/jwt/kid"
gateway_id = "sbxid-mw"

[[openshell.supervisor.middleware]]
name = "sandbox-identity"
grpc_endpoint = "http://$HOST_IP:$MIDDLEWARE_PORT"
allow_insecure_transport = true
max_payload_bytes = 0
timeout = "500ms"

[openshell.drivers.docker]
# Keep other local gateways' Docker drivers from adopting or reaping these.
sandbox_label = "sbxid-mw"
supervisor_image = "$SUPERVISOR_IMAGE"
EOF
env -u OPENSHELL_DRIVERS -u OPENSHELL_COMPUTE_DRIVER "$ROOT/target/debug/openshell-gateway" \
  --compute-driver docker \
  --config "$RUN/gateway.toml" \
  --bind-address 127.0.0.1 --port "$GATEWAY_PORT" \
  --health-port "$HEALTH_PORT" --metrics-port 0 \
  --disable-tls --db-url "sqlite://$RUN/gateway.db" >"$RUN/logs/gateway.log" 2>&1 &
PIDS+=($!)
wait_for gateway curl -fsS "http://127.0.0.1:$HEALTH_PORT/healthz"

# ---------------------------------------------------------------- sandboxes
step "sandboxes"
for name in "${SANDBOXES[@]}"; do
  cli sandbox create --name "$name" --from "$SANDBOX_IMAGE" --policy "$DIR/policy.yaml" --no-tty --detach -- sleep infinity >/dev/null
  echo "created $name"
done

API="http://host.openshell.internal:$DATA_API_PORT"
in_sandbox() {
  local name="$1"
  shift
  cli sandbox exec --name "$name" --no-tty -- curl -sS --max-time 20 "$@"
}
show() {
  printf '\n\033[36m[%s]\033[0m %s\n' "$1" "$2"
}

for name in "${SANDBOXES[@]}"; do
  wait_for "$name identity" in_sandbox "$name" -f "$API/whoami"
done

# ---------------------------------------------------------------- demo
step "demo: who am I, write a note, read notes"
for name in "${SANDBOXES[@]}"; do
  show "$name" "GET /whoami"
  in_sandbox "$name" "$API/whoami"
  show "$name" "POST /notes"
  in_sandbox "$name" -X POST "$API/notes" -H 'content-type: application/json' \
    -d "{\"body\":\"hello from $name\"}" | jq -c '.rows[0] | {id, db_role, body}'
done
for name in "${SANDBOXES[@]}"; do
  show "$name" "GET /notes (row-level security: own rows only)"
  in_sandbox "$name" "$API/notes" | jq -c '.rows[] | {id, sandbox_id, body}'
done

step "demo: spoofing attempts"
VICTIM_ID="$(in_sandbox "${SANDBOXES[0]}" "$API/whoami" | jq -r .sandbox_id)"
ATTACKER="${SANDBOXES[1]}"
show "$ATTACKER" "forge x-openshell-sandbox-id of ${SANDBOXES[0]} (middleware overwrites it)"
in_sandbox "$ATTACKER" "$API/whoami" \
  -H "x-openshell-sandbox-id: $VICTIM_ID" -H 'x-openshell-identity-sig: deadbeef' | jq -c '{sandbox_id, sandbox_name}'
show "$ATTACKER" "raw SQL as its own role: SELECT current_user"
in_sandbox "$ATTACKER" -X POST "$API/sql" -H 'content-type: application/json' \
  -d '{"sql":"select current_user, session_user"}' | jq -c '.rows'
show "$ATTACKER" "raw SQL: SET ROLE to ${SANDBOXES[0]}"
in_sandbox "$ATTACKER" -X POST "$API/sql" -H 'content-type: application/json' \
  -d "{\"sql\":\"set role \\\"sbx_$VICTIM_ID\\\"\"}" | jq -c .
show "$ATTACKER" "raw SQL: insert a row claiming ${SANDBOXES[0]}"
in_sandbox "$ATTACKER" -X POST "$API/sql" -H 'content-type: application/json' \
  -d "{\"sql\":\"insert into notes (db_role, sandbox_id, body) values ('sbx_$VICTIM_ID', '$VICTIM_ID', 'spoofed')\"}" | jq -c .
show host "direct request with no sandbox identity"
curl -sS "http://127.0.0.1:$DATA_API_PORT/notes" | jq -c .

step "admin view (superuser, bypasses RLS)"
docker exec sbxmw-postgres psql -U sbxid -d sbxid -c \
  'select s.sandbox_name, n.id, n.db_role, n.body from notes n join sandboxes s using (db_role) order by n.id'

step "logs"
echo "--- data API";   tail -n 40 "$RUN/logs/data-api.log"
echo "--- middleware"; tail -n 10 "$RUN/logs/middleware.log"

if [[ "$EXIT_AFTER_DEMO" == 1 ]]; then
  exit 0
fi
cat <<EOF

READY. Stack stays up until Ctrl-C.
  gateway:  $GATEWAY   (CLI: $ROOT/target/debug/openshell --gateway-endpoint $GATEWAY)
  logs:     $RUN/logs
  psql:     docker exec -it sbxmw-postgres psql -U sbxid -d sbxid
EOF
while true; do sleep 3600; done
