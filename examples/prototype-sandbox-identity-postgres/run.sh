#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# PROTOTYPE, throwaway. Brings up Postgres, an HTTP data API in front of it,
# SPIRE (server + Docker-attesting agent), the sandbox-identity middleware and
# a local Docker-driver gateway built from this checkout. Then creates two
# sandboxes per approach and shows what each one can do in Postgres.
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

SPIRE_VERSION=1.13.3
SUPERVISOR_IMAGE="localhost/openshell-sbx-identity/supervisor:proto"
# Needs curl; the default ubuntu image has none.
SANDBOX_IMAGE="ghcr.io/nvidia/openshell-community/sandboxes/base:latest"
DATA_API_PORT=18490
MIDDLEWARE_PORT=50061
GATEWAY_PORT=18190
HEALTH_PORT=18191
GATEWAY="http://127.0.0.1:$GATEWAY_PORT"
SPIFFE_PREFIX="spiffe://openshell.local/openshell/sandbox/"
SANDBOXES_SPIRE=(sbx-spire-a sbx-spire-b)
SANDBOXES_MW=(sbx-mw-a sbx-mw-b)
PIDS=()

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
  for name in "${SANDBOXES_SPIRE[@]}" "${SANDBOXES_MW[@]}"; do
    cli sandbox delete "$name" >/dev/null 2>&1 || true
  done
  for pid in "${PIDS[@]}"; do pkill -P "$pid" 2>/dev/null || true; kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  docker rm -f sbxid-postgres sbxid-spire-server sbxid-spire-agent >/dev/null 2>&1 || true
  docker network rm sbxid-net >/dev/null 2>&1 || true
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
  step "build gateway, CLI, middleware, supervisor image"
  (cd "$ROOT" && cargo build -q -p openshell-gateway --bin openshell-gateway && cargo build -q -p openshell-driver-docker && cargo build -q -p openshell-cli --bin openshell)
  (cd "$DIR/identity-middleware" && cargo build -q)
  (cd "$ROOT" && env -u CI -u DOCKER_PLATFORM -u DOCKER_PUSH -u DOCKER_OUTPUT \
    CONTAINER_ENGINE=docker PREBUILT_AUTO_STAGE=1 \
    IMAGE_REGISTRY=localhost/openshell-sbx-identity IMAGE_TAG=proto \
    mise run docker:build:supervisor)
fi

docker rm -f sbxid-postgres sbxid-spire-server sbxid-spire-agent >/dev/null 2>&1 || true
docker network rm sbxid-net >/dev/null 2>&1 || true
rm -rf "$RUN"
mkdir -p "$RUN/logs" "$RUN/jwt" "$RUN/spire-sockets"
chmod 755 "$RUN/spire-sockets"
trap cleanup EXIT INT TERM

ROLE_PASSWORD_SECRET="$(openssl rand -hex 32)"
MIDDLEWARE_HMAC_KEY="$(openssl rand -hex 32)"
ACCESS_TOKEN_SECRET="$(openssl rand -hex 32)"
export ROLE_PASSWORD_SECRET MIDDLEWARE_HMAC_KEY ACCESS_TOKEN_SECRET

# ---------------------------------------------------------------- postgres
step "postgres"
docker network create sbxid-net >/dev/null
docker run -d --name sbxid-postgres --network sbxid-net \
  -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=sbxid -e POSTGRES_PASSWORD=sbxid -e POSTGRES_DB=sbxid \
  -v "$DIR/schema.sql:/docker-entrypoint-initdb.d/schema.sql:ro" \
  postgres:17 >/dev/null
wait_for postgres docker exec sbxid-postgres psql -U sbxid -d sbxid -c 'select 1 from notes limit 1'

# ---------------------------------------------------------------- spire
step "spire server + agent"
docker run -d --name sbxid-spire-server --network sbxid-net \
  -v "$DIR/spire/server.conf:/opt/spire/conf/server/server.conf:ro" \
  "ghcr.io/spiffe/spire-server:$SPIRE_VERSION" \
  -config /opt/spire/conf/server/server.conf >/dev/null
wait_for "spire server" docker exec sbxid-spire-server /opt/spire/bin/spire-server healthcheck
JOIN_TOKEN="$(docker exec sbxid-spire-server /opt/spire/bin/spire-server token generate | awk '/Token:/ { print $2 }')"
AGENT_ID="spiffe://openshell.local/spire/agent/join_token/$JOIN_TOKEN"
# pid=host lets the Docker attestor map a caller's PID to its container.
docker run -d --name sbxid-spire-agent --network sbxid-net --pid host --user 0 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$RUN/spire-sockets:/run/spire/sockets" \
  -v "$DIR/spire/agent.conf:/opt/spire/conf/agent/agent.conf:ro" \
  "ghcr.io/spiffe/spire-agent:$SPIRE_VERSION" \
  -config /opt/spire/conf/agent/agent.conf -joinToken "$JOIN_TOKEN" >/dev/null
wait_for "spire agent socket" test -S "$RUN/spire-sockets/agent.sock"
echo "agent: $AGENT_ID"
ls -l "$RUN/spire-sockets"
bash "$DIR/spire/register-sandboxes.sh" "$AGENT_ID" >"$RUN/logs/register.log" 2>&1 &
PIDS+=($!)

# ---------------------------------------------------------------- data api
step "data API on :$DATA_API_PORT"
PORT=$DATA_API_PORT uv run -q "$DIR/data_api.py" >"$RUN/logs/data-api.log" 2>&1 &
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
echo sbxid >"$RUN/jwt/kid"
cat >"$RUN/gateway.toml" <<EOF
[openshell]
version = 2

[openshell.gateway.auth]
allow_unauthenticated_users = true

[openshell.gateway.gateway_jwt]
signing_key_path = "$RUN/jwt/signing.pem"
public_key_path = "$RUN/jwt/public.pem"
kid_path = "$RUN/jwt/kid"
gateway_id = "sbxid"

[[openshell.supervisor.middleware]]
name = "sandbox-identity"
grpc_endpoint = "http://$HOST_IP:$MIDDLEWARE_PORT"
allow_insecure_transport = true
max_payload_bytes = 0
timeout = "500ms"

[openshell.drivers.docker]
# Keep other local gateways' Docker drivers from adopting or reaping these.
sandbox_label = "sbxid"
supervisor_image = "$SUPERVISOR_IMAGE"
provider_spiffe_workload_api_socket = "$RUN/spire-sockets/agent.sock"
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
cli profile import -f "$DIR/spire-provider-profile.yaml" >/dev/null
cli provider create --name sbxid-data-api --type sbxid-data-api --runtime-credentials >/dev/null
for name in "${SANDBOXES_SPIRE[@]}"; do
  cli sandbox create --name "$name" --from "$SANDBOX_IMAGE" --provider sbxid-data-api --policy "$DIR/spire-policy.yaml" --no-tty --detach -- sleep infinity >/dev/null
  echo "created $name (SPIRE token grant)"
done
for name in "${SANDBOXES_MW[@]}"; do
  cli sandbox create --name "$name" --from "$SANDBOX_IMAGE" --policy "$DIR/middleware-policy.yaml" --no-tty --detach -- sleep infinity >/dev/null
  echo "created $name (identity middleware)"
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

# The first request in a fresh SPIRE sandbox can race entry propagation.
for name in "${SANDBOXES_SPIRE[@]}" "${SANDBOXES_MW[@]}"; do
  wait_for "$name identity" in_sandbox "$name" -f "$API/whoami"
done

# ---------------------------------------------------------------- demo
step "demo: who am I, write a note, read notes"
for name in "${SANDBOXES_SPIRE[@]}" "${SANDBOXES_MW[@]}"; do
  show "$name" "GET /whoami"
  in_sandbox "$name" "$API/whoami"
  show "$name" "POST /notes"
  in_sandbox "$name" -X POST "$API/notes" -H 'content-type: application/json' \
    -d "{\"body\":\"hello from $name\"}" | jq -c '.rows[0] | {id, db_role, body}'
done
for name in "${SANDBOXES_SPIRE[@]}" "${SANDBOXES_MW[@]}"; do
  show "$name" "GET /notes (row-level security: own rows only)"
  in_sandbox "$name" "$API/notes" | jq -c '.rows[] | {id, sandbox_id, body}'
done

step "demo: spoofing attempts"
VICTIM_ID="$(in_sandbox "${SANDBOXES_SPIRE[0]}" "$API/whoami" | jq -r .sandbox_id)"
show "${SANDBOXES_MW[0]}" "forge x-openshell-sandbox-id=$VICTIM_ID (middleware overwrites it)"
in_sandbox "${SANDBOXES_MW[0]}" "$API/whoami" \
  -H "x-openshell-sandbox-id: $VICTIM_ID" -H 'x-openshell-identity-sig: deadbeef' | jq -c '{scheme, sandbox_id}'
show "${SANDBOXES_SPIRE[1]}" "send own Authorization header (token grant replaces it)"
in_sandbox "${SANDBOXES_SPIRE[1]}" "$API/whoami" -H 'authorization: Bearer forged' | jq -c '{scheme, sandbox_id}'
show "${SANDBOXES_SPIRE[1]}" "raw SQL as its own role: SELECT current_user"
in_sandbox "${SANDBOXES_SPIRE[1]}" -X POST "$API/sql" -H 'content-type: application/json' \
  -d '{"sql":"select current_user, session_user"}' | jq -c '.rows'
show "${SANDBOXES_SPIRE[1]}" "raw SQL: SET ROLE to another sandbox"
in_sandbox "${SANDBOXES_SPIRE[1]}" -X POST "$API/sql" -H 'content-type: application/json' \
  -d "{\"sql\":\"set role \\\"sbx_$VICTIM_ID\\\"\"}" | jq -c .
show "${SANDBOXES_SPIRE[1]}" "raw SQL: insert a row claiming another sandbox"
in_sandbox "${SANDBOXES_SPIRE[1]}" -X POST "$API/sql" -H 'content-type: application/json' \
  -d "{\"sql\":\"insert into notes (db_role, sandbox_id, body) values ('sbx_$VICTIM_ID', '$VICTIM_ID', 'spoofed')\"}" | jq -c .
show host "direct request with no sandbox identity"
curl -sS "http://127.0.0.1:$DATA_API_PORT/notes" | jq -c .

step "admin view (superuser, bypasses RLS)"
docker exec sbxid-postgres psql -U sbxid -d sbxid -c \
  'select s.sandbox_name, s.auth_scheme, n.id, n.db_role, n.body from notes n join sandboxes s using (db_role) order by n.id'
docker exec sbxid-postgres psql -U sbxid -d sbxid -c 'select db_role, sandbox_name, auth_scheme from sandboxes order by first_seen'

step "logs"
echo "--- data API";   tail -n 40 "$RUN/logs/data-api.log"
echo "--- middleware"; tail -n 10 "$RUN/logs/middleware.log"
echo "--- register";   cat "$RUN/logs/register.log"

if [[ "$EXIT_AFTER_DEMO" == 1 ]]; then
  exit 0
fi
cat <<EOF

READY. Stack stays up until Ctrl-C.
  gateway:  $GATEWAY   (CLI: $ROOT/target/debug/openshell --gateway-endpoint $GATEWAY)
  logs:     $RUN/logs
  psql:     docker exec -it sbxid-postgres psql -U sbxid -d sbxid
EOF
while true; do sleep 3600; done
