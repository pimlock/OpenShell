#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# PROTOTYPE: give every OpenShell Docker supervisor container its own SPIFFE
# ID. OpenShell does not register Docker sandboxes with SPIRE, so this watches
# Docker events and creates one SPIRE entry per sandbox:
#
#   spiffe://openshell.local/openshell/sandbox/<sandbox-id>
#     selectors: docker:label:openshell.ai/sandbox-id:<sandbox-id>
#                docker:label:openshell.ai/isolation-role:supervisor
#
# Usage: register-sandboxes.sh <parent-agent-spiffe-id>

set -euo pipefail

PARENT_ID="$1"
SERVER="${SPIRE_SERVER_CONTAINER:-sbxid-spire-server}"
PREFIX="${SPIFFE_ID_PREFIX:-spiffe://openshell.local/openshell/sandbox/}"

spire() {
  docker exec "$SERVER" /opt/spire/bin/spire-server "$@"
}

docker events \
  --filter type=container \
  --filter event=start \
  --filter event=destroy \
  --filter label=openshell.ai/isolation-role=supervisor \
  --format '{{.Action}} {{index .Actor.Attributes "openshell.ai/sandbox-id"}}' |
  while read -r action sandbox_id; do
    [[ -n "$sandbox_id" ]] || continue
    spiffe_id="$PREFIX$sandbox_id"
    case "$action" in
      start)
        if spire entry show -spiffeID "$spiffe_id" | grep -q "Entry ID"; then
          echo "register: entry exists for $spiffe_id"
          continue
        fi
        spire entry create \
          -parentID "$PARENT_ID" \
          -spiffeID "$spiffe_id" \
          -selector "docker:label:openshell.ai/sandbox-id:$sandbox_id" \
          -selector "docker:label:openshell.ai/isolation-role:supervisor" \
          >/dev/null
        echo "register: created entry for $spiffe_id"
        ;;
      destroy)
        for entry_id in $(spire entry show -spiffeID "$spiffe_id" | awk '/Entry ID/ { print $4 }'); do
          spire entry delete -entryID "$entry_id" >/dev/null
          echo "register: deleted entry $entry_id for $spiffe_id"
        done
        ;;
    esac
  done
