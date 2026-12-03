<!--
SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# PROTOTYPE: per-sandbox identity for a Postgres data API

> [!WARNING]
> Throwaway prototype. It answers one question and is not a security control
> or a supported example. Do not merge it to `main`.

**Question:** can a service behind OpenShell tell which Docker sandbox a call
came from, and can it turn that identity into something Postgres enforces?

psql speaks only the Postgres wire protocol, which OpenShell relays as raw TCP,
so no credential or header can be injected into it. The prototype puts a small
HTTP data API in front of Postgres. Agents call it with `curl`. The data API
maps the caller's sandbox to a per-sandbox Postgres login role and runs every
query as that role.

## Two ways to carry the sandbox identity

| | SPIRE token grant | Identity middleware |
|---|---|---|
| Sandboxes | `sbx-spire-a`, `sbx-spire-b` | `sbx-mw-a`, `sbx-mw-b` |
| Attached by | provider `sbxid-data-api` ([profile](spire-provider-profile.yaml)) | sandbox policy ([policy](middleware-policy.yaml)) |
| What the data API sees | `Authorization: Bearer <token>` with `sub = spiffe://openshell.local/openshell/sandbox/<id>` | `x-openshell-sandbox-id`, `-name`, `-identity-ts`, `-identity-sig` (HMAC) |
| Proof of origin | SPIRE attests the supervisor container by Docker label and signs a JWT-SVID; the data API verifies it at `/token` | Shared HMAC key between the middleware service and the data API |
| Extra infra | SPIRE server, Docker-attesting agent, a registration watcher | One gRPC service |
| Identity source | SPIRE registration entry (created by [`register-sandboxes.sh`](spire/register-sandboxes.sh)) | `RequestContext.sandbox_id` from the supervisor |

The sandbox sees none of the token, the HMAC key, or the database password. In
both cases the supervisor overwrites any value the workload sends itself.

## Postgres mapping

[`schema.sql`](schema.sql) creates a `notes` table with row-level security.
For each new sandbox the data API creates a login role `sbx_<sandbox-id>` with
direct grants and no role memberships. `db_role` and `sandbox_id` default to
values derived from `current_user`, so every row records its writer, and the
policy limits each role to its own rows. `POST /sql` runs arbitrary SQL as that
role, which cannot `SET ROLE` to another sandbox or insert rows claiming one.

## Result (2026-12-02, Docker driver, this checkout)

Both approaches work end to end on Docker:

- All four sandboxes reach the data API, each gets its own Postgres role, and
  each sees only its own rows.
- A middleware sandbox that sends a forged `x-openshell-sandbox-id` still
  resolves as itself, because the middleware overwrites the header.
- A SPIRE sandbox that sends its own `Authorization` still resolves as itself,
  because the token grant replaces the header.
- Agent SQL runs as the sandbox role, so `SET ROLE` to another sandbox is
  denied, and inserting a row that claims another sandbox fails row-level
  security.
- A request with no identity gets 401.

Findings:

- **SPIRE on Docker needs only a socket path from OpenShell.**
  `provider_spiffe_workload_api_socket` mounts the socket into the supervisor
  container, and SPIRE's `docker` attestor matches the
  `openshell.ai/sandbox-id` label. OpenShell does not create SPIRE entries for
  Docker sandboxes, so something like `register-sandboxes.sh` is required. The
  first request can return 502 (`workload_identity_rejected`) until the entry
  reaches the agent, which took about 5 s.
- **The SPIRE identity carries no sandbox name.** The SVID names only the
  sandbox ID. Middleware gets the name from `RequestContext` as well.
- **The middleware path is simpler to stand up** (one gRPC service, no SPIRE).
  Its trust rests on a shared HMAC key and a 60 s timestamp window, not on
  attestation.
- **The token endpoint must be HTTPS or loopback.** The prototype uses
  `http://127.0.0.1`, which works because the Docker supervisor uses host
  networking.
- Prototype-environment gotchas, not product findings: other local gateways'
  Docker drivers killed this gateway's containers until it set
  `sandbox_label`. The default `ubuntu:24.04` image has no `curl`. The
  community base image's bundled policy failed to activate, so both sandbox
  types pass an explicit policy.

## Run it

Requires Docker, `cargo`, `mise`, `uv`, `jq`, and `openssl`.

```shell
./examples/prototype-sandbox-identity-postgres/run.sh --exit
```

Without `--exit`, the stack stays up until Ctrl-C. `SBXID_SKIP_BUILD=1` reuses
the gateway, CLI, middleware, and supervisor image from a previous build.

## Files

| File | Purpose |
|---|---|
| [`run.sh`](run.sh) | Brings up everything, runs the demo, tears down |
| [`data_api.py`](data_api.py) | HTTP data API and `/token` endpoint |
| [`identity-middleware/`](identity-middleware/src/main.rs) | Supervisor middleware that stamps signed identity headers |
| [`spire/`](spire/) | SPIRE server/agent config and the Docker registration watcher |
