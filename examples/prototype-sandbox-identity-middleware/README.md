<!--
SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# PROTOTYPE: per-sandbox identity to Postgres with supervisor middleware

> [!WARNING]
> Throwaway prototype. It answers one question and is not a security control
> or a supported example. Do not merge it to `main`.

**Question:** can a service behind OpenShell tell which Docker sandbox a call
came from, using a supervisor middleware, and can it turn that identity into
something Postgres enforces?

The sibling prototype,
[`prototype-sandbox-identity-spire`](../prototype-sandbox-identity-spire/),
answers the same question with an attested SPIFFE identity instead.

## How it works

psql speaks only the Postgres wire protocol, which OpenShell relays as raw TCP,
so no header can be injected into it. The prototype puts a small HTTP data API
in front of Postgres, and agents call it with `curl`.

1. The gateway registers the [`sandbox-identity`](identity-middleware/src/main.rs)
   middleware, a small gRPC service implementing the HTTP request hook.
2. The [sandbox policy](policy.yaml) runs every request to the data API
   through it, failing closed.
3. For each request, the middleware reads the sandbox ID and name from the
   supervisor's `RequestContext`. It overwrites `x-openshell-sandbox-id`,
   `x-openshell-sandbox-name`, `x-openshell-identity-ts`, and
   `x-openshell-identity-sig`. The signature is an HMAC over the identity,
   timestamp, method, and path, with a key shared only with the data API.
4. The data API verifies the signature within a 60 s window, maps the sandbox
   to a Postgres login role `sbx_<sandbox-id>`, and runs every query as that
   role.

## Postgres mapping

[`schema.sql`](schema.sql) creates a `notes` table with row-level security.
For each new sandbox the data API creates a login role `sbx_<sandbox-id>` with
direct grants and no role memberships. `db_role` and `sandbox_id` default to
values derived from `current_user`, so every row records its writer, and the
policy limits each role to its own rows. `POST /sql` runs arbitrary SQL as that
role, which cannot `SET ROLE` to another sandbox or insert rows claiming one.

## Result (2026-12-02, Docker driver)

`run.sh --exit` passes end to end:

- Both sandboxes get distinct Postgres roles and see only their own rows.
- A sandbox that sends a forged `x-openshell-sandbox-id` still resolves as
  itself, because the middleware overwrites the header.
- `SET ROLE` to another sandbox's role is denied, and inserting a row that
  claims another sandbox fails row-level security.
- A request with no identity gets 401.

Findings:

- **Simple to stand up.** One gRPC service and no identity infrastructure.
  Identity is available on the first request.
- **The middleware gets the sandbox name too**, not only the ID.
- **Trust rests on a shared key**, not on attestation. Anyone holding the HMAC
  key can mint identity headers, and the timestamp window limits replay only
  to 60 s.

## Follow-ups

- **Merge the middleware and the data API into one service.** The hook would
  store the sandbox ID and name under a random single-use token with a short
  TTL and write only `x-openshell-identity-token`. The HTTP handler would look
  the token up and consume it. This removes the shared HMAC key, so nothing
  outside the process can mint identity headers, and closes the 60 s replay
  window. Costs: both halves move to one language (most likely Rust, with axum
  and tokio-postgres next to the existing hook), and the middleware vouches
  only for that one service, so another backend would need its own.
- **Run the services as Docker containers.** Put the data API and Postgres on a
  shared Docker network and publish ports 18491 and 50061 on the host, so the
  policy and the gateway's `grpc_endpoint` stay unchanged. The trust model does
  not change: the key moves from the process environment to `docker inspect`.

## Run it

Requires Docker, `cargo`, `mise`, `uv`, `jq`, and `openssl`.

```shell
./examples/prototype-sandbox-identity-middleware/run.sh --exit
```

Without `--exit`, the stack stays up until Ctrl-C. `SBXID_SKIP_BUILD=1` reuses
the gateway, CLI, middleware, and supervisor image from a previous build, and
`SBXID_KEEP_ON_FAIL=1` leaves the stack up when a step fails.

The script uses ports 18192, 18193, 18491, 50061, and 55433, so it can run
alongside the SPIRE prototype. Environment notes:

- The gateway sets `sandbox_label`, because other local Docker-driver gateways
  remove containers they don't own.
- Sandboxes use the community base image, because the default image has no
  `curl`.
- The middleware listens on the host's primary IP, so supervisor containers can
  reach it.

## Files

| File | Purpose |
|---|---|
| [`run.sh`](run.sh) | Brings up everything, runs the demo, tears down |
| [`data_api.py`](data_api.py) | HTTP data API that verifies the identity headers |
| [`identity-middleware/`](identity-middleware/src/main.rs) | Supervisor middleware that stamps signed identity headers |
| [`policy.yaml`](policy.yaml) | Sandbox policy that routes data API requests through the middleware |
| [`schema.sql`](schema.sql) | Scratch schema with row-level security |
