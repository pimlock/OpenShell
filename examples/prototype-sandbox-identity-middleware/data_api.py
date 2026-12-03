# /// script
# requires-python = ">=3.11"
# dependencies = ["psycopg[binary]>=3.2"]
# ///
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""PROTOTYPE data API in front of Postgres. Throwaway; not a security control.

Turns an OpenShell sandbox identity carried on an HTTP request into a
per-sandbox Postgres login role, then runs the request as that role.

The identity arrives as ``x-openshell-sandbox-*`` headers written by the
sandbox-identity supervisor middleware and signed with a key this service
shares with the middleware. Requests without a valid signature are rejected.
The sandbox never sees the signing key or the database password.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg
from psycopg import sql

PORT = int(os.environ.get("PORT", "18491"))
PG_HOST = os.environ.get("PG_HOST", "127.0.0.1")
PG_PORT = int(os.environ.get("PG_PORT", "55433"))
PG_DB = os.environ.get("PG_DB", "sbxid")
PG_ADMIN_USER = os.environ.get("PG_ADMIN_USER", "sbxid")
PG_ADMIN_PASSWORD = os.environ.get("PG_ADMIN_PASSWORD", "sbxid")
ROLE_PASSWORD_SECRET = os.environ["ROLE_PASSWORD_SECRET"].encode()
MIDDLEWARE_HMAC_KEY = bytes.fromhex(os.environ["MIDDLEWARE_HMAC_KEY"])
MAX_SIGNATURE_AGE_SECONDS = 60
SANDBOX_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,59}$")

_role_lock = threading.Lock()
_known_roles: set[str] = set()


def log(message: str) -> None:
    print(f"data-api {time.strftime('%H:%M:%S')} {message}", flush=True)


# --------------------------------------------------------------------------
# Identity: middleware-signed headers -> sandbox id
# --------------------------------------------------------------------------


def middleware_signature(
    sandbox_id: str, sandbox_name: str, ts: str, method: str, path: str
) -> str:
    message = "\n".join([sandbox_id, sandbox_name, ts, method, path]).encode()
    return hmac.new(MIDDLEWARE_HMAC_KEY, message, hashlib.sha256).hexdigest()


def identity_from_middleware(headers, method: str, path: str) -> dict:
    sandbox_id = headers.get("x-openshell-sandbox-id", "")
    sandbox_name = headers.get("x-openshell-sandbox-name", "")
    ts = headers.get("x-openshell-identity-ts", "")
    signature = headers.get("x-openshell-identity-sig", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > MAX_SIGNATURE_AGE_SECONDS:
        raise PermissionError("missing or stale middleware identity timestamp")
    expected = middleware_signature(sandbox_id, sandbox_name, ts, method, path)
    if not hmac.compare_digest(expected, signature):
        raise PermissionError("bad middleware identity signature")
    return {
        "sandbox_id": sandbox_id,
        "sandbox_name": sandbox_name or None,
    }


# --------------------------------------------------------------------------
# Postgres: sandbox id -> per-sandbox login role
# --------------------------------------------------------------------------


def admin_connect() -> psycopg.Connection:
    return psycopg.connect(
        host=PG_HOST,
        port=PG_PORT,
        dbname=PG_DB,
        user=PG_ADMIN_USER,
        password=PG_ADMIN_PASSWORD,
        autocommit=True,
    )


def role_password(role: str) -> str:
    return hmac.new(ROLE_PASSWORD_SECRET, role.encode(), hashlib.sha256).hexdigest()


def ensure_role(identity: dict) -> str:
    sandbox_id = identity["sandbox_id"]
    if not SANDBOX_ID_RE.match(sandbox_id):
        raise PermissionError(f"unexpected sandbox id {sandbox_id!r}")
    role = f"sbx_{sandbox_id}"
    with admin_connect() as conn:
        with _role_lock:
            if role not in _known_roles:
                exists = conn.execute(
                    "SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)
                ).fetchone()
                if not exists:
                    ident = sql.Identifier(role)
                    conn.execute(
                        sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT").format(
                            ident, sql.Literal(role_password(role))
                        )
                    )
                    conn.execute(
                        sql.SQL("GRANT SELECT, INSERT, DELETE ON notes TO {}").format(ident)
                    )
                    conn.execute(
                        sql.SQL("GRANT USAGE ON SEQUENCE notes_id_seq TO {}").format(ident)
                    )
                    log(f"created Postgres role {role}")
                _known_roles.add(role)
        conn.execute(
            """
            INSERT INTO sandboxes (db_role, sandbox_id, sandbox_name)
            VALUES (%s, %s, %s)
            ON CONFLICT (db_role) DO UPDATE
               SET last_seen = now(),
                   sandbox_name = COALESCE(EXCLUDED.sandbox_name, sandboxes.sandbox_name)
            """,
            (role, sandbox_id, identity["sandbox_name"]),
        )
    return role


def sandbox_connect(role: str) -> psycopg.Connection:
    return psycopg.connect(
        host=PG_HOST,
        port=PG_PORT,
        dbname=PG_DB,
        user=role,
        password=role_password(role),
        autocommit=True,
        options="-c statement_timeout=5000",
    )


def run_as(role: str, query: str, params=()) -> dict:
    with sandbox_connect(role) as conn, conn.cursor() as cur:
        cur.execute(query, params)
        if cur.description is None:
            return {"rowcount": cur.rowcount}
        columns = [column.name for column in cur.description]
        rows = [dict(zip(columns, row)) for row in cur.fetchall()]
        return {"columns": columns, "rows": rows}


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "sbxid-data-api/0"

    def log_message(self, fmt, *args):  # quiet default access log
        pass

    def _send(self, status: int, body: dict) -> None:
        payload = json.dumps(body, default=str, indent=2).encode() + b"\n"
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _body(self) -> bytes:
        length = int(self.headers.get("content-length") or 0)
        return self.rfile.read(length) if length else b""

    def _path(self) -> str:
        return self.path.split("?", 1)[0]

    def _identity(self) -> dict:
        if "x-openshell-identity-sig" in self.headers:
            return identity_from_middleware(self.headers, self.command, self._path())
        raise PermissionError("no sandbox identity on request")

    def _handle(self) -> None:
        path = self._path()
        if path == "/healthz":
            return self._send(200, {"ok": True})

        try:
            identity = self._identity()
            role = ensure_role(identity)
        except PermissionError as error:
            log(f"DENY {self.command} {path}: {error}")
            return self._send(401, {"error": "unauthenticated", "detail": str(error)})

        log(
            f"sandbox={identity['sandbox_id']} "
            f"name={identity['sandbox_name']} role={role} {self.command} {path}"
        )
        try:
            if self.command == "GET" and path == "/whoami":
                return self._send(200, {**identity, "db_role": role})
            if self.command == "GET" and path == "/notes":
                return self._send(
                    200, run_as(role, "SELECT * FROM notes ORDER BY id")
                )
            if self.command == "POST" and path == "/notes":
                note = json.loads(self._body() or b"{}")
                return self._send(
                    201,
                    run_as(
                        role,
                        "INSERT INTO notes (body) VALUES (%s) RETURNING *",
                        (note.get("body", ""),),
                    ),
                )
            if self.command == "POST" and path == "/sql":
                query = json.loads(self._body() or b"{}").get("sql", "")
                return self._send(200, run_as(role, query))
        except psycopg.Error as error:
            return self._send(400, {"error": "sql_error", "detail": str(error).strip()})
        return self._send(404, {"error": "not_found"})

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    log(f"listening on 0.0.0.0:{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
