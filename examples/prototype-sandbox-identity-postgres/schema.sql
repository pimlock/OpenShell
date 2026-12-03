-- PROTOTYPE, wipe me. Scratch schema for the sandbox-identity prototype.
--
-- Every sandbox gets its own Postgres login role, named sbx_<sandbox-id> and
-- created lazily by the data API. Rows record the role that wrote them, and
-- row-level security limits each role to its own rows. Agent SQL runs as that
-- role, which has no membership in any other role, so it cannot switch
-- identity or spoof the recorded owner.

-- Written only by the data API's admin connection.
CREATE TABLE sandboxes (
    db_role      text PRIMARY KEY,
    sandbox_id   text NOT NULL UNIQUE,
    sandbox_name text,
    auth_scheme  text NOT NULL,
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE notes (
    id         bigserial PRIMARY KEY,
    -- Filled in by Postgres from the connected role; the client cannot choose it.
    db_role    text        NOT NULL DEFAULT current_user,
    sandbox_id text        NOT NULL DEFAULT substr(current_user, 5),
    body       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes FORCE ROW LEVEL SECURITY;

CREATE POLICY own_rows ON notes
    USING (db_role = current_user)
    WITH CHECK (db_role = current_user AND sandbox_id = substr(current_user, 5));

-- The data API grants SELECT, INSERT, DELETE on notes and USAGE on
-- notes_id_seq to each sandbox role when it creates the role. Grants go to
-- each role directly: a shared group role would be one more role a sandbox
-- could SET ROLE to.
