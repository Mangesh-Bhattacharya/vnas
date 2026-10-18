-- vNAS schema v1.
-- Everything named enc_* / wrapped_* is ciphertext produced on a client.
-- The server can see structure (ids, parents, sizes, timestamps) but not
-- names, contents, or keys. See docs/SECURITY.md "What the server can see".

CREATE TABLE users (
    id                    TEXT PRIMARY KEY,               -- 32 hex chars
    email                 TEXT NOT NULL UNIQUE COLLATE NOCASE,
    role                  TEXT NOT NULL CHECK (role IN ('admin','user','readonly','guest')),
    status                TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    -- client-side KDF parameters (Argon2id) — public by design, returned by /prelogin
    kdf_salt              BLOB NOT NULL,
    kdf_mem_kib           INTEGER NOT NULL,
    kdf_iterations        INTEGER NOT NULL,
    kdf_parallelism       INTEGER NOT NULL,
    -- server-side hash of the client-derived auth key (never the password)
    auth_salt             BLOB NOT NULL,
    auth_hash             BLOB NOT NULL,
    recovery_salt         BLOB NOT NULL,
    recovery_auth_hash    BLOB NOT NULL,                  -- hash of the auth key derived from the recovery key
    -- key hierarchy (all opaque to the server)
    wrapped_amk           BLOB NOT NULL,                  -- account master key under password-derived wrap key
    recovery_wrapped_amk  BLOB NOT NULL,                  -- account master key under recovery key
    public_box_key        BLOB NOT NULL,                  -- X25519, for receiving shared space keys
    public_sign_key       BLOB NOT NULL,                  -- Ed25519, for signing manifests
    wrapped_private_keys  BLOB NOT NULL,                  -- both private keys under AMK
    -- MFA
    totp_secret_enc       BLOB,                           -- AES-GCM under server key
    totp_pending_enc      BLOB,
    totp_last_step        INTEGER NOT NULL DEFAULT 0,
    -- abuse controls
    failed_logins         INTEGER NOT NULL DEFAULT 0,
    locked_until          INTEGER NOT NULL DEFAULT 0,
    quota_bytes           INTEGER NOT NULL DEFAULT 0,     -- 0 = unlimited
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

CREATE TABLE mfa_recovery_codes (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BLOB NOT NULL,
    used_at    INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE invites (
    code_hash   BLOB PRIMARY KEY,
    role        TEXT NOT NULL CHECK (role IN ('admin','user','readonly','guest')),
    created_by  TEXT NOT NULL REFERENCES users(id),
    expires_at  INTEGER NOT NULL,
    used_by     TEXT REFERENCES users(id),
    used_at     INTEGER
);

CREATE TABLE devices (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    platform         TEXT NOT NULL,
    public_sign_key  BLOB,
    is_agent         INTEGER NOT NULL DEFAULT 0,           -- AI agent device (see docs/AI.md)
    created_at       INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    revoked_at       INTEGER
);

CREATE TABLE sessions (
    token_hash   BLOB PRIMARY KEY,                          -- SHA-256 of bearer token
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id    TEXT REFERENCES devices(id) ON DELETE CASCADE,
    mfa_ok       INTEGER NOT NULL,                          -- 0 = only usable for /auth/mfa/*
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    ip           TEXT,
    user_agent   TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE groups (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);
CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

-- A space is a unit of encryption and sharing: a drive, a vault, a notebook,
-- or a shared folder. It has one symmetric space key, wrapped per member.
CREATE TABLE spaces (
    id          TEXT PRIMARY KEY,
    owner_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('drive','vault','notes','records')),
    enc_meta    BLOB NOT NULL,                              -- name/icon, under space key
    key_epoch   INTEGER NOT NULL DEFAULT 1,                 -- bumped on key rotation
    created_at  INTEGER NOT NULL
);

CREATE TABLE space_members (
    space_id           TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role               TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    wrapped_space_key  BLOB NOT NULL,                       -- sealed box to member's public_box_key
    key_epoch          INTEGER NOT NULL,
    granted_by         TEXT NOT NULL REFERENCES users(id),
    created_at         INTEGER NOT NULL,
    PRIMARY KEY (space_id, user_id)
);
CREATE INDEX space_members_user ON space_members(user_id);

CREATE TABLE items (
    id                TEXT PRIMARY KEY,                     -- client-generated, so offline creates work
    space_id          TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    parent_id         TEXT REFERENCES items(id),
    kind              TEXT NOT NULL CHECK (kind IN ('folder','file','note','secret','record')),
    enc_meta          BLOB NOT NULL,                        -- name, mime, tags, mtime — under item key
    wrapped_item_key  BLOB NOT NULL,                        -- item key under space key
    key_epoch         INTEGER NOT NULL,
    enc_payload       BLOB,                                 -- inline body for note/secret/record
    current_version   INTEGER NOT NULL DEFAULT 0,           -- file versions
    size_bytes        INTEGER NOT NULL DEFAULT 0,
    revision          INTEGER NOT NULL,                     -- = changes.seq of the last write
    deleted_at        INTEGER,                              -- trash
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    updated_by        TEXT NOT NULL REFERENCES users(id),
    updated_device    TEXT
);
CREATE INDEX items_space_parent ON items(space_id, parent_id);

CREATE TABLE item_versions (
    item_id        TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    version_no     INTEGER NOT NULL,
    enc_manifest   BLOB NOT NULL,                           -- chunk list + hashes, under item key, signed by device
    size_bytes     INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL REFERENCES users(id),
    created_device TEXT,
    PRIMARY KEY (item_id, version_no)
);

CREATE TABLE chunks (
    space_id    TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    id          TEXT NOT NULL,                              -- keyed BLAKE2b of plaintext chunk (hex)
    size_bytes  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (space_id, id)
);

CREATE TABLE version_chunks (
    item_id     TEXT NOT NULL,
    version_no  INTEGER NOT NULL,
    idx         INTEGER NOT NULL,
    space_id    TEXT NOT NULL,
    chunk_id    TEXT NOT NULL,
    PRIMARY KEY (item_id, version_no, idx),
    FOREIGN KEY (item_id, version_no) REFERENCES item_versions(item_id, version_no) ON DELETE CASCADE
);
CREATE INDEX version_chunks_chunk ON version_chunks(space_id, chunk_id);

-- Append-only change feed that drives delta sync. seq is global and monotonic.
CREATE TABLE changes (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    space_id  TEXT NOT NULL,
    item_id   TEXT,
    op        TEXT NOT NULL,                                -- upsert|delete|restore|purge|member|space
    at        INTEGER NOT NULL
);
CREATE INDEX changes_space_seq ON changes(space_id, seq);

CREATE TABLE share_links (
    id               TEXT PRIMARY KEY,
    token_hash       BLOB NOT NULL UNIQUE,
    item_id          TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    created_by       TEXT NOT NULL REFERENCES users(id),
    enc_bundle       BLOB NOT NULL,                         -- item key under link key; link key lives only in URL #fragment
    expires_at       INTEGER NOT NULL,
    max_downloads    INTEGER NOT NULL DEFAULT 0,            -- 0 = unlimited
    downloads        INTEGER NOT NULL DEFAULT 0,
    revoked_at       INTEGER,
    created_at       INTEGER NOT NULL
);

-- Tamper-evident audit log: each row's hash covers the previous row's hash,
-- and every row is Ed25519-signed with the server audit key.
CREATE TABLE audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    actor_user  TEXT,
    actor_dev   TEXT,
    action      TEXT NOT NULL,
    target      TEXT,
    ip          TEXT,
    details     TEXT NOT NULL DEFAULT '{}',
    prev_hash   BLOB NOT NULL,
    hash        BLOB NOT NULL,
    sig         BLOB NOT NULL
);

-- Block UPDATE/DELETE on the audit log from inside SQLite as well.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
