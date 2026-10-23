-- Intake links: an anonymous, unauthenticated submitter (no vNAS account) can
-- deposit a structured record and/or documents into a space without the
-- server ever seeing plaintext. The submitter's client seals the item key to
-- the link's own X25519 keypair (crypto_box_seal) instead of the space key,
-- which it never has. See docs/SECURITY.md T12.

CREATE TABLE intake_links (
    id                   TEXT PRIMARY KEY,
    token_hash           BLOB NOT NULL UNIQUE,        -- SHA-256, same pattern as share_links
    space_id             TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    parent_id            TEXT NOT NULL REFERENCES items(id),   -- target folder, fixed at creation
    created_by           TEXT NOT NULL REFERENCES users(id),
    public_key           BLOB NOT NULL,               -- plaintext X25519 pk; anonymous submitters must read it
    wrapped_intake_key   BLOB NOT NULL,                -- intake X25519 sk, seal()'d under the space key
    key_epoch            INTEGER NOT NULL,             -- space-key epoch wrapped_intake_key was sealed under
    form_schema          TEXT NOT NULL,                -- plaintext JSON UI config (field labels); same leakage class as expires_at
    max_submissions      INTEGER NOT NULL DEFAULT 0,   -- 0 = unlimited
    submissions_count    INTEGER NOT NULL DEFAULT 0,
    max_submission_bytes INTEGER NOT NULL,             -- cap per individual submission
    bytes_received       INTEGER NOT NULL DEFAULT 0,   -- lifetime total accepted via this link (informational)
    expires_at           INTEGER NOT NULL,
    revoked_at           INTEGER,
    created_at           INTEGER NOT NULL
);
CREATE INDEX intake_links_space ON intake_links(space_id);

-- wrap_scheme tells the client how wrapped_item_key was wrapped: the normal
-- symmetric AEAD under the space key ('space'), or a sealed box under an
-- intake link's keypair ('intake'). intake_status is NULL for every normal
-- item; only intake-created items are 'pending'/'accepted'/'rejected'.
-- ai_indexable doubles as a general per-item AI opt-out: existing items
-- default to indexable (unchanged behavior); intake submissions are forced
-- to 0 server-side and can only become indexable via an explicit promote.
ALTER TABLE items ADD COLUMN wrap_scheme   TEXT NOT NULL DEFAULT 'space' CHECK (wrap_scheme IN ('space','intake'));
ALTER TABLE items ADD COLUMN intake_status TEXT CHECK (intake_status IN ('pending','accepted','rejected'));
ALTER TABLE items ADD COLUMN intake_link_id TEXT REFERENCES intake_links(id);
ALTER TABLE items ADD COLUMN ai_indexable  INTEGER NOT NULL DEFAULT 1;
