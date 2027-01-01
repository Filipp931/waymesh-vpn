-- The control revision counts committed authorization changes only.
CREATE TABLE control (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    revision INTEGER NOT NULL CHECK(revision >= 0)
) STRICT;
INSERT INTO control VALUES (1, 0);

CREATE TABLE owner (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    password_phc TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    blocked_until INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY CHECK(length(token_hash) = 32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at > created_at)
) STRICT;
CREATE INDEX session_expiry ON sessions(expires_at);

CREATE TABLE groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    policy_group TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE people (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    group_id TEXT NOT NULL REFERENCES groups(id),
    membership_version INTEGER NOT NULL CHECK(membership_version > 0),
    updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX people_by_group ON people(group_id);

CREATE TABLE invites (
    id TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE CHECK(length(token_hash) = 32),
    person_id TEXT NOT NULL REFERENCES people(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at > created_at),
    cancelled_at INTEGER
) STRICT;
CREATE INDEX invitations_by_person ON invites(person_id);

-- The UNIQUE reference consumes the invite atomically with device creation.
-- Keep terminal rows to reject old requests, revoked keys and invite replays.
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    invite_id TEXT NOT NULL UNIQUE REFERENCES invites(id),
    request_id TEXT NOT NULL UNIQUE,
    claim_hash BLOB NOT NULL CHECK(length(claim_hash) = 32),
    public_key BLOB NOT NULL UNIQUE CHECK(length(public_key) = 32),
    model TEXT NOT NULL,
    os TEXT NOT NULL,
    peer_ip TEXT NOT NULL,
    requested_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected', 'revoked')),
    updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE profile_nonces (
    device_id TEXT NOT NULL REFERENCES devices(id),
    nonce TEXT NOT NULL,
    valid_until INTEGER NOT NULL,
    PRIMARY KEY (device_id, nonce)
) STRICT;
CREATE INDEX nonce_expiry ON profile_nonces(valid_until);

PRAGMA application_id = 0x574D4143;
PRAGMA user_version = 1;
