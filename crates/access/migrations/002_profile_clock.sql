-- Version 1 did not store the UTC time used for pruning. The last successful
-- transaction left a nonce expiring at or after its server time. Its expiry
-- is a conservative floor until the clock catches up (at most two windows).
ALTER TABLE control ADD COLUMN profile_time INTEGER NOT NULL DEFAULT 0 CHECK(profile_time >= 0);
UPDATE control SET profile_time = COALESCE((SELECT MAX(valid_until) FROM profile_nonces), 0);
CREATE TABLE network (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    uuid TEXT UNIQUE NOT NULL
) STRICT;
PRAGMA user_version = 2;
