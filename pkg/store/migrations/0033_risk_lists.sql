-- Downloaded risk lists (newly registered domains per day, popular sites), shared by all
-- Control Plane replicas: hashes as in categories, sorted.
CREATE TABLE risk_lists (
    name       TEXT NOT NULL,
    day        TEXT NOT NULL,
    hashes     BLOB NOT NULL,
    count      INTEGER NOT NULL,
    fetched_at INTEGER NOT NULL,
    PRIMARY KEY (name, day)
);
