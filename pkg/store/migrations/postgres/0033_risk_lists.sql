-- Downloaded risk lists (newly registered domains per day, popular sites), shared by all
-- Control Plane replicas: hashes as in categories, sorted.
CREATE TABLE risk_lists (
    name       TEXT NOT NULL,
    day        TEXT NOT NULL,
    hashes     BYTEA NOT NULL,
    count      BIGINT NOT NULL,
    fetched_at BIGINT NOT NULL,
    PRIMARY KEY (name, day)
);
