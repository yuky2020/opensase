-- Verified hardware device keys (ADR-0067). A device without a row has a software key.
CREATE TABLE device_keys (
    device_id     TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id     TEXT NOT NULL,
    protection    TEXT NOT NULL,            -- software, tee or strongbox, as verified
    verified_boot TEXT NOT NULL DEFAULT '', -- empty unless verified
    key_hash      TEXT NOT NULL DEFAULT '', -- SHA-256 of the current public key, hex
    result        TEXT NOT NULL,            -- ok, or why the attestation was refused
    checked_at    INTEGER NOT NULL,
    moved         INTEGER NOT NULL DEFAULT 0 -- 1: the device had a software key before
);
CREATE INDEX device_keys_tenant ON device_keys(tenant_id);
-- Challenges that wait for an attestation, each for one use.
CREATE TABLE attestation_challenges (
    hash       TEXT PRIMARY KEY, -- SHA-256 of the challenge, hex
    subject    TEXT NOT NULL,    -- the provisioning key or the device it was issued for
    expires_at INTEGER NOT NULL
);
CREATE INDEX attestation_challenges_subject ON attestation_challenges(subject);
