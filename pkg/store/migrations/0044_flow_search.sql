-- Event search (ADR-0070).
-- domain_rev is the destination domain with its labels reversed ("com.example.www."), so that
-- a domain and its subdomains are one index range. NULL: the row is not indexed yet, and
-- blocked and kind are not set either (IndexFlows).
ALTER TABLE flows ADD COLUMN domain_rev TEXT;
ALTER TABLE flows ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE flows ADD COLUMN kind TEXT NOT NULL DEFAULT '';
-- Every SQLite index entry ends with the row ID, which orders the events of one second.
CREATE INDEX flows_time ON flows(tenant_id, start);
CREATE INDEX flows_device ON flows(tenant_id, device_id, start);
CREATE INDEX flows_domain ON flows(tenant_id, domain_rev, start) WHERE domain_rev <> '';
CREATE INDEX flows_blocked ON flows(tenant_id, start) WHERE blocked = 1;
CREATE INDEX flows_kind ON flows(tenant_id, kind, start) WHERE kind <> '';
CREATE INDEX flows_unindexed ON flows(tenant_id, start) WHERE domain_rev IS NULL;
