-- Per-tenant data retention overrides in days (ADR-0039); 0 means the Control Plane default.
ALTER TABLE tenants ADD COLUMN flow_retention_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN experience_retention_days INTEGER NOT NULL DEFAULT 0;
