-- Per-tenant client update notice and Windows auto-update settings (ADR-0043).
ALTER TABLE tenants ADD COLUMN client_recommended_version TEXT NOT NULL DEFAULT '';
ALTER TABLE tenants ADD COLUMN client_auto_update TEXT NOT NULL DEFAULT 'off';
