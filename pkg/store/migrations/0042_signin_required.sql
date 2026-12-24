-- New sign-in required by an identity provider event (ADR-0066).
-- signin_since is the time of the event; it has effect while auth_at is not later.
-- signin_pending marks a change that the device's snapshot may not contain yet.
ALTER TABLE devices ADD COLUMN signin_since INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN signin_pending INTEGER NOT NULL DEFAULT 0;
CREATE INDEX devices_signin_pending ON devices(tenant_id) WHERE signin_pending = 1;

-- The events that require a new sign-in, and the pause of the safety brake. The brake counts
-- only events with an ID above brake_after.
ALTER TABLE tenant_signals ADD COLUMN react_session INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenant_signals ADD COLUMN react_credential INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenant_signals ADD COLUMN paused_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenant_signals ADD COLUMN brake_after INTEGER NOT NULL DEFAULT 0;
