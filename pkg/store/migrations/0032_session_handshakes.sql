-- Last WireGuard handshake per Edge session, to locate devices on the backbone (ADR-0050).
ALTER TABLE edge_sessions ADD COLUMN handshake_at INTEGER NOT NULL DEFAULT 0;
