-- Sites that let forwarding rules use their own internet line (ADR-0060).
ALTER TABLE sites ADD COLUMN egress INTEGER NOT NULL DEFAULT 0;
