-- Last Suricata IPS state reported by each Edge (ADR-0046).
ALTER TABLE edge_reports ADD COLUMN ips TEXT NOT NULL DEFAULT '';
