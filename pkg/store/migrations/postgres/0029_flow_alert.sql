-- Suricata IPS alert metadata on flow records (ADR-0046).
ALTER TABLE flows ADD COLUMN alert TEXT;
