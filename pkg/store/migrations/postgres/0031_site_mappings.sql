-- Subnet address mapping for routed sites (ADR-0051).
ALTER TABLE sites ADD COLUMN mappings TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN routes TEXT NOT NULL DEFAULT '';
UPDATE sites SET routes = subnets;
