-- Features each Edge reports, separated by spaces (ADR-0069). An older Edge reports none.
ALTER TABLE edge_reports ADD COLUMN features TEXT NOT NULL DEFAULT '';
