-- The device completes a step-up sign-in with a one-time code (ADR-0048). Set at the first one;
-- from then on the Control Plane starts no other kind of sign-in for the device.
ALTER TABLE devices ADD COLUMN reauth_code INTEGER NOT NULL DEFAULT 0;
