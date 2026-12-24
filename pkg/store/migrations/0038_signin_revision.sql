-- A new random value on every save of the sign-in settings, so a save can require that nobody
-- changed them since they were read. '0' stands for settings saved before this column existed.
ALTER TABLE tenant_oidc ADD COLUMN revision TEXT NOT NULL DEFAULT '0';
ALTER TABLE tenant_saml ADD COLUMN revision TEXT NOT NULL DEFAULT '0';
