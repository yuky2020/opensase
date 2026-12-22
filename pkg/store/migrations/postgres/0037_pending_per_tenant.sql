-- Pending sign-ins are capped per tenant, dropping the oldest first.
CREATE INDEX oidc_pending_tenant ON oidc_pending(tenant_id, expires_at);
CREATE INDEX saml_requests_tenant ON saml_requests(tenant_id, expires_at);
