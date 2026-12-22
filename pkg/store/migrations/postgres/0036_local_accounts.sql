-- Local accounts with password and TOTP (ADR-0061).
CREATE TABLE local_accounts (
    user_id           TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    tenant_id         TEXT NOT NULL,
    portal_role       TEXT NOT NULL DEFAULT '',
    devices           BIGINT NOT NULL DEFAULT 0,
    allowed_cidrs     TEXT NOT NULL DEFAULT '[]',
    allowed_countries TEXT NOT NULL DEFAULT '[]',
    password_hash     TEXT NOT NULL DEFAULT '',
    totp_secret       BYTEA,
    totp_pending      BYTEA,
    totp_last_step    BIGINT NOT NULL DEFAULT 0,
    setup_hash        BYTEA,
    setup_expires     BIGINT NOT NULL DEFAULT 0,
    failed            BIGINT NOT NULL DEFAULT 0,
    locked_until      BIGINT NOT NULL DEFAULT 0,
    disabled          BIGINT NOT NULL DEFAULT 0,
    created_at        BIGINT NOT NULL DEFAULT 0,
    updated_at        BIGINT NOT NULL DEFAULT 0,
    last_login        BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX local_accounts_tenant ON local_accounts(tenant_id);
CREATE UNIQUE INDEX local_accounts_setup_hash ON local_accounts(setup_hash) WHERE setup_hash IS NOT NULL;

ALTER TABLE admin_tokens ADD COLUMN local_user_id TEXT NOT NULL DEFAULT '';
CREATE INDEX admin_tokens_local_user ON admin_tokens(local_user_id);
