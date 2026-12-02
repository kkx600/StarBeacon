-- +goose Up
ALTER TABLE model_capability_checks
 ADD COLUMN purpose text NOT NULL DEFAULT 'connection' CHECK(purpose IN ('connection','structured','tool','stream','domain')),
 ADD COLUMN input_sha256 text NOT NULL DEFAULT '' CHECK(input_sha256='' OR input_sha256 ~ '^[a-f0-9]{64}$');
CREATE INDEX model_probe_latest ON model_capability_checks(tenant_id,provider_id,provider_revision,purpose,created_at DESC,id DESC);

-- +goose Down
DROP INDEX model_probe_latest;
ALTER TABLE model_capability_checks DROP COLUMN input_sha256, DROP COLUMN purpose;
