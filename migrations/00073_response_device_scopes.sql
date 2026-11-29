-- +goose Up
CREATE TABLE response_device_scopes (
 tenant_id text NOT NULL REFERENCES tenants(id),
 sensor_id text NOT NULL,
 connector_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 1000000),
 registration_id text NOT NULL,
 device_id text NOT NULL,
 config_sha256 text NOT NULL CHECK(config_sha256 ~ '^[a-f0-9]{64}$'),
 network_domain text NOT NULL CHECK(octet_length(network_domain) BETWEEN 1 AND 128),
 observer_sensor_id text NOT NULL,
 observer_registration_id text NOT NULL,
 updated_by text NOT NULL REFERENCES users(id),
 PRIMARY KEY(tenant_id,sensor_id,connector_id),
 FOREIGN KEY(tenant_id,sensor_id) REFERENCES sensors(tenant_id,id),
 FOREIGN KEY(tenant_id,observer_sensor_id) REFERENCES sensors(tenant_id,id)
);
ALTER TABLE response_device_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_device_scopes FORCE ROW LEVEL SECURITY;
CREATE POLICY response_device_scope ON response_device_scopes
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE response_device_scopes;
