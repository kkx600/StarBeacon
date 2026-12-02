-- +goose Up
CREATE TABLE metering_domains (
 tenant_id text NOT NULL REFERENCES tenants(id), network_domain text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 sensor_id text, registration_id text, interface text NOT NULL,
 effective_at timestamptz NOT NULL, retention_days integer NOT NULL CHECK(retention_days BETWEEN 1 AND 3650),
 PRIMARY KEY(tenant_id,network_domain,revision),
 FOREIGN KEY(tenant_id,sensor_id,registration_id) REFERENCES sensors(tenant_id,id,registration_id),
 CHECK(char_length(network_domain) BETWEEN 1 AND 128),
 CHECK((sensor_id IS NULL AND registration_id IS NULL AND interface='') OR
       (sensor_id IS NOT NULL AND registration_id IS NOT NULL AND octet_length(interface) BETWEEN 1 AND 15))
);
CREATE INDEX metering_domain_history ON metering_domains(tenant_id,network_domain,effective_at DESC,revision DESC);
CREATE INDEX metering_domain_source ON metering_domains(tenant_id,sensor_id,registration_id,interface,effective_at DESC);
ALTER TABLE metering_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE metering_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON metering_domains
 USING (tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK (tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE metering_domains;
