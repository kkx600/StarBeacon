-- +goose Up
ALTER TABLE alert_triage_jobs
 ADD COLUMN reserved_cost_micros bigint NOT NULL DEFAULT 0 CHECK(reserved_cost_micros>=0),
 ADD COLUMN cost_currency text CHECK(cost_currency ~ '^[A-Z]{3}$');

-- +goose Down
ALTER TABLE alert_triage_jobs DROP COLUMN cost_currency, DROP COLUMN reserved_cost_micros;
