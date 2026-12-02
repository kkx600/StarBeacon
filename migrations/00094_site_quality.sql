-- +goose Up
ALTER TABLE sensors ADD COLUMN site_quality_state jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(site_quality_state)='object');

-- +goose Down
ALTER TABLE sensors DROP COLUMN site_quality_state;
