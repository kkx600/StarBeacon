-- +goose Up
ALTER TABLE packet_archives DROP CONSTRAINT packet_archives_stored_bytes_check;
ALTER TABLE packet_archives ADD CONSTRAINT packet_archives_stored_bytes_check CHECK (stored_bytes BETWEEN 1 AND 4362076160);
ALTER TABLE packet_archive_flow_indexes DROP CONSTRAINT packet_archive_flow_indexes_data_check;
ALTER TABLE packet_archive_flow_indexes ADD CONSTRAINT packet_archive_flow_indexes_data_check CHECK (octet_length(data) BETWEEN 1 AND 2097152);

ALTER TABLE packet_archives
 ADD COLUMN cold_encoding jsonb,
 ADD COLUMN cold_version text NOT NULL DEFAULT '',
 ADD COLUMN cold_migrated_at timestamptz,
 ADD COLUMN warm_removed boolean NOT NULL DEFAULT false,
 ADD CONSTRAINT packet_archive_cold_state CHECK (
  (cold_encoding IS NULL OR jsonb_typeof(cold_encoding)='object') AND
  (cold_version='' AND cold_migrated_at IS NULL AND NOT warm_removed OR
   cold_version<>'' AND cold_migrated_at IS NOT NULL AND cold_encoding IS NOT NULL)
 );
CREATE INDEX packet_archive_cold_candidates ON packet_archives(tenant_id,created_at,id)
 WHERE state='ready' AND NOT warm_removed;

-- +goose Down
DROP INDEX packet_archive_cold_candidates;
ALTER TABLE packet_archives DROP CONSTRAINT packet_archive_cold_state,
 DROP COLUMN warm_removed, DROP COLUMN cold_migrated_at, DROP COLUMN cold_version, DROP COLUMN cold_encoding;
ALTER TABLE packet_archive_flow_indexes DROP CONSTRAINT packet_archive_flow_indexes_data_check;
ALTER TABLE packet_archive_flow_indexes ADD CONSTRAINT packet_archive_flow_indexes_data_check CHECK (octet_length(data) BETWEEN 1 AND 1048576);
ALTER TABLE packet_archives DROP CONSTRAINT packet_archives_stored_bytes_check;
ALTER TABLE packet_archives ADD CONSTRAINT packet_archives_stored_bytes_check CHECK (stored_bytes BETWEEN 1 AND 134217728);
