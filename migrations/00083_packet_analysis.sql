-- +goose Up
CREATE TABLE packet_analysis_jobs (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id text NOT NULL,
  actor_id text NOT NULL,
  actor_revision bigint NOT NULL,
  request_hash text NOT NULL,
  input jsonb NOT NULL,
  source jsonb NOT NULL,
  state text NOT NULL CHECK(state IN ('queued','running','completed','failed','cancelled')),
  code text NOT NULL DEFAULT '',
  river_job_id bigint NOT NULL UNIQUE,
  attempt integer NOT NULL DEFAULT 0,
  hits integer NOT NULL DEFAULT 0 CHECK(hits BETWEEN 0 AND 1000000),
  direction_timing jsonb NOT NULL DEFAULT '[]',
  session_qualification jsonb NOT NULL DEFAULT 'null',
  artifact_sha256 text NOT NULL DEFAULT '',
  artifact_bytes bigint NOT NULL DEFAULT 0 CHECK(artifact_bytes BETWEEN 0 AND 104857600),
  artifact_version text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  result_until timestamptz NOT NULL,
  hold_until timestamptz,
  PRIMARY KEY(tenant_id,id),
  CHECK(state<>'completed' OR (length(artifact_sha256)=64 AND artifact_bytes>0 AND artifact_version<>''))
);
CREATE INDEX packet_analysis_owner ON packet_analysis_jobs(tenant_id,actor_id,created_at DESC,id DESC);
CREATE INDEX packet_analysis_cleanup ON packet_analysis_jobs(tenant_id,result_until,id);

CREATE TABLE packet_analysis_frames (
  tenant_id text NOT NULL,
  job_id text NOT NULL,
  ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 10000000),
  result jsonb NOT NULL,
  PRIMARY KEY(tenant_id,job_id,ordinal),
  FOREIGN KEY(tenant_id,job_id) REFERENCES packet_analysis_jobs(tenant_id,id) ON DELETE CASCADE
);

CREATE TABLE packet_analysis_downloads (
  tenant_id text NOT NULL,
  job_id text NOT NULL,
  secret_hash text NOT NULL,
  artifact_sha256 text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY(tenant_id,job_id,secret_hash),
  FOREIGN KEY(tenant_id,job_id) REFERENCES packet_analysis_jobs(tenant_id,id) ON DELETE CASCADE
);

CREATE TABLE packet_analysis_derivations (
  tenant_id text NOT NULL,
  job_id text NOT NULL,
  ordinal integer NOT NULL,
  id text NOT NULL,
  record jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(tenant_id,job_id,ordinal,id),
  FOREIGN KEY(tenant_id,job_id,ordinal) REFERENCES packet_analysis_frames(tenant_id,job_id,ordinal) ON DELETE CASCADE
);

ALTER TABLE packet_analysis_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE packet_analysis_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY packet_analysis_job_scope ON packet_analysis_jobs
  USING(tenant_id=current_setting('starbeacon.tenant_id',true))
  WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE packet_analysis_frames ENABLE ROW LEVEL SECURITY;
ALTER TABLE packet_analysis_frames FORCE ROW LEVEL SECURITY;
CREATE POLICY packet_analysis_frame_scope ON packet_analysis_frames
  USING(tenant_id=current_setting('starbeacon.tenant_id',true))
  WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE packet_analysis_downloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE packet_analysis_downloads FORCE ROW LEVEL SECURITY;
CREATE POLICY packet_analysis_download_scope ON packet_analysis_downloads
  USING(tenant_id=current_setting('starbeacon.tenant_id',true))
  WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE packet_analysis_derivations ENABLE ROW LEVEL SECURITY;
ALTER TABLE packet_analysis_derivations FORCE ROW LEVEL SECURITY;
CREATE POLICY packet_analysis_derivation_scope ON packet_analysis_derivations
  USING(tenant_id=current_setting('starbeacon.tenant_id',true))
  WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
-- +goose Down
DROP TABLE packet_analysis_derivations;
DROP TABLE packet_analysis_downloads;
DROP TABLE packet_analysis_frames;
DROP TABLE packet_analysis_jobs;
