-- +goose Up
-- 解析预算用完时保留已处理的报文，并记录停止原因和输入序号。
ALTER TABLE packet_analysis_jobs ADD COLUMN result_limit jsonb NOT NULL DEFAULT 'null';
ALTER TABLE packet_analysis_jobs DROP CONSTRAINT packet_analysis_jobs_artifact_bytes_check;
ALTER TABLE packet_analysis_jobs ADD CONSTRAINT packet_analysis_jobs_artifact_bytes_check CHECK(artifact_bytes BETWEEN 0 AND 314572800);
-- +goose Down
ALTER TABLE packet_analysis_jobs DROP CONSTRAINT packet_analysis_jobs_artifact_bytes_check;
ALTER TABLE packet_analysis_jobs ADD CONSTRAINT packet_analysis_jobs_artifact_bytes_check CHECK(artifact_bytes BETWEEN 0 AND 104857600) NOT VALID;
ALTER TABLE packet_analysis_jobs DROP COLUMN result_limit;
