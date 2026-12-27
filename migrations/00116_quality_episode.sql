-- +goose Up
-- 同一次持续限制中已报告的原因与开始无增量的时间，用于合并重复的质量事件。
ALTER TABLE sensor_quality_cursors ADD COLUMN episode jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE sensor_quality_cursors DROP COLUMN episode;
