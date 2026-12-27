-- +goose Up
-- 规则正文上限由 900 KiB 提高到 64 MiB，超过任务载荷的正文由采集器凭签名任务下载。
ALTER TABLE rule_packages DROP CONSTRAINT rule_packages_rules_text_check;
ALTER TABLE rule_packages ADD CONSTRAINT rule_packages_rules_text_check CHECK(octet_length(rules_text)<=67108864);
ALTER TABLE rule_release_artifacts DROP CONSTRAINT rule_release_artifacts_rules_text_check;
ALTER TABLE rule_release_artifacts ADD CONSTRAINT rule_release_artifacts_rules_text_check CHECK(octet_length(rules_text)<=67108864);
-- +goose Down
-- 已保存的大规则包保留原文，恢复的约束只限制新写入。
ALTER TABLE rule_release_artifacts DROP CONSTRAINT rule_release_artifacts_rules_text_check;
ALTER TABLE rule_release_artifacts ADD CONSTRAINT rule_release_artifacts_rules_text_check CHECK(octet_length(rules_text)<=921600) NOT VALID;
ALTER TABLE rule_packages DROP CONSTRAINT rule_packages_rules_text_check;
ALTER TABLE rule_packages ADD CONSTRAINT rule_packages_rules_text_check CHECK(octet_length(rules_text)<=921600) NOT VALID;
