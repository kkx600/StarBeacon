-- +goose Up
-- 规则条数随修订保存，列表不必读取数十 MiB 的正文。
ALTER TABLE rule_packages ADD COLUMN rule_count integer CHECK(rule_count>=0);
ALTER TABLE rule_packages NO FORCE ROW LEVEL SECURITY;
UPDATE rule_packages SET rule_count=(SELECT count(*) FROM regexp_split_to_table(rules_text,E'\n') AS line
 WHERE btrim(line,E' \t\r')<>'' AND left(btrim(line,E' \t\r'),1)<>'#');
ALTER TABLE rule_packages FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE rule_packages DROP COLUMN rule_count;
