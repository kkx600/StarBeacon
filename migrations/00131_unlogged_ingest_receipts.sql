-- +goose Up
-- 回执只用来避免重发的批次重复计数，保留 30 分钟，每批插入并更新一次。它的主键是随机的，写日志时会占去数据库约一半的日志量。
-- 数据库异常退出后这张表会清空，届时重发的批次在来源质量中多计一次，事件按标识幂等写入，不受影响。
ALTER TABLE ingest_source_receipts SET UNLOGGED;
-- +goose Down
ALTER TABLE ingest_source_receipts SET LOGGED;
