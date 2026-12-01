package datasource

import (
	"testing"
	"time"
)

func TestSourceQuotaRefillsIndependentlyAndRetainsOneFullBatchBurst(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	quota := Quota{EventsPerSecond: 1, BytesPerSecond: 256}
	b, allowed := (Bucket{}).Take(quota, now, 500, 2*1024*1024)
	if !allowed || b.Events != 0 || b.Bytes != 0 {
		t.Fatal("低速来源首批应可容纳完整 WAL 批次", b, allowed)
	}
	if _, allowed = b.Take(quota, now.Add(time.Second), 1, 257); allowed {
		t.Fatal("不得仅凭记录额度通过字节超额批次")
	}
	if _, allowed = b.Take(quota, now.Add(time.Second), 2, 256); allowed {
		t.Fatal("不得仅凭字节额度通过记录超额批次")
	}
	if _, allowed = b.Take(quota, now.Add(-time.Second), 1, 1); allowed {
		t.Fatal("回拨时钟不得生成新配额")
	}
	b, allowed = b.Take(quota, now.Add(time.Second), 1, 256)
	if !allowed || b.Events != 0 || b.Bytes != 0 {
		t.Fatal("一秒补充的双额度可精确消费", b, allowed)
	}
}

func TestSourceQualityKeepsMissingTimeAndGapsSeparate(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sourceTime := now.Add(6 * time.Minute)
	q := Quality{}
	p := Position{}
	p.Count(&q, Syslog, Sample{Sequence: 10, Bytes: 100, ObservedAt: now.Add(-time.Minute), Primary: true}, now)
	if q.Clock() != "unknown" || q.Late != 1 || q.MissingTime != 1 || q.SequenceGaps != 0 {
		t.Fatal("缺少原时间和起始序号不能报告时钟或上游丢失", q)
	}
	s := Sample{Sequence: 13, Bytes: 150, ObservedAt: now, SourceTime: &sourceTime, Inferred: true, Primary: true, Secondary: true}
	p.Count(&q, Syslog, s, now)
	p.Count(&q, Syslog, s, now)
	s.Sequence = 11
	p.Count(&q, Syslog, s, now)
	if q.Clock() != "skewed" || q.Records != 3 || q.Bytes != 400 || q.Repeated != 1 || q.OutOfOrder != 1 ||
		q.SequenceGaps != 2 || q.InferredTime != 2 || q.Skewed != 2 || q.MaxOffsetMillis != 360000 || q.MissingSecondary != 1 {
		t.Fatal("接入统计混用了迟到、偏差、跳号和重复口径", q)
	}
	q, p = Quality{}, Position{}
	s.ObservedAt, s.Sequence = sourceTime, 10
	p.Count(&q, EVE, s, sourceTime)
	s.Sequence = 100
	p.Count(&q, EVE, s, sourceTime)
	if q.SequenceGaps != 0 || q.Clock() != "estimated" {
		t.Fatal("跨类型复用的顺序不能推断镜像丢失", q)
	}
}
