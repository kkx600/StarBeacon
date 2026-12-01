package agent

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/datasource"
	"google.golang.org/grpc/metadata"
)

func TestSourceDeferralRetainsItsWALAndDeliversOtherSources(t *testing.T) {
	w, err := OpenWAL(filepath.Join(t.TempDir(), "logs.db"), "tenant_logs", "sensor_logs", "registration_logs", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	blocked := logInput(logSourceFixture(t, "tcp"))
	active := blocked
	active.Binding.SourceID = "receiver_other"
	if err := w.AppendSyslogBatch([]SyslogInput{blocked, active, blocked}); err != nil {
		t.Fatal(err)
	}
	mixed, err := w.Next("logs")
	if err != nil || mixed == nil || len(mixed.Records) != 3 {
		t.Fatal("待传批次不完整", err)
	}
	trailer := metadata.Pairs("sb-source-kind", "syslog", "sb-source-key", blocked.Binding.SourceID, "sb-source-reason", "paused")
	key, delay := sourceWait(trailer, mixed)
	if delay <= 0 || key.SourceKey != blocked.Binding.SourceID {
		t.Fatal("没有将明确的退避反馈绑定到批次内的来源", key, delay)
	}
	trailer.Set("sb-source-key", "unrelated")
	if _, delay := sourceWait(trailer, mixed); delay != 0 {
		t.Fatal("批次外来源不得影响待传调度")
	}
	batch, _, err := w.nextEligible("logs", 0, map[datasource.Key]time.Time{key: time.Now().Add(delay)})
	if err != nil || batch == nil || len(batch.Records) != 1 || batch.Records[0].SourceId != active.Binding.SourceID {
		t.Fatal("同一流内的其他来源应可独立交付", batch, err)
	}
	if err := w.BindSyslogRoute(batch, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if err := w.Confirm(batch, acceptedBatch(batch)); err != nil {
		t.Fatal(err)
	}
	after, err := w.Next("logs")
	if err != nil || after == nil || len(after.Records) != 2 || after.Records[0].SourceId != blocked.Binding.SourceID ||
		after.Records[1].SourceId != blocked.Binding.SourceID || after.Records[1].SourceSequence != 2 {
		t.Fatal("被延后的日志未原样保留在本地队列", after, err)
	}
}
