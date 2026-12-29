package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
)

func eveLine(kind string, n int) string {
	return fmt.Sprintf(`{"timestamp":"2026-12-30T01:02:03.000001+0000","event_type":%q,"flow_id":%d,"src_ip":"192.0.2.7","dest_ip":"198.51.100.9"}`+"\n", kind, n)
}

func TestOverloadKeepsAlertsAndAdvancesTheSource(t *testing.T) {
	w, r, path := readerFor(t, 64<<20)
	var body strings.Builder
	alerts, others := 0, 0
	for i := range 9000 {
		switch {
		case i%1000 == 7:
			body.WriteString(eveLine("alert", i))
			alerts++
		case i == 100:
			body.WriteString(eveLine("stats", i))
			alerts++
		case i == 200:
			body.WriteString("不是 JSON\n")
			alerts++
		default:
			body.WriteString(eveLine([]string{"dns", "flow", "http"}[i%3], i))
			others++
		}
	}
	if err := os.WriteFile(path, []byte(body.String()), 0600); err != nil {
		t.Fatal(err)
	}
	busy, skipped := true, 0
	r.Overloaded, r.Skipped = func() bool { return busy }, func(n int) { skipped += n }
	if err := r.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, _, _ := w.Stats()
	source, _ := w.Source()
	if int(pending) != alerts || skipped != others || source.Offset != uint64(body.Len()) {
		t.Fatal("过载时没有保留全部告警，或读取位置没有推进", pending, alerts, skipped, others, source.Offset, body.Len())
	}
	// 只有协议记录时也要推进位置，重启后不会重读已经跳过的内容。
	extra := strings.Repeat(eveLine("dns", 1), 50)
	appendFile(t, path, extra)
	if err := r.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if source, _ = w.Source(); source.Offset != uint64(body.Len()+len(extra)) || skipped != others+50 {
		t.Fatal("没有事件需要保存时读取位置没有落盘", source.Offset, skipped)
	}
	busy = false
	appendFile(t, path, eveLine("dns", 2))
	if err := r.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := w.Stats(); int(n) != alerts+1 || skipped != others+50 {
		t.Fatal("恢复后没有继续保存协议记录", n, skipped)
	}
}

func appendFile(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOverloadSwitchesWithMargin(t *testing.T) {
	w, _, _ := readerFor(t, 1000)
	s := &CaptureSupervisor{}
	o := &overload{wal: w, capture: s}
	for _, step := range []struct {
		spool int
		want  bool
		why   string
	}{{0, false, "没有积压"}, {49, false, "暂存不到一半"}, {50, true, "暂存过半"}, {30, true, "还没有降到四分之一"}, {24, false, "已经回落"}, {49, false, "回落后重新增长"}, {90, true, "再次过半"}} {
		s.state.SpoolBytes, s.state.SpoolBudget = strconv.Itoa(step.spool), "100"
		if o.Active() != step.want || w.Health(context.Background(), t.TempDir()+"/x").Errors == nil {
			t.Error(step.why, step)
		}
		reported := strings.Contains(strings.Join(w.Health(context.Background(), t.TempDir()+"/x").Errors, ","), recordsSkipped)
		if reported != step.want {
			t.Error("平台没有得知当前状态", step.why)
		}
	}
	if (&CaptureSupervisor{}).spoolShare() != 0 {
		t.Error("额度未知时不应判定过载")
	}
}

// 平台中断时协议记录不能占满本地队列，告警仍要能保存。
func TestQueueKeepsRoomForAlerts(t *testing.T) {
	w, r, path := readerFor(t, 100_000)
	appendFile(t, path, strings.Repeat(eveLine("dns", 1), 5000))
	for range 3 {
		_ = r.Poll(t.Context())
	}
	_, used, _ := w.Stats()
	if used > 90_000 {
		t.Fatal("协议记录占用了留给告警的空间", used)
	}
	template := func(kind, stream string) Entry {
		return Entry{Stream: stream, Route: "route_test", Record: &sensorv1.EventRecord{EventType: kind, Payload: []byte(eveLine(kind, 2))}}
	}
	fill := 0
	for w.AppendBatch(r.source, []Entry{template("dns", "context")}) == nil {
		if fill++; fill > 1000 {
			t.Fatal("协议记录没有上限")
		}
	}
	if _, used, _ = w.Stats(); used > 90_000 || used < 80_000 {
		t.Fatal("协议记录的上限不是九成", used)
	}
	for _, entry := range []Entry{template("alert", "alerts"), template("stats", "context")} {
		if err := w.AppendBatch(r.source, []Entry{entry}); err != nil {
			t.Error("队列到九成后告警或引擎统计不能保存", entry.Record.EventType, err)
		}
	}
	for n := 0; ; n++ {
		if err := w.AppendBatch(r.source, []Entry{template("alert", "alerts")}); err != nil {
			if !errors.Is(err, ErrWALFull) || n == 0 {
				t.Error("告警的上限不正确", n, err)
			}
			break
		}
	}
}
