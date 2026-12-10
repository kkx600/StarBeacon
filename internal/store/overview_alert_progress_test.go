package store

import (
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
)

func TestAlertProgressRequiresContinuousSearchableDeclarations(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	middle, end := start.Add(time.Hour), start.Add(2*time.Hour)
	w := analytics.Window{Start: start, End: end}
	first := sourceDeclaration{Window: analytics.Window{Start: start, End: middle}, ids: []string{"first"}}
	last := sourceDeclaration{Window: analytics.Window{Start: middle, End: end}, ids: []string{"last"}}
	source := &expectedAlertSource{SourceProgress: analytics.SourceProgress{ID: "s", Name: "隔离源"}, spans: []analytics.Window{w}, periods: []sourceDeclaration{first, last}}
	verify := func(total, state string, found map[string]time.Time) *analytics.AlertProgress {
		t.Helper()
		got := summarizeAlertProgress(w, total, []*expectedAlertSource{source}, found)
		if got.State != state || !got.Valid() {
			t.Fatalf("期望 %s，实际 %+v", state, got)
		}
		return got
	}
	p := verify("2", "pending", map[string]time.Time{"first": start})
	if len(p.Pending) != 1 || !p.Pending[0].ConfirmedThrough.Equal(middle) || !p.Pending[0].DeclaredThrough.Equal(end) {
		t.Fatal("接收与可检索位置混淆", p.Pending)
	}
	all := map[string]time.Time{"first": start, "last": middle}
	verify("2", "pending", map[string]time.Time{"first": start, "unlisted": middle})
	verify("2", "complete", all)
	verify("3", "unlisted", all)
	source.periods[1].Start = middle.Add(time.Microsecond)
	verify("2", "pending", all)
	source.periods = []sourceDeclaration{{Window: w, ids: []string{}, conflict: true}}
	verify("0", "pending", nil)
	source.periods[0].conflict = false
	verify("0", "complete", nil)
	source.spans = []analytics.Window{{Start: middle, End: end}}
	verify("0", "unmonitored", nil)
}
