package analytics

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/detectionquality"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
)

func TestCollectionAnomaliesAsOfSeparatesLegacyAndRecovery(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	q := CollectionQuery{Window: Window{Start: start, End: start.Add(time.Hour)}}
	if !q.Normalize(start.Add(2 * time.Hour)) {
		t.Fatal("合法查询无效")
	}
	bad := q
	bad.Page = 2
	if bad.Normalize(start.Add(2 * time.Hour)) {
		t.Fatal("翻页缺少快照")
	}
	sample := func(id string, at time.Time, checks ...qualityevent.SiteCheck) qualityevent.Event {
		return qualityevent.Event{TenantID: "tenant", SensorID: "sensor", RegistrationID: "reg", CreatedAt: at, ID: id, Site: &qualityevent.SiteObservation{ObservedAt: at, Tracked: checks != nil, Samples: checks, Issues: []qualityevent.SiteIssue{{Interface: "eth0", Reason: "driver_drops"}}}}
	}
	check := qualityevent.SiteCheck{Interface: "eth0", Reason: "driver_drops", PortID: strings.Repeat("f", 64), Measured: 3, Affected: 1}
	legacy := sample("old", start.Add(-3*time.Hour))
	reminder := sample("old_reminder", start.Add(-2*time.Hour))
	early := sample("positive", start.Add(-time.Hour), check)
	gap := check
	gap.Measured = 2
	gap.Affected = 0
	missing := sample("missing", start.Add(15*time.Minute), gap)
	clear := check
	clear.Affected = 0
	end := sample("clear", q.End, clear)
	other := early
	other.TenantID = "other"
	untracked := legacy
	untracked.SensorID = "old_probe"
	untracked.ID = "separate"
	events := []qualityevent.Event{end, missing, early, other, legacy, reminder, untracked}
	page := collectionTestPage(q, "tenant", slices.Clone(events))
	if !page.Observed || page.Open != 1 || page.Unverified != 1 || page.Recovered != 0 || len(page.Items) != 1 || !page.Items[0].Started.Equal(legacy.CreatedAt) || !page.Items[0].Confirmed.Equal(early.CreatedAt) {
		t.Fatal(page)
	}
	before := q
	before.End = early.CreatedAt
	before.Start = legacy.CreatedAt.Add(-time.Hour)
	before.Queue = "unverified"
	old := collectionTestPage(before, "tenant", slices.Clone(events))
	if old.Observed || old.Open != 0 || old.Unverified != 2 {
		t.Fatal("新观测回填了旧期末", old)
	}
	q.Queue = "recovered"
	q.End = q.End.Add(time.Nanosecond)
	recovered := collectionTestPage(q, "tenant", slices.Clone(events))
	if recovered.Open != 0 || recovered.Recovered != 1 || len(recovered.Items) != 1 || recovered.Items[0].LastEvidence != "clear" || recovered.Items[0].ID != page.Items[0].ID {
		t.Fatal(recovered)
	}
	later := sample("again", end.CreatedAt.Add(time.Second), check)
	q.End = q.End.Add(time.Minute)
	q.Queue = "open"
	again := collectionTestPage(q, "tenant", append(events, later))
	if again.Open != 1 || again.Recovered != 1 || again.Items[0].ID == page.Items[0].ID {
		t.Fatal("再次发生未形成新的异常", again)
	}
	blank := collectionTestPage(q, "none", events)
	if blank.Observed || blank.Open+blank.Recovered+blank.Unverified != 0 {
		t.Fatal(blank)
	}
}
func TestCollectionNativeIntervalsPreserveRunAndMeasurement(t *testing.T) {
	now := time.Now().UTC()
	w := Window{Start: now.Add(-time.Hour), End: now}
	q := CollectionQuery{Window: w, Page: 1, Limit: 10, Queue: "open"}
	e := func(id, run, reason string, seconds int, delta *string) qualityevent.Event {
		at := now.Add(time.Duration(seconds) * time.Second)
		return qualityevent.Event{ID: id, TenantID: "t", SensorID: "s", RegistrationID: "r", CreatedAt: at, Report: detectionquality.Report{State: "observed", EngineRunID: run, ConfigSHA256: strings.Repeat("a", 64), SampledAt: &at, Counters: []detectionquality.Counter{{Key: reason, Layer: "capture", Kind: "counter", Delta: delta}}}}
	}
	zero, one := "0", "1"
	events := []qualityevent.Event{e("a", "run", "capture.errors", -55, &one), e("b", "run", "capture.errors", -48, nil), e("c", "new", "capture.errors", -45, &zero)}
	policy := e("policy", "run", "detect.alerts_suppressed", -30, &one)
	policy.Report.Counters[0].Layer = "policy"
	events = append(events, policy)
	page := collectionTestPage(q, "t", events)
	if page.Open != 1 || page.Recovered != 0 || page.Items[0].LastEvidence != "a" {
		t.Fatal("缺测、新引擎或策略改变了异常", page)
	}
	events = append(events, e("back", "run", "capture.errors", -5, &zero))
	page = collectionTestPage(q, "t", events)
	if page.Open != 0 || page.Recovered != 1 {
		t.Fatal(page)
	}
}

func collectionTestPage(q CollectionQuery, tenant string, events []qualityevent.Event) CollectionPage {
	var r CollectionReadings
	for _, e := range events {
		r.Add(e, tenant, q.End)
	}
	return r.Page(q, tenant)
}
