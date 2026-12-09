package qualityevent

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
)

func TestSiteSamplingDurableComparableRecovery(t *testing.T) {
	now := time.Now().UTC()
	packet, dropped, missed := "40", "0", "2"
	carrier := true
	h := model.HostHealth{ObservedAt: now, Capture: json.RawMessage(`{"managed":true,"interfaces":["mirror0"]}`), NetworkInterfaces: []model.NetworkInterface{{Name: "mirror0", Index: 2, MAC: "aa:bb:cc:dd:ee:01", Up: true, Carrier: &carrier, RXPackets: &packet, RXDropped: &dropped, RXMissed: &missed}}}
	var state SiteState
	step := func() (SiteObservation, Signal, bool) {
		stateNext, o, s, alert := ObserveSite("reg", "出口", h, state, h.ObservedAt)
		encoded, err := json.Marshal(stateNext)
		if err != nil || json.Unmarshal(encoded, &state) != nil {
			t.Fatal("采样游标未能持久往返", err)
		}
		return o, s, alert
	}
	check := func(o SiteObservation, reason string, measured, affected uint8) {
		t.Helper()
		if !slices.ContainsFunc(o.Samples, func(c SiteCheck) bool { return c.Reason == reason && c.Measured == measured && c.Affected == affected }) {
			t.Fatalf("缺少 %s 可比采样 %d/%d：%+v", reason, measured, affected, o.Samples)
		}
	}
	o, _, notify := step()
	if notify {
		t.Fatal("健康基线发送运维提醒")
	}
	check(o, "mirror_source_missing", 1, 0)
	if len(o.Samples) != 1 {
		t.Fatal("单份网卡计数推断了增量")
	}
	next := func() { h.ObservedAt = h.ObservedAt.Add(15 * time.Second) }
	next()
	d1 := "3"
	h.NetworkInterfaces[0].RXDropped = &d1
	o, s, notify := step()
	check(o, "driver_drops", 3, 1)
	if !notify {
		t.Fatal("真实丢包未保留原质量提醒")
	}
	e, err := NewSite("tenant", "sensor", "reg", o, s, h.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(e.Document())
	if err != nil || !decoded.Site.Tracked || len(decoded.Site.Samples) == 0 {
		t.Fatal("丢包采样和质量通知未共同持久化", err)
	}
	next()
	h.NetworkInterfaces[0].RXDropped = nil
	o, _, _ = step()
	if slices.ContainsFunc(o.Samples, func(c SiteCheck) bool { return c.Reason == "driver_drops" && c.Measured&1 != 0 }) {
		t.Fatal("将缺失驱动指标确认为恢复")
	}
	next()
	h.NetworkInterfaces[0].RXDropped = &d1
	step()
	next()
	p2 := "42"
	h.NetworkInterfaces[0].RXPackets = &p2
	o, _, notify = step()
	if notify {
		t.Fatal("正常回读产生异常通知")
	}
	check(o, "driver_drops", 3, 0)
	check(o, "mirror_input_idle", 1, 0)
	s = o.SampleSignal()
	e, err = NewSite("tenant", "sensor", "reg", o, s, h.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	if e.Document().Event.Dataset != SiteSampleDataset {
		t.Fatal("正常回读混入异常通知查询")
	}
	if _, err := Decode(e.Document()); err != nil {
		t.Fatal(err)
	}
	e.Site.Samples[0].Affected = 8
	if e.Validate() == nil {
		t.Fatal("接受了未测指标的异常")
	}
	next()
	o, _, _ = step()
	if len(o.Samples) != 0 {
		t.Fatal("相同区间每次心跳重复持久化", o.Samples)
	}
	h.NetworkInterfaces = nil
	next()
	o, _, _ = step()
	if len(o.Samples) != 0 {
		t.Fatal("网卡清单缺测产生状态变化")
	}
}
