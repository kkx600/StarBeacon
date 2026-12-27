package qualityevent

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
)

func TestSiteInputSeparatesMissingIdleAndDriverLoss(t *testing.T) {
	now := time.Now().UTC()
	host := model.HostHealth{ObservedAt: now, Capture: json.RawMessage(`{"managed":true,"interfaces":["mirror0","mirror1"]}`)}
	packets, dropped := "27", "0"
	host.NetworkInterfaces = []model.NetworkInterface{{Name: "mirror0", Index: 2, Up: true, RXPackets: &packets, RXDropped: &dropped}}
	state, observation, signal, emit := ObserveSite("reg_owned", "办公出口", host, SiteState{}, now)
	if !emit || signal.Kind != SiteInput || len(observation.Issues) != 1 || observation.Issues[0].Reason != "mirror_source_missing" {
		t.Fatalf("没有识别缺失的镜像网卡：%+v", observation)
	}
	e, err := NewSite("tenant_owned", "probe_owned", "reg_owned", observation, signal, now)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := Decode(e.Document()); err != nil || decoded.Site.Site != "办公出口" {
		t.Fatal("站点事件未完整往返", err)
	}
	if _, _, _, emit := ObserveSite("reg_owned", "办公出口", host, state, now); emit {
		t.Fatal("同一观测不应重复发送")
	}
	host.NetworkInterfaces = append(host.NetworkInterfaces, model.NetworkInterface{Name: "mirror1", Index: 3, Up: true})
	newDrops := "3"
	host.NetworkInterfaces[0].RXDropped = &newDrops
	now = now.Add(15 * time.Second)
	host.ObservedAt = now
	state, observation, _, emit = ObserveSite("reg_owned", "办公出口", host, state, now)
	if !emit || len(observation.Issues) != 1 || observation.Issues[0].Reason != "driver_drops" {
		t.Fatalf("驱动丢包证据不正确：%+v", observation)
	}
	for i := 2; i <= 4; i++ {
		now = now.Add(15 * time.Second)
		host.ObservedAt = now
		state, observation, _, emit = ObserveSite("reg_owned", "办公出口", host, state, now)
		if emit != (i == 4) || i == 4 && observation.Issues[0].Reason != "mirror_input_idle" {
			t.Fatalf("空闲窗口判断错误：%d %+v", i, observation)
		}
	}
	reset := "0"
	host.ObservedAt = now.Add(15 * time.Second)
	host.NetworkInterfaces[0].RXPackets = &reset
	_, observation, _, emit = ObserveSite("reg_owned", "办公出口", host, state, host.ObservedAt)
	if emit || len(observation.Issues) != 0 {
		t.Fatal("计数复位不能产生镜像断流判断")
	}
}

func TestIntermittentDriverDropsFormOneEpisode(t *testing.T) {
	now := time.Now().UTC()
	var packets, dropped uint64 = 1000, 0
	state := SiteState{}
	observe := func(seconds int, drops uint64) bool {
		now = now.Add(time.Duration(seconds) * time.Second)
		packets, dropped = packets+100, dropped+drops
		rx, lost := strconv.FormatUint(packets, 10), strconv.FormatUint(dropped, 10)
		host := model.HostHealth{ObservedAt: now, Capture: json.RawMessage(`{"managed":true,"interfaces":["mirror0"]}`),
			NetworkInterfaces: []model.NetworkInterface{{Name: "mirror0", Index: 2, Up: true, RXPackets: &rx, RXDropped: &lost}}}
		next, _, _, emit := ObserveSite("reg_owned", "办公出口", host, state, now)
		state = next
		return emit
	}
	emitted := 0
	for i := range 12 {
		if observe(10, uint64(i%2)*5) {
			emitted++
		}
	}
	if emitted != 1 {
		t.Fatal("间歇丢包没有合并", emitted)
	}
	for range 32 {
		observe(10, 0)
	}
	if !observe(10, 5) {
		t.Fatal("恢复正常后再次丢包没有记录")
	}
}
