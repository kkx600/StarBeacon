package platform

import (
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/geoip"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestSummarizeOriginsGroupsExternalRegions(t *testing.T) {
	database, err := geoip.Open("../../deploy/production/geoip/ip2region_v4.xdb")
	if err != nil {
		t.Fatal(err)
	}
	input := store.AlertEndpoints{Total: 30, Complete: true, Sources: []store.AddressCount{{Address: "192.168.1.8", Count: 20}, {Address: "8.8.8.8", Count: 4}},
		Targets: []store.AddressCount{{Address: "114.114.114.114", Count: 9}, {Address: "::ffff:114.114.114.114", Count: 2}, {Address: "192.168.1.9", Count: 1}, {Address: "bad", Count: 1}}}
	got := summarizeOrigins(input, database)
	if len(got.Sources) != 2 || got.Sources[0].Public || got.Sources[0].Location != nil || got.Sources[1].Location == nil || len(got.Targets) != 3 {
		t.Fatal("来源与目标不正确", got)
	}
	if len(got.Regions) != 2 || got.Regions[0].Province != "江苏省" || got.Regions[0].Count != 11 || got.Regions[1].Code != "US" || got.Regions[1].Province != "" {
		t.Fatal("地区归并不正确", got.Regions)
	}
	if bare := summarizeOrigins(input, nil); len(bare.Regions) != 0 || len(bare.Sources) != 2 {
		t.Fatal("没有归属地库时仍应列出地址", bare)
	}
}

func TestAttackMapPlacesExternalEndpoints(t *testing.T) {
	database, err := geoip.Open("../../deploy/production/geoip/ip2region_v4.xdb")
	if err != nil {
		t.Fatal(err)
	}
	alert := model.Alert{EventID: "event_owned", RawSHA256: "digest", Timestamp: time.Unix(1700000000, 0), Severity: "high", Source: model.Endpoint{IP: "8.8.8.8"}, Destination: model.Endpoint{IP: "192.168.1.8"}}
	alert.Rule.Name = "扫描"
	endpoints := store.AlertEndpoints{Sources: []store.AddressCount{{Address: "8.8.8.8", Count: 4}, {Address: "8.8.4.4", Count: 1}, {Address: "192.168.1.8", Count: 9}}, Targets: []store.AddressCount{{Address: "114.114.114.114", Count: 9}}}
	got := attackMap(endpoints, store.ExternalAlerts{Items: []model.Alert{alert}, Inbound: 7, Outbound: 2}, database)
	if !got.Located || got.Inbound != 7 || got.Outbound != 2 || len(got.Origins) != 2 || got.Origins[0].Province != "江苏省" || got.Origins[0].Position.Longitude != 118.8 || got.Origins[1].Code != "US" || got.Origins[1].Count != 5 || got.Origins[1].Position.Latitude < 30 {
		t.Fatal("地区或位置不正确", got.Origins)
	}
	event := got.Events[0]
	if event.Source.Position == nil || !event.Source.Public || event.Target.Position != nil || event.Target.Public || event.Rule != "扫描" || event.Severity != "high" {
		t.Fatal("告警两端位置不正确", event)
	}
	bare := attackMap(endpoints, store.ExternalAlerts{Items: []model.Alert{alert, {}}}, nil)
	if bare.Located || len(bare.Origins) != 0 || len(bare.Events) != 2 || bare.Events[0].Source.Position != nil {
		t.Fatal("没有归属地库时仍应列出告警", bare)
	}
}
