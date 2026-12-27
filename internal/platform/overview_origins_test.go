package platform

import (
	"testing"

	"github.com/kkx600/StarBeacon/internal/geoip"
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
