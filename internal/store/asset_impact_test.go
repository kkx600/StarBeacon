package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
)

func TestAssetImpactIndependentEvidenceAndDedup(t *testing.T) {
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	a := &riskAsset{id: "asset_a", revision: 1, begin: at.Add(-time.Hour), end: at.Add(time.Hour), Asset: inventory.Asset{BusinessID: "pay", Interfaces: []inventory.Interface{{IPs: []string{"192.0.2.7"}}}}}
	b := &riskAsset{id: "asset_b", revision: 1}
	catalog := riskCatalog{addresses: map[string][]*riskAsset{"192.0.2.7": {a}}}
	device := &contract.DeviceEndpoint{HostID: "host_a", DeviceID: "device_a"}
	doc := model.Alert{Timestamp: at, DeviceEndpoint: device, RawSHA256: strings.Repeat("a", 64), EventID: "device_event"}
	raw, _ := json.Marshal(map[string]any{"@timestamp": at, "service": map[string]string{"id": "pay"}, "monitor": map[string]string{"id": "web", "ip": "192.0.2.7", "status": "down", "type": "http"}})
	payload, _ := json.Marshal(contract.DeviceAlertRecord{PluginID: "plugin", PluginName: "监测", DeviceID: "device_a", Alert: contract.DeviceAlert{ID: "evt", Time: at, HostID: "host_a", Severity: "critical", Name: "监测结果", Raw: raw}})
	doc.Event.Original = string(payload)
	other := &riskFact{doc: doc, association: riskAssociation{endpoint: true, assets: map[string]*riskAsset{a.id: a}}}
	observation := &riskFact{doc: model.Alert{EventID: "wire", RawSHA256: strings.Repeat("b", 64), Timestamp: at}, association: riskAssociation{assets: map[string]*riskAsset{a.id: a, b.id: b}}, review: assessment.Record{Revision: 2, Basis: "human", Spec: assessment.Spec{Verdict: "confirmed", Outcome: "success", Evidence: []string{"device_event"}}}}
	for _, tc := range []struct{ name, from, to string }{{"恢复", "down", "up"}, {"业务不同", "pay", "other"}, {"目标不同", "192.0.2.7", "192.0.2.8"}, {"时间不符", "12:00:00", "11:00:00"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := *other
			f.doc.Event.Original = strings.ReplaceAll(f.doc.Event.Original, tc.from, tc.to)
			if impactBasis(&f, a, catalog) != "" {
				t.Fatal("错误确认业务影响")
			}
		})
	}
	conflict := *a
	conflict.id = "other_group_asset"
	overlap := riskCatalog{addresses: map[string][]*riskAsset{"192.0.2.7": {a, &conflict}}}
	if impactBasis(other, a, overlap) != "" {
		t.Fatal("目标地址同时属于两台资产时，不能确认业务影响")
	}
	rows := newImpactRows()
	rows.observe(observation, catalog)
	rows.observe(other, catalog)
	rows.confirm(observation)
	rows.confirm(observation)
	if len(rows.confirmed) != 1 || rows.confirmed[a.id].Basis != "service" || len(rows.pending) != 2 || len(rows.confirmed[a.id].References) != 4 {
		t.Fatal(rows)
	}
	// 第二次真实结果只更新该资产的最近证据，列表仍只有一行。
	next := *other
	next.doc.Timestamp = at.Add(10 * time.Minute)
	next.doc.EventID = "device_event_2"
	next.doc.RawSHA256 = strings.Repeat("c", 64)
	next.doc.Event.Original = strings.ReplaceAll(string(payload), "12:00:00", "12:10:00")
	rows.observe(&next, catalog)
	updated := *observation
	updated.review.Spec.Evidence = []string{next.doc.EventID}
	rows.confirm(&updated)
	rows.confirm(observation)
	if len(rows.confirmed) != 1 || !rows.confirmed[a.id].At.Equal(next.doc.Timestamp) {
		t.Fatal("重复影响未按资产去重", rows.confirmed)
	}
	observation.review.Basis = "model"
	clear(rows.confirmed)
	rows.confirm(observation)
	if len(rows.confirmed) != 0 {
		t.Fatal("模型结论不能确认")
	}
	observation.review.Basis = "human"
	observation.doc.RawSHA256 = other.doc.RawSHA256
	rows.confirm(observation)
	if len(rows.confirmed) != 0 {
		t.Fatal("重复载荷不能确认")
	}
	observation.review.Spec.Outcome = "prevented"
	clear(rows.pending)
	rows.observe(observation, catalog)
	if len(rows.pending) != 0 {
		t.Fatal("已核实阻止的告警仍计入待核实")
	}
}

func TestReportImpactRequiresBothFactsInCurrentAssetGroup(t *testing.T) {
	at := time.Now().UTC()
	original := &riskAsset{id: "asset", Asset: inventory.Asset{GroupID: "former"}, currentGroup: "current"}
	current := *original
	current.GroupID = "current"
	trigger := &riskFact{doc: model.Alert{EventID: "wire", RawSHA256: strings.Repeat("a", 64), Timestamp: at.Add(-24 * time.Hour)}, association: riskAssociation{assets: map[string]*riskAsset{"asset": original}},
		review: assessment.Record{Basis: "human", Revision: 1, Spec: assessment.Spec{Verdict: "confirmed", Outcome: "success", Evidence: []string{"host"}}}}
	proof := &riskFact{doc: model.Alert{EventID: "host", RawSHA256: strings.Repeat("b", 64), Timestamp: at}, association: riskAssociation{endpoint: true, assets: map[string]*riskAsset{"asset": &current}}}
	rows := newImpactRows()
	group := newImpactAssets()
	rows.groups = map[string]*impactAssets{"current": &group}
	rows.proofs["host"] = []impactEvidence{{fact: proof, basis: "host"}}
	rows.observe(trigger, riskCatalog{})
	rows.observe(proof, riskCatalog{})
	rows.confirm(trigger)
	all, pending := rows.distinct()
	confirmed, related := group.distinct()
	if len(all) != 1 || len(pending) != 0 || len(confirmed) != 0 || len(related) != 1 || !related[0].At.Equal(at) {
		t.Fatal("转组前的研判只能在全租户核实", all, pending, confirmed, related)
	}
}
