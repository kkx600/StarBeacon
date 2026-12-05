package store

import (
	"crypto/ed25519"
	"encoding/json"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
)

func TestIncidentRiskOriginalAndUniqueScopedOwnership(t *testing.T) {
	at := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	end := at.Add(time.Hour)
	doc := model.Alert{TenantID: "t", EventID: "a", SensorID: "probe", RegistrationID: "reg", Timestamp: at, ObservedAt: at, ReceivedAt: at, Severity: "critical"}
	doc.Event.Kind, doc.Event.Dataset = "alert", "suricata.eve"
	doc.Event.Original = `{"event_type":"alert","timestamp":"2026-11-07T12:00:00Z","src_ip":"192.0.2.1","dest_ip":"192.0.2.2","alert":{"severity":3}}`
	doc.RawSHA256 = control.Digest([]byte(doc.Event.Original))
	ref := incident.AlertEvidence{AlertRef: incident.AlertRef{EventID: "a", SHA256: doc.RawSHA256}, SensorID: "probe", ObservedAt: at, EventTime: at}
	raw, ok := riskOriginal(doc, ref, "t", end)
	if !ok || raw.Severity != "low" {
		t.Fatal(raw, ok)
	}
	for _, v := range []struct {
		tenant   string
		end      time.Time
		original string
	}{{"other", end, doc.Event.Original}, {"t", at, doc.Event.Original}, {"t", end, doc.Event.Original + " "}} {
		copy := doc
		copy.Event.Original = v.original
		if _, ok := riskOriginal(copy, ref, v.tenant, v.end); ok {
			t.Fatal("接受了错租户、未来或摘要不符的原文")
		}
	}
	makeAsset := func(id, g string) *riskAsset {
		return &riskAsset{id: id, begin: at.Add(-time.Hour), end: end, currentAccess: true, Asset: inventory.Asset{GroupID: g, NetworkDomain: "office"}}
	}
	a, b := makeAsset("a", "a"), makeAsset("b", "b")
	c := riskCatalog{cutoff: map[string]*riskAsset{"a": a}, addresses: map[string][]*riskAsset{"192.0.2.1": {a}, "192.0.2.2": {b}}, sources: map[string][]coverageSource{"office": {{"probe", "reg", at, end}}}}
	m := c.associate(raw, "a", analytics.RiskQuery{})
	if len(m.assets) != 1 || m.assets["a"] != a || m.addresses["192.0.2.2"] {
		t.Fatal(m)
	}
	c.addresses["192.0.2.1"] = append(c.addresses["192.0.2.1"], b)
	if len(c.associate(raw, "a", analytics.RiskQuery{}).assets) != 0 {
		t.Fatal("组外地址冲突未排除")
	}
}
func TestIncidentRiskCorroborationAndResponseGaps(t *testing.T) {
	now := time.Now().UTC()
	asset := &riskAsset{id: "one", revision: 1, Asset: inventory.Asset{Criticality: "critical"}}
	assets := map[string]*riskAsset{"one": asset}
	f := &riskFact{doc: model.Alert{EventID: "primary", RawSHA256: strings.Repeat("a", 64), Timestamp: now.Add(-time.Minute), Severity: "high", SensorID: "mirror"}, association: riskAssociation{assets: assets}}
	f.doc.Event.Dataset = "suricata.eve"
	g := &riskFact{doc: model.Alert{EventID: "endpoint", RawSHA256: strings.Repeat("b", 64), Timestamp: f.doc.Timestamp, Severity: "critical", SensorID: "endpoint", DeviceEndpoint: &contract.DeviceEndpoint{HostID: "host"}}, association: riskAssociation{assets: assets, endpoint: true}}
	endpointRaw, _ := json.Marshal(map[string]any{"@timestamp": g.doc.Timestamp, "host": map[string]string{"id": "host"}, "event": map[string]any{"kind": "event", "outcome": "success", "category": []string{"process"}, "type": []string{"start"}}, "process": map[string]string{"entity_id": "pid-1", "executable": "/bin/example"}})
	rec := contract.DeviceAlertRecord{PluginID: "endpoint", PluginName: "端点", DeviceID: "edr", Alert: contract.DeviceAlert{ID: "event", Time: g.doc.Timestamp, Severity: "critical", Name: "端点结果", HostID: "host", Raw: endpointRaw}}
	encoded, _ := json.Marshal(rec)
	g.doc.Event.Original = string(encoded)
	f.review = assessment.Record{Basis: "human", Revision: 4, Spec: assessment.Spec{Verdict: "confirmed", Outcome: "success", Evidence: []string{"endpoint"}}}
	m := riskFactors([]*riskFact{f, g}, assets, false, false, false, now)
	if m[0].Lower != 100 || m[1].Lower != 100 || m[2].Lower != 100 || m[4].Lower != 100 || m[3].Upper != 100 || m[5].Lower != 0 || m[5].Upper != 100 {
		t.Fatal(m)
	}
	f.review.Spec.Evidence = []string{"未核实的说明"}
	first := riskOrigin{object: "u1", author: "o1", digest: "raw1", format: "stix", ref: "r1"}
	f.intel = riskIntel{complete: true, origins: []riskOrigin{first, {object: "u1", author: "o2", digest: "raw2", format: "stix", ref: "relay"}}}
	f.responses = []riskResponse{{value: 50, assets: []string{"one"}, ref: "pending"}, {value: 100, assets: []string{"one"}, ref: "failure"}}
	m = riskFactors([]*riskFact{f, g}, assets, false, false, false, now)
	if m[2].Lower != 50 || m[2].Upper != 100 || m[4].Lower != 0 || m[3].Lower != 50 || m[5].Lower != 100 {
		t.Fatal(m)
	}
	f.intel.origins[1].object = "u2"
	if v := riskFactors([]*riskFact{f}, assets, false, false, false, now)[3]; v.Lower != 100 || v.Upper != 100 {
		t.Fatal(v)
	}
}

func TestIncidentRiskSignedResponseAsOfAndScopedTarget(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := control.Command{ID: "task_response", TenantID: "tenant_response", SensorID: "sensor_response", RegistrationID: "registration_response", Kind: "response.block", IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	act := responseapi.Action{SchemaVersion: responseapi.ActionSchema, ConnectorID: "connector_response", DeviceID: "device_response", ConfigSHA256: control.Digest([]byte("config")), LeaseID: cmd.ID, OwnerSHA256: responseapi.Owner(cmd.TenantID, cmd.SensorID, cmd.RegistrationID, cmd.ID), TargetIP: "198.51.100.10", RequestedAt: now, ExpiresAt: now.Add(time.Minute), Reason: "处置回读"}
	cmd.Payload, _ = json.Marshal(act)
	raw, sig, err := control.Encode(cmd, signer)
	if err != nil {
		t.Fatal(err)
	}
	finish := now.Add(4 * time.Second)
	delivery := now.Add(2 * time.Second)
	r := responseapi.Result{SchemaVersion: "response.result.v1", ConnectorID: act.ConnectorID, ConfigSHA256: act.ConfigSHA256, Verified: true, Effect: "not_observed", Observation: responseapi.Lease{SchemaVersion: responseapi.LeaseSchema, DeviceID: act.DeviceID, LeaseID: act.LeaseID, OwnerSHA256: act.OwnerSHA256, TargetIP: act.TargetIP, ExpiresAt: act.ExpiresAt, State: "active", ObservedAt: finish}}
	result, _ := json.Marshal(r)
	receipt, _ := json.Marshal(control.Receipt{CommandID: cmd.ID, CommandSHA256: control.Digest(raw), State: "succeeded", Result: result, StartedAt: delivery, FinishedAt: &finish})
	task := riskTask{id: cmd.ID, kind: cmd.Kind, state: "succeeded", hash: control.Digest(raw), command: raw, signature: sig, receipt: receipt, created: now, updated: finish, delivered: &delivery}
	f := &riskFact{doc: model.Alert{TenantID: cmd.TenantID, EventID: "alert"}, association: riskAssociation{addresses: map[string]bool{act.TargetIP: true}, owners: map[string]map[string]bool{act.TargetIP: {"managed": true}}}}
	for _, v := range []struct {
		end  time.Time
		want int
	}{{now.Add(3 * time.Second), 50}, {now.Add(5 * time.Second), 0}, {act.ExpiresAt, 75}} {
		got, ok := task.read(f, v.end, true, "", key)
		if !ok || got.value != v.want || len(got.assets) != 1 || got.assets[0] != "managed" {
			t.Fatal(got, ok, v)
		}
	}
	if _, ok := task.read(f, now.Add(time.Minute), true, "", nil); ok {
		t.Fatal("未经签名核实的任务参与计分")
	}
	f.association.addresses = nil
	if _, ok := task.read(f, now.Add(time.Minute), true, "", key); ok {
		t.Fatal("组外处置对象进入回执")
	}
}
