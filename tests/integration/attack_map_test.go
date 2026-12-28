//go:build integration

package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 攻击地图只统计有公网地址参与的告警，进出方向分开计数，不串租户，也不收入流量记录。
func TestExternalAlertsDirectionAndTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	tenant, foreign := store.RandomID("attack_"), store.RandomID("attack_")
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant); deleteTenantEvents(t, es, foreign) })
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	day := start.Format("2006-01-02")
	index := sharedEventIndex(t, "alerts", day)
	require(t, es.EnsurePolicy(ctx))
	require(t, es.EnsureIndex(ctx, index, day))
	var events []model.Alert
	add := func(owner, kind, source, target string, after time.Duration) string {
		id, at := store.RandomID("event_"), start.Add(after)
		doc := model.Alert{TenantID: owner, SchemaVersion: "1.0", EventID: id, SensorID: "probe_map", RegistrationID: "reg_map", SourceGenerationID: "generation", Sequence: "1",
			RawSHA256: control.Digest([]byte(id)), Timestamp: at, ObservedAt: at, ReceivedAt: at, Severity: "high", Source: model.Endpoint{IP: source}, Destination: model.Endpoint{IP: target}}
		doc.Event.Kind, doc.Event.Dataset = kind, "suricata.eve"
		events = append(events, doc)
		return id
	}
	inbound := add(tenant, "alert", "8.8.8.8", "10.0.0.8", time.Second)
	add(tenant, "alert", "2001:4860:4860::8888", "fd00::8", 2*time.Second)
	outbound := add(tenant, "alert", "192.168.1.9", "1.1.1.1", 3*time.Second)
	between := add(tenant, "alert", "8.8.4.4", "1.1.1.1", 4*time.Second)
	add(tenant, "alert", "10.0.0.8", "172.16.0.9", 5*time.Second)
	add(tenant, "alert", "10.0.0.8", "239.1.1.1", 6*time.Second)
	add(tenant, "alert", "::1", "fe80::1", 7*time.Second)
	add(tenant, "flow", "8.8.8.8", "10.0.0.8", 8*time.Second)
	add(tenant, "alert", "8.8.8.8", "10.0.0.8", time.Minute)
	add(foreign, "alert", "8.8.8.8", "10.0.0.8", time.Second)
	for _, err := range es.Bulk(ctx, index, events) {
		require(t, err)
	}
	res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	require(t, res.Body.Close())
	window := analytics.Window{Start: start, End: start.Add(time.Minute)}
	got, err := es.ExternalAlerts(ctx, tenant, window, nil, false, 100)
	require(t, err)
	if got.Inbound != 2 || got.Outbound != 1 || len(got.Items) != 4 {
		t.Fatal("公网告警的方向统计不符", got.Inbound, got.Outbound, len(got.Items))
	}
	if got.Items[0].EventID != between || got.Items[1].EventID != outbound || got.Items[3].EventID != inbound {
		t.Fatal("告警没有按时间从近到远排列")
	}
	limited, err := es.ExternalAlerts(ctx, tenant, window, nil, false, 1)
	require(t, err)
	if len(limited.Items) != 1 || limited.Inbound != 2 {
		t.Fatal("条数上限影响了整段时间的数量")
	}
	// 分级授权但没有可见资产组时不返回任何告警。
	hidden, err := es.ExternalAlerts(ctx, tenant, window, nil, true, 100)
	require(t, err)
	if len(hidden.Items) != 0 || hidden.Inbound != 0 || hidden.Outbound != 0 {
		t.Fatal("没有授权范围时返回了告警")
	}
	for _, limit := range []int{0, 201} {
		if _, err = es.ExternalAlerts(ctx, tenant, window, nil, false, limit); err == nil {
			t.Fatal("接受了越界的条数")
		}
	}
}
