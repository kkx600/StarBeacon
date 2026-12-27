//go:build integration

package integration

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/hostmetrics"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func TestSensorMetricsFromHeartbeatToTrend(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_metric_"), store.RandomID("it_metric_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "运行数据验收", name, password, "admin"))
	}
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, other, password)
	id := transport.SensorIdentity{TenantID: tenant, SensorID: "probe", RegistrationID: "reg"}
	_, err := f.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,'运行数据',$3,true)`, tenant, id.SensorID, id.RegistrationID)
	require(t, err)
	now := time.Now().UTC()
	minute := now.Truncate(time.Minute)
	sample := func(at time.Time, cpu, rate float64) hostmetrics.Sample {
		return hostmetrics.Sample{At: at, Seconds: 60, CPU: cpu, Cores: 4, MemoryUsed: 1, MemoryTotal: 2, DiskUsed: 1, DiskTotal: 2,
			Interfaces: []hostmetrics.Interface{{Name: "mirror0", RXBits: rate, RXPeak: rate}}}
	}
	latest := sample(now.Truncate(time.Second), 12, 900)
	beat := func(rows ...hostmetrics.Sample) {
		require(t, f.Runtime.Heartbeat(ctx, id, model.HostHealth{ObservedAt: now, Metrics: &latest, MetricHistory: rows}))
	}
	broken := sample(minute.Add(-time.Minute), 300, 1)
	// 同一分钟重发保留首次内容；未对齐或越界的样本被丢弃，心跳仍然成功。
	beat(sample(minute.Add(-3*time.Minute), 10, 100), sample(minute.Add(-2*time.Minute), 30, 300), broken, sample(minute.Add(-30*time.Second), 5, 5))
	beat(sample(minute.Add(-3*time.Minute), 90, 900))

	read := func(from, to time.Time) string {
		return "/sensors/probe/metrics?" + url.Values{"start": {from.Format(time.RFC3339)}, "end": {to.Format(time.RFC3339)}}.Encode()
	}
	var trend store.SensorMetrics
	client.request("GET", read(now.Add(-time.Hour), now), "", nil, &trend, 200)
	if trend.StepSeconds != 60 || len(trend.Items) != 2 || trend.Items[0].CPU != 10 || trend.Items[1].Interfaces[0].RXBits != 300 {
		t.Fatal("分钟样本没有按首次入库内容返回", trend)
	}
	client.request("GET", read(now.Add(-7*24*time.Hour), now), "", nil, &trend, 200)
	if trend.StepSeconds != 1800 || len(trend.Items) < 1 || len(trend.Items) > 2 {
		t.Fatal("长范围没有合并数据点", trend)
	}
	client.request("GET", read(now.Add(-8*24*time.Hour), now), "", nil, nil, 400)
	client.request("GET", "/sensors/probe/metrics", "", nil, nil, 400)
	client.request("GET", "/sensors/missing/metrics?"+url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339)}, "end": {now.Format(time.RFC3339)}}.Encode(), "", nil, nil, 404)
	foreign.request("GET", read(now.Add(-time.Hour), now), "", nil, nil, 404)

	var directory struct {
		Items []struct {
			Health model.HostHealth `json:"health"`
		} `json:"items"`
	}
	client.request("GET", "/sensors", "", nil, &directory, 200)
	if h := directory.Items[0].Health; h.Metrics == nil || h.Metrics.Interfaces[0].RXBits != 900 || h.MetricHistory != nil {
		t.Fatal("探针目录没有当前速率，或保存了补传历史", h)
	}
}
