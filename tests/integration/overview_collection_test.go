//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/worker"
)

func TestOverviewCollectionHistoryFromReceiptToIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_cap_"), store.RandomID("it_cap_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "采集异常验收", name, password, "admin"))
	}
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, other, password)
	id := transport.SensorIdentity{TenantID: tenant, SensorID: "probe", RegistrationID: "reg"}
	_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,'采集观测',$3,true)`, tenant, id.SensorID, id.RegistrationID)
	require(t, err)
	now := time.Now().UTC()
	capture := json.RawMessage(`{"managed":true,"interfaces":["mirror0"]}`)
	h := model.HostHealth{ObservedAt: now.Add(-2 * time.Hour), Capture: capture, NetworkInterfaces: []model.NetworkInterface{{Name: "other", Up: true, Index: 3}}}
	_, obs, signal, _ := qualityevent.ObserveSite(id.RegistrationID, "办公出口", h, qualityevent.SiteState{}, h.ObservedAt)
	obs.Tracked = false
	obs.Samples = nil
	old, err := qualityevent.NewSite(tenant, id.SensorID, id.RegistrationID, obs, signal, h.ObservedAt)
	require(t, err)
	raw, err := json.Marshal(old.Document())
	require(t, err)
	index, err := contract.EventIndexName("context", 180, f.Runtime.IndexLayout.For("context").Period, h.ObservedAt.Format("2006-01-02"))
	require(t, err)
	_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO sensor_quality_outbox(tenant_id,id,sensor_id,registration_id,partition_day,index_name,document,state,created_at,expires_at)
VALUES($1,$2,$3,$4,($5::timestamptz AT TIME ZONE 'UTC')::date,$6,$7,'pending',$5,$5::timestamptz+interval '180 days')`, tenant, old.ID, id.SensorID, id.RegistrationID, h.ObservedAt, index, raw)
	require(t, err)
	const path = "/overview/collection-anomalies"
	q := analytics.CollectionQuery{Window: analytics.Window{Start: now.Add(-time.Hour), End: now}, Queue: "unverified"}
	var page analytics.CollectionPage
	client.request("POST", path, "", q, &page, 200)
	if page.Observed || page.Open != 0 || page.Unverified != 1 || len(page.Items) != 1 || page.Items[0].FirstEvidence != old.ID {
		t.Fatal("旧镜像口历史被推为期末未恢复", page)
	}
	firstSnapshot := page.Snapshot
	parent, group := shareOperationsFixture(t, f, es, client, tenant, q.Start)
	expectGroupOperations(t, group, tenant, q.Window, "0", "", "1")
	h.ObservedAt = now.Add(-20 * time.Second)
	require(t, f.Runtime.Heartbeat(ctx, id, h))
	q.End = time.Now().UTC()
	q.Queue = "open"
	client.request("POST", path, "", q, &page, 200)
	if !page.Observed || page.Open != 1 || page.Unverified != 0 || len(page.Items) != 1 || !page.Items[0].Started.Equal(old.CreatedAt) || page.Items[0].Confirmed == nil {
		t.Fatal("新观测未确认跨期异常", page)
	}
	openAt := q.End
	expectGroupOperations(t, group, tenant, q.Window, "0", "1", "0")
	up := true
	h.NetworkInterfaces = []model.NetworkInterface{{Name: "mirror0", Index: 2, Up: true, Carrier: &up}}
	h.ObservedAt = now.Add(-5 * time.Second)
	require(t, f.Runtime.Heartbeat(ctx, id, h))
	client.request("POST", path, "", q, &page, 200)
	if page.Open != 1 {
		t.Fatal("较晚恢复回填上个期末", page)
	}
	q.End = time.Now().UTC()
	q.Queue = "recovered"
	client.request("POST", path, "", q, &page, 200)
	if page.Recovered != 1 || page.Open != 0 || len(page.Items) != 1 || !page.Items[0].Updated.After(openAt) {
		t.Fatal("本期恢复回执未保留", page)
	}
	recoveredSnapshot := page.Snapshot
	expectGroupOperations(t, group, tenant, q.Window, "0", "0", "0")
	// 已索引和暂存原文从同一目录读取。索引缺项时整个指标暂不可用。
	noES := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, tenant, password)
	for {
		l, err := f.Runtime.LeaseQuality(ctx, tenant)
		require(t, err)
		if l.ID == "" {
			break
		}
		e, err := qualityevent.Decode(l.Document)
		require(t, err)
		if e.Signal.Kind == qualityevent.SiteSample {
			// 正常状态回读经过真实写入器，无需通知总线。
			require(t, (&worker.Indexer{ES: es}).ProcessQuality(ctx, l))
		} else {
			require(t, es.EnsureIndex(ctx, l.Index, l.Partition))
			result := es.Bulk(ctx, l.Index, []model.Alert{l.Document})
			if len(result) != 1 {
				t.Fatal(result)
			}
			require(t, result[0])
		}
		t.Cleanup(func() {
			resp, _ := es.API.Delete(l.Index, l.ID)
			if resp != nil {
				resp.Body.Close()
			}
		})
		require(t, f.Runtime.FinishQuality(ctx, l, true))
		resp, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(l.Index))
		require(t, err)
		resp.Body.Close()
	}
	noES.request("POST", path, "", q, nil, 503)
	partial, err := f.Runtime.GroupOperations(ctx, nil, parent, tenant, q.Window)
	require(t, err)
	if partial.Overdue.Count == nil || *partial.Overdue.Count != 0 || partial.Open.Count != nil || partial.Unverified.Count != nil {
		t.Fatal("索引暂不可读时应保留已核对的逾期数", partial)
	}
	expectGroupOperations(t, group, tenant, q.Window, "0", "0", "0")
	q.Snapshot = recoveredSnapshot
	client.request("POST", path, "", q, &page, 200)
	if page.Snapshot != recoveredSnapshot || page.Recovered != 1 {
		t.Fatal("索引后清单变化", page)
	}
	q.Snapshot = firstSnapshot
	client.request("POST", path, "", q, nil, 409)
	q.Snapshot = ""
	foreign.request("POST", path, "", q, &page, 200)
	if page.Observed || page.Open+page.Unverified+page.Recovered != 0 {
		t.Fatal("跨租户读取采集异常", page)
	}
	q.Window.End = now
	q.Queue = "unverified"
	client.request("POST", path, "", q, &page, 200)
	if page.Snapshot != firstSnapshot || page.Unverified != 1 {
		t.Fatal("升级后的数据改变原历史", page)
	}
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	u.Access = &model.AccessProfile{Permissions: []string{model.ObserveAccess}, AssetGroup: "limited"}
	if _, err = f.Runtime.CollectionAnomalies(ctx, es, u, q); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatal("资产组读取了探针全量", err)
	}
}
