//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/jobs"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/worker"
	"github.com/kkx600/StarBeacon/migrations"
	"github.com/pressly/goose/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestIntelligenceHTTPFeedsLiveAndFrozenBackfill(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_intel_"), store.RandomID("it_intel_")
	password := store.Token()
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "情报端到端夹具", tenant, password, "admin"))
	require(t, admin.Bootstrap(ctx, db.Owner, foreign, "另一租户", foreign, password, "admin"))
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "情报端到端夹具", tenant+"_viewer", password, "viewer"))
	user, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() {
		deleteTenantEvents(t, es, tenant)
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		res, err := es.API.DeleteByQuery([]string{"sb-intelligence-evidence-v1"}, strings.NewReader(`{"query":{"term":{"tenant_id":"`+tenant+`"}}}`),
			es.API.DeleteByQuery.WithConflicts("proceed"), es.API.DeleteByQuery.WithRefresh(true), es.API.DeleteByQuery.WithContext(clean))
		if err == nil {
			_ = res.Body.Close()
		}
	})
	policy := outbound.Policy{Development: true, PrivateNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	vault, err := secrets.New(store.Token())
	require(t, err)
	queue, err := jobs.NewAnalysis(db.Runtime, vault, policy, es, nil)
	require(t, err)
	nats, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("it_intel_"))
	require(t, err)
	require(t, nats.Ensure(ctx, 1, 16<<20))
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		defer nats.Close()
		for _, stream := range bus.StreamNames() {
			require(t, nats.JS.DeleteStream(clean, nats.StreamName(stream)))
		}
	})
	platformAPI := func() *platform.API {
		return &platform.API{DB: db.Runtime, ES: es, Outbound: policy, Vault: vault, Jobs: queue, JobsReady: func() bool { return true }}
	}
	a := authenticatedFaultHTTP(t, ctx, db.Runtime, platformAPI(), tenant, password)
	b := authenticatedFaultHTTP(t, ctx, db.Runtime, platformAPI(), foreign, password)
	viewer := authenticatedFaultHTTP(t, ctx, db.Runtime, platformAPI(), tenant+"_viewer", password)
	viewer.request("GET", "/intelligence/sources", "", nil, nil, 403)
	viewer.request("GET", "/intelligence/hits", "", nil, nil, 403)
	asset := inventory.Asset{Name: "情报夹具资产", NetworkDomain: "fixture", Criticality: "high", Active: true, Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{"192.0.2.15"}}}}
	a.request("POST", "/inventory/assets", "", map[string]any{"id": "intel_asset", "expected_revision": 0, "data": asset}, nil, 201)
	base := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	stamp := base.Format(time.RFC3339)
	object := fmt.Sprintf(`{"type":"indicator","id":"indicator--00000000-0000-4000-8000-000000000001","spec_version":"2.1","modified":%q,"valid_from":%q,"pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.0/24']"}`, stamp, stamp)
	document := json.RawMessage(`{"type":"bundle","objects":[` + object + `]}`)
	secret := store.Token()
	var fetched atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/taxii+json;version=2.1")
		w.Header().Set("X-TAXII-Date-Added-First", stamp)
		w.Header().Set("X-TAXII-Date-Added-Last", stamp)
		_, _ = fmt.Fprint(w, `{"objects":[`+object+`]}`)
	}))
	defer feed.Close()
	input := intelligence.NewSource{SourceSpec: intelligence.SourceSpec{Name: "TAXII 夹具", Owner: "运营组", License: "验收授权", Residency: "隔离环境", Sharing: "restricted", Trust: "unverified",
		Format: intelligence.STIX, Endpoint: feed.URL + "/collections/item/objects/", Method: "get", Auth: "token"}, Secret: secret}
	var source intelligence.Source
	a.request("POST", "/intelligence/sources", "create_taxii", input, &source, 200)
	if !source.HasCredential || source.Revision != 1 || source.Format != intelligence.STIX {
		t.Fatal("登记未保存来源配置", source)
	}
	path := "/intelligence/sources/" + source.ID
	var preview intelligence.Preview
	a.request("POST", path+"/preview", "", map[string]any{"document": document}, &preview, 200)
	if preview.Supported != 1 || preview.Items[0].Value != "192.0.2.0/24" || fetched.Load() != 0 {
		t.Fatal("试导入写入或未规范化", preview)
	}
	var indicators intelligence.Page[intelligence.Indicator]
	a.request("GET", "/intelligence/indicators", "", nil, &indicators, 200)
	if indicators.Total != 0 {
		t.Fatal("试导入产生可见指标")
	}
	b.request("POST", path+"/preview", "", map[string]any{"document": document}, nil, 404)
	var sync intelligence.Sync
	syncInput := intelligence.Import{ExpectedRevision: 1, Mode: "incremental"}
	a.request("POST", path+"/sync", "sync_taxii", syncInput, &sync, 200)
	if sync.State != "succeeded" || sync.Revision != 2 || fetched.Load() != 1 {
		t.Fatal("远程来源未成功同步", sync, fetched.Load())
	}
	a.request("POST", path+"/sync", "sync_taxii", syncInput, &sync, 200)
	if fetched.Load() != 1 {
		t.Fatal("原请求回执再次请求了上游")
	}
	archiveID := intelligence.ID("feedraw_", tenant, source.ID, sync.EvidenceSHA256)
	archiveBody := map[string]any{"tenant_id": tenant, "source_id": source.ID, "sha256": sync.EvidenceSHA256}
	writeArchive := func() {
		t.Helper()
		body, err := json.Marshal(archiveBody)
		require(t, err)
		archive, err := es.API.Index("sb-intelligence-evidence-v1", strings.NewReader(string(body)), es.API.Index.WithDocumentID(archiveID), es.API.Index.WithContext(ctx))
		require(t, err)
		_ = archive.Body.Close()
		if archive.IsError() {
			t.Fatal("无法替换专属情报归档夹具", archive.StatusCode)
		}
	}
	writeArchive()
	a.request("POST", path+"/sync", "reject_incomplete_archive", intelligence.Import{ExpectedRevision: 2, Mode: "full"}, nil, 503)
	archiveBody["pages"] = [][]byte{[]byte(`{"objects":[` + object + `]}`)}
	writeArchive()
	a.request("GET", "/intelligence/indicators?source_id="+source.ID, "", nil, &indicators, 200)
	if indicators.Total != 1 || indicators.Items[0].CurrentState != intelligence.Active {
		t.Fatal("指标未按有效版本发布", indicators)
	}
	var ciphertext, cursor string
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT credential,cursor FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, tenant, source.ID).Scan(&ciphertext, &cursor)
	}))
	if ciphertext == "" || ciphertext == secret || cursor != stamp {
		t.Fatal("凭据或游标未正确持久化")
	}

	indexer := worker.Indexer{Bus: nats, ES: es, DB: db.Runtime}
	indexEvent := func(generation string) (string, string, time.Time) {
		t.Helper()
		now := time.Now().UTC()
		partition := now.Format("2006-01-02")
		index := sharedEventIndex(t, "alerts", partition)
		raw := []byte(fmt.Sprintf(`{"timestamp":%q,"event_type":"alert","src_ip":"192.0.2.15","dest_ip":"198.51.100.20","proto":"TCP","alert":{"signature_id":1000200,"severity":1}}`, now.Format(time.RFC3339Nano)))
		hash := sha256.Sum256(raw)
		record := &sensorv1.EventRecord{EventId: contract.EventID(tenant, "registration_intel", generation, 0, 0), SourceGenerationId: generation, Sequence: 1,
			EventType: "alert", Payload: raw, RawSha256: hash[:], PayloadSha256: hash[:], PayloadSchema: "suricata.eve.v1", ContentType: "application/json",
			EventTime: timestamppb.New(now), ObservedAt: timestamppb.New(now)}
		batch := &sensorv1.EventBatch{SensorId: "sensor_intel", SensorRegistrationId: "registration_intel", StreamId: "alerts", ProducerEpoch: "epoch_intel", SchemaVersion: "1.0", RouteToken: "test-route", Records: []*sensorv1.EventRecord{record}}
		contract.Seal(batch)
		encoded, err := proto.Marshal(batch)
		require(t, err)
		envelope, err := json.Marshal(bus.Envelope{TenantID: tenant, Batch: encoded, Partition: partition, Index: index, ReceivedAt: now})
		require(t, err)
		for range 2 {
			require(t, indexer.Process(ctx, envelope))
		}
		res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
		require(t, err)
		_ = res.Body.Close()
		if res.IsError() {
			t.Fatal("告警索引刷新失败", res.StatusCode)
		}
		return record.EventId, fmt.Sprintf("%x", hash), now
	}
	first, digest, when := indexEvent("generation_ti_first")
	var record incident.Record
	a.request("POST", "/incidents", "intel_case", incident.Create{Spec: incident.Spec{Title: "情报夹具事实核对", Category: "network_intrusion", Severity: "high", Status: "open", Summary: "核对归属、资产和病例关联", OwnerID: user.ID},
		Alerts: []incident.AlertRef{{EventID: first, SHA256: digest}}}, &record, 200)
	var hits intelligence.Page[intelligence.Hit]
	a.request("GET", "/intelligence/hits", "", nil, &hits, 200)
	if hits.Total != 1 || hits.Items[0].EventID != first || hits.Items[0].RawSHA256 != digest || hits.Items[0].CaseID != record.ID ||
		len(hits.Items[0].Assets) != 1 || hits.Items[0].Assets[0].ID != "intel_asset" || hits.Items[0].Assets[0].Revision != 1 {
		t.Fatal("索引重投或真实资产、案件关联不符", hits)
	}
	b.request("GET", "/intelligence/hits?source_id="+source.ID, "", nil, &hits, 200)
	if hits.Total != 0 {
		t.Fatal("跨租户读取命中")
	}
	var history intelligence.HistoryJob
	historyInput := intelligence.HistoryInput{Dataset: "alerts", SourceID: source.ID, Start: when.Add(-time.Second), End: time.Now().UTC()}
	a.request("POST", "/intelligence/history", "intel_hunt", historyInput, &history, 202)
	a.request("POST", "/intelligence/history", "intel_hunt", historyInput, &history, 202)
	if history.State != "queued" {
		t.Fatal("回溯未进入持久队列", history)
	}
	a.request("PATCH", path, "", intelligence.StateChange{ExpectedRevision: 2, State: intelligence.Paused}, &source, 200)
	indexEvent("generation_ti_paused")
	a.request("POST", path+"/sync", "paused_guard", intelligence.Import{ExpectedRevision: source.Revision, Mode: "incremental"}, nil, 409)
	a.request("PATCH", path, "", intelligence.StateChange{ExpectedRevision: source.Revision, State: intelligence.Withdrawn}, &source, 200)
	if source.HasCredential || source.State != intelligence.Withdrawn {
		t.Fatal("撤回未取消来源凭据", source)
	}
	a.request("GET", "/intelligence/hits", "", nil, &hits, 200)
	if hits.Total != 1 || hits.Items[0].CurrentState != intelligence.Withdrawn {
		t.Fatal("暂停和撤回影响了历史证据，或暂停后仍登记命中", hits)
	}
	queueContext, stopQueue := context.WithCancel(context.Background())
	require(t, queue.Start(queueContext))
	t.Cleanup(func() {
		defer stopQueue()
		clean, stop := context.WithTimeout(context.Background(), 6*time.Second)
		defer stop()
		require(t, queue.StopAndCancel(clean))
	})
	var runs intelligence.Page[intelligence.HistoryJob]
	eventually(t, ctx, "已固定快照的回溯任务完成", func() bool {
		a.request("GET", "/intelligence/history", "", nil, &runs, 200)
		if len(runs.Items) == 1 && runs.Items[0].State == "failed" {
			t.Fatal("回溯执行失败", runs.Items[0])
		}
		return len(runs.Items) == 1 && runs.Items[0].State == "succeeded"
	})
	if runs.Items[0].Scanned != 1 || runs.Items[0].Hits != 1 || runs.Items[0].Coverage["ip"] != 1 {
		t.Fatal("固定版本或覆盖账不符", runs)
	}
	a.request("GET", "/intelligence/hits?job_id="+history.ID, "", nil, &hits, 200)
	if hits.Total != 1 || hits.Items[0].CaseID != record.ID || hits.Items[0].CurrentState != intelligence.Withdrawn {
		t.Fatal("已撤回的回溯事实丢失", hits)
	}
	b.request("GET", "/intelligence/hits?job_id="+history.ID, "", nil, &hits, 200)
	if hits.Total != 0 {
		t.Fatal("回溯结果串租户")
	}

	input = intelligence.NewSource{SourceSpec: intelligence.SourceSpec{Name: "MISP 夹具", Owner: "运营组", License: "验收授权", Residency: "隔离环境", Sharing: "tenant", Trust: "trusted", Format: intelligence.MISP}}
	a.request("POST", "/intelligence/sources", "create_misp", input, &source, 200)
	path = "/intelligence/sources/" + source.ID
	misp := json.RawMessage(fmt.Sprintf(`{"Attribute":[{"uuid":"00000000-0000-4000-8000-000000000008","type":"ip-dst","value":"198.51.100.20","to_ids":true,"timestamp":%d}]}`, base.Unix()))
	broke := platformAPI()
	broke.ES = nil
	withoutArchive := authenticatedFaultHTTP(t, ctx, db.Runtime, broke, tenant, password)
	withoutArchive.request("POST", path+"/sync", "sync_misp", intelligence.Import{ExpectedRevision: 1, Mode: "full", Document: misp}, nil, 503)
	a.request("GET", "/intelligence/indicators?source_id="+source.ID, "", nil, &indicators, 200)
	if indicators.Total != 0 {
		t.Fatal("原始材料归档失败后仍发布了指标", indicators)
	}
	a.request("POST", path+"/sync", "sync_misp", intelligence.Import{ExpectedRevision: 1, Mode: "full", Document: misp}, &sync, 200)
	if sync.State != "succeeded" || sync.Supported != 1 || len(sync.EvidenceSHA256) != 64 {
		t.Fatal("MISP 全量未发布", sync)
	}
	a.request("POST", path+"/sync", "sync_misp_empty", intelligence.Import{ExpectedRevision: 2, Mode: "full", Document: json.RawMessage(`{"Attribute":[]}`)}, &sync, 200)
	if sync.Withdrawn != 1 || len(sync.EvidenceSHA256) != 64 {
		t.Fatal("全量替换没有退出缺失指标", sync)
	}
	a.request("GET", "/intelligence/indicators?source_id="+source.ID, "", nil, &indicators, 200)
	if indicators.Total != 1 || indicators.Items[0].CurrentState != intelligence.Withdrawn {
		t.Fatal("全量替换丢失原版本或继续有效", indicators)
	}
	var stored, current int
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT stored_versions,current_members FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, tenant, source.ID).Scan(&stored, &current)
	}))
	if stored != 1 || current != 0 {
		t.Fatalf("全量替换后的版本数 %d，当前成员数 %d", stored, current)
	}
}

func TestIntelligenceCandidateLimitAfterVersionAndDirection(t *testing.T) {
	ctx := t.Context()
	db := newIsolatedDatabase(t, ctx)
	tenant := store.RandomID("it_intel_candidates_")
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "情报命中上限夹具", tenant, store.Token(), "admin"))
	user, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	spec := intelligence.SourceSpec{Name: "匹配边界", Owner: "运营组", License: "验收授权", Residency: "隔离环境", Sharing: "tenant", Trust: "trusted", Format: intelligence.MISP}
	source, err := db.Runtime.CreateIntelSource(ctx, user, "candidate_limits", intelligence.NewSource{SourceSpec: spec}, outbound.Policy{}, nil)
	require(t, err)
	// 使用上一版的库存建立夹具，再确认新迁移能在行级隔离下还原当前和历史计数。
	owner, err := sql.Open("pgx", db.OwnerDSN)
	require(t, err)
	defer owner.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, owner, migrations.FS)
	require(t, err)
	_, err = provider.DownTo(ctx, 100)
	require(t, err)
	// 第 2 个来源修订中只有一条可匹配。排在它前面的记录方向错误或已经失效。
	// 第 3 个修订加入足够多的有效值，实时及回溯都应能识别超限。
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `WITH inserted AS (
			INSERT INTO intelligence_versions(tenant_id,source_id,upstream_id,version,kind,value,direction,state,valid_from,valid_until,evidence_ref,fingerprint)
			SELECT $1,$2,lpad(i::text,3,'0'),'1','ip','192.0.2.42',CASE WHEN i<=40 THEN 'src' ELSE 'dst' END,'active',
				now()-interval '1 day',CASE WHEN i BETWEEN 41 AND 80 THEN now()-interval '1 hour' END,'fixture',repeat('b',64)
			FROM generate_series(1,115) i RETURNING tenant_id,source_id,upstream_id,version
		) INSERT INTO intelligence_memberships(tenant_id,source_id,upstream_id,version,admitted)
		SELECT tenant_id,source_id,upstream_id,version,CASE WHEN upstream_id::int<=81 THEN 2 ELSE 3 END FROM inserted`, tenant, source.ID)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE intelligence_memberships SET retired=4 WHERE tenant_id=$1 AND source_id=$2 AND upstream_id='115'`, tenant, source.ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE intelligence_sources SET revision=4 WHERE tenant_id=$1 AND id=$2`, tenant, source.ID)
		return err
	}))
	_, err = provider.Up(ctx)
	require(t, err)
	var stored, current int
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT stored_versions,current_members FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, tenant, source.ID).Scan(&stored, &current)
	}))
	if stored != 115 || current != 114 {
		t.Fatalf("迁移后的版本数 %d，当前成员数 %d", stored, current)
	}
	now := time.Now().UTC()
	event := model.Alert{TenantID: tenant, EventID: "candidate_limits", RawSHA256: strings.Repeat("a", 64), ObservedAt: now, ReceivedAt: now, Destination: model.Endpoint{IP: "192.0.2.42"}}
	event.Event.Kind = "alert"
	batch := []model.Alert{event}
	observations := [][]intelligence.Observed{intelligence.Observations(event)}
	for _, tc := range []struct {
		rev      int64
		count    int
		overflow bool
	}{{2, 1, false}, {3, intelligence.MaxEventHits, true}} {
		matcher, err := db.Runtime.IntelHistoryCandidates(ctx, store.IntelHistoryLease{Actor: user, Snapshot: map[string]int64{source.ID: tc.rev}}, batch, observations)
		require(t, err)
		hits, overflow := matcher.Match(event, "alerts", observations[0], nil)
		if len(hits) != tc.count || overflow != tc.overflow || hits[0].UpstreamID != "081" {
			t.Fatalf("冻结修订 %d 的有效命中或截断状态错误，数量 %d，截断 %v", tc.rev, len(hits), overflow)
		}
	}
	require(t, db.Runtime.RecordIntelHits(ctx, tenant, "alerts", batch))
	page, err := db.Runtime.IntelHits(ctx, user, intelligence.Query{Limit: 100})
	require(t, err)
	gap, err := db.Runtime.IntelGap(ctx, user)
	require(t, err)
	if page.Total != intelligence.MaxEventHits || gap == nil {
		t.Fatalf("实时超额命中缺少有界记录或缺口说明，数量 %d，缺口 %v", page.Total, gap)
	}
}
