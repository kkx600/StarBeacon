//go:build integration && intelcapacity

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 前置库存用隔离库批量生成，边界批次走实际版本写入、归档和配额事务。
func TestIntelligenceMillionIndicatorBackfill(t *testing.T) {
	const inventory = 1_000_000
	ctx := t.Context()
	db := newIsolatedDatabase(t, ctx)
	tenant := store.RandomID("it_intel_capacity_")
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "情报容量夹具", tenant, store.Token(), "admin"))
	user, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	spec := intelligence.SourceSpec{Name: "容量夹具", Owner: "运营组", License: "验收授权", Residency: "隔离环境", Sharing: "tenant", Trust: "trusted", Format: intelligence.MISP}
	source, err := db.Runtime.CreateIntelSource(ctx, user, "capacity_source", intelligence.NewSource{SourceSpec: spec}, outbound.Policy{}, nil)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := es.API.DeleteByQuery([]string{"sb-intelligence-evidence-v1"}, strings.NewReader(`{"query":{"term":{"tenant_id":"`+tenant+`"}}}`), es.API.DeleteByQuery.WithContext(clean), es.API.DeleteByQuery.WithRefresh(true))
		require(t, err)
		defer res.Body.Close()
		if res.IsError() && res.StatusCode != 404 {
			t.Errorf("容量夹具情报原文清理失败，状态码 %d", res.StatusCode)
		}
	})

	started := time.Now()
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE intelligence_sources SET revision=2 WHERE tenant_id=$1 AND id=$2`, tenant, source.ID)
		return err
	}))
	for first := 1; first < inventory; first += 10_000 {
		require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `WITH inserted AS (
				INSERT INTO intelligence_versions(tenant_id,source_id,upstream_id,version,kind,value,direction,state,valid_from,evidence_ref,fingerprint)
				SELECT $1,$2,'seed-'||i,'1','domain','seed-'||i||'.example.test','','active',now()-interval '1 day','fixture',repeat('a',64)
				FROM generate_series($3::integer,$4::integer) i RETURNING tenant_id,source_id,upstream_id,version
			) INSERT INTO intelligence_memberships(tenant_id,source_id,upstream_id,version,admitted)
			SELECT tenant_id,source_id,upstream_id,version,2 FROM inserted`, tenant, source.ID, first, min(first+9_999, inventory-1))
			return err
		}))
	}
	t.Logf("隔离库已生成 %d 条有效成员，用时 %s", inventory-1, time.Since(started))
	write := func(key string, rev int64, uuid string) (intelligence.Sync, error) {
		document := json.RawMessage(fmt.Sprintf(`{"Attribute":[{"uuid":%q,"type":"ip-dst","value":"192.0.2.42","to_ids":true,"timestamp":%d}]}`, uuid, int64(1700000000)))
		feed, err := intelligence.Parse(intelligence.MISP, document)
		if err != nil {
			return intelligence.Sync{}, err
		}
		return db.Runtime.ApplyIntelFeed(ctx, user, source.ID, key, intelligence.Import{ExpectedRevision: rev, Mode: "incremental", Document: document}, feed, es)
	}
	const last = "00000000-0000-4000-8000-000000000001"
	started = time.Now()
	accepted, err := write("admit_last", 2, last)
	require(t, err)
	if accepted.Supported != 1 || accepted.Revision != 3 || accepted.EvidenceSHA256 == "" {
		t.Fatalf("边界批次缺少版本或原文回执 %+v", accepted)
	}
	retry, err := write("admit_last", 2, last)
	require(t, err)
	if retry.ID != accepted.ID {
		t.Fatal("重复批次生成了新的回执")
	}
	_, err = write("exceed_quota", 3, "00000000-0000-4000-8000-000000000002")
	if !errors.Is(err, intelligence.ErrLimit) {
		t.Fatalf("第 %d 条成员未按配额拒绝，得到 %v", inventory+1, err)
	}
	var versions, members, countedVersions, countedMembers int
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM intelligence_versions WHERE tenant_id=$1),(SELECT count(*) FROM intelligence_memberships WHERE tenant_id=$1 AND retired IS NULL),stored_versions,current_members FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, tenant, source.ID).Scan(&versions, &members, &countedVersions, &countedMembers)
	}))
	if versions != inventory || members != inventory || countedVersions != versions || countedMembers != members {
		t.Fatalf("库存核对不符，实际版本／成员 %d／%d，配额计数 %d／%d", versions, members, countedVersions, countedMembers)
	}
	t.Logf("百万边界写入、幂等重试、超额回滚及库存核对用时 %s", time.Since(started))

	now := time.Now().UTC()
	event := model.Alert{TenantID: tenant, EventID: "capacity_event", RawSHA256: strings.Repeat("b", 64), ObservedAt: now, ReceivedAt: now, Destination: model.Endpoint{IP: "192.0.2.42"}}
	event.Event.Kind = "alert"
	docs := []model.Alert{event}
	values := [][]intelligence.Observed{intelligence.Observations(event)}
	started = time.Now()
	require(t, db.Runtime.RecordIntelHits(ctx, tenant, "alerts", docs))
	hits, err := db.Runtime.IntelHits(ctx, user, intelligence.Query{Limit: 10})
	require(t, err)
	if len(hits.Items) != 1 || hits.Items[0].UpstreamID != last {
		t.Fatalf("实时命中未返回边界批次 %+v", hits)
	}
	for _, tc := range []struct {
		revision int64
		expected int
	}{{2, 0}, {3, 1}} {
		lease := store.IntelHistoryLease{Actor: user, Snapshot: map[string]int64{source.ID: tc.revision}}
		matcher, err := db.Runtime.IntelHistoryCandidates(ctx, lease, docs, values)
		require(t, err)
		result, overflow := matcher.Match(event, "alerts", values[0], nil)
		if overflow || len(result) != tc.expected || len(result) == 1 && result[0].UpstreamID != last {
			t.Fatalf("冻结修订 %d 的命中错误 %+v", tc.revision, result)
		}
	}
	t.Logf("库存 %d，实时匹配和两个冻结快照回读用时 %s", members, time.Since(started))
}
