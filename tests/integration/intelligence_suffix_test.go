//go:build integration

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

func TestIntelligenceSuffixResyncPreservesFrozenEvidence(t *testing.T) {
	ctx := t.Context()
	db := newIsolatedDatabase(t, ctx)
	tenant := store.RandomID("it_intel_suffix_")
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "情报后缀升级夹具", tenant, store.Token(), "admin"))
	user, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	source, err := db.Runtime.CreateIntelSource(ctx, user, "suffix_source", intelligence.NewSource{SourceSpec: intelligence.SourceSpec{
		Name: "后缀来源", Owner: "情报组", License: "验收", Residency: "隔离库", Sharing: "tenant", Trust: "trusted", Format: intelligence.STIX,
	}}, outbound.Policy{}, nil)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		res, err := es.API.DeleteByQuery([]string{"sb-intelligence-evidence-v1"}, strings.NewReader(`{"query":{"term":{"tenant_id":"`+tenant+`"}}}`), es.API.DeleteByQuery.WithContext(clean), es.API.DeleteByQuery.WithRefresh(true))
		require(t, err)
		defer res.Body.Close()
		if res.IsError() && res.StatusCode != 404 {
			t.Errorf("清理后缀夹具失败 %d", res.StatusCode)
		}
	})

	indicator := func(id int, pattern string) string {
		return fmt.Sprintf(`{"type":"indicator","spec_version":"2.1","pattern_type":"stix","id":"indicator--00000000-0000-4000-8000-%012d","modified":"2025-01-01T00:00:00Z","valid_from":"2025-01-01T00:00:00Z","pattern":%q}`, id, pattern)
	}
	suffix := indicator(1, "[domain-name:value LIKE '%.example.test']")
	exact := indicator(2, "[domain-name:value = 'child.example.test']")
	bundle := func(objects ...string) json.RawMessage {
		return json.RawMessage(`{"type":"bundle","objects":[` + strings.Join(objects, ",") + `]}`)
	}
	sync := func(key string, rev int64, raw json.RawMessage, legacy bool, archive *store.Elasticsearch) (intelligence.Sync, error) {
		feed, err := intelligence.Parse(intelligence.STIX, raw)
		require(t, err)
		if legacy {
			// 复现升级前的解释，仍由正式导入事务归档同一份原文。
			feed.Versions[0].Kind, feed.Versions[0].Value, feed.Versions[0].State = "", "", "unsupported"
		}
		return db.Runtime.ApplyIntelFeed(ctx, user, source.ID, key, intelligence.Import{ExpectedRevision: rev, Mode: "incremental", Document: raw}, feed, archive)
	}
	first, err := sync("legacy", 1, bundle(suffix, exact), true, es)
	require(t, err)
	if first.Supported != 1 || first.Skipped != 1 {
		t.Fatal("旧版导入回执错误", first)
	}
	event := model.Alert{TenantID: tenant, EventID: "before_resync", RawSHA256: strings.Repeat("a", 64), ObservedAt: time.Now().UTC(), ReceivedAt: time.Now().UTC()}
	event.Event.Kind, event.HTTP.Hostname = "alert", "child.example.test"
	require(t, db.Runtime.RecordIntelHits(ctx, tenant, "alerts", []model.Alert{event}))
	hits := func() []intelligence.Hit {
		page, err := db.Runtime.IntelHits(ctx, user, intelligence.Query{Limit: 20})
		require(t, err)
		return page.Items
	}
	original := hits()
	if len(original) != 1 || original[0].Kind != "domain" {
		t.Fatal("旧告警应只有精确命中", original)
	}
	rewritten := strings.Replace(suffix, `"type":"indicator"`, `"type":"indicator","description":"不同的原文"`, 1)
	if _, err := sync("changed_raw", 2, bundle(rewritten), false, es); !errors.Is(err, store.ErrConflict) {
		t.Fatal("不同原文不能启用旧版本", err)
	}
	if _, err := sync("without_archive", 2, bundle(suffix), false, nil); !errors.Is(err, intelligence.ErrUpstream) {
		t.Fatal("缺少归档时不能启用", err)
	}
	// 新批次的页内容不同，同时提供一条新发布的后缀。旧对象按自己的上游编号和版本核对。
	raw := bundle(indicator(3, "[domain-name:value LIKE '%.fresh.test']"), suffix)
	saved, err := sync("promote", 2, raw, false, es)
	require(t, err)
	retry, err := sync("promote", 2, raw, false, es)
	require(t, err)
	if retry.ID != saved.ID || saved.Revision != 3 || saved.Supported != 2 {
		t.Fatal("新解释修订或幂等回执错误", saved, retry)
	}
	if _, err := sync("changed_after", 3, bundle(indicator(1, "[domain-name:value MATCHES 'other']")), false, es); !errors.Is(err, store.ErrConflict) {
		t.Fatal("已启用的版本接受了不同的上游模式", err)
	}
	require(t, db.Runtime.RecordIntelHits(ctx, tenant, "alerts", []model.Alert{event}))
	if actual := hits(); len(actual) != 1 || actual[0].ID != original[0].ID {
		t.Fatal("已收到的旧告警被重新解释", actual)
	}
	values := [][]intelligence.Observed{intelligence.Observations(event)}
	for _, tc := range []struct {
		revision int64
		hits     int
	}{{2, 1}, {3, 2}} {
		lease := store.IntelHistoryLease{Actor: user, Snapshot: map[string]int64{source.ID: tc.revision}}
		matcher, err := db.Runtime.IntelHistoryCandidates(ctx, lease, []model.Alert{event}, values)
		require(t, err)
		found, overflow := matcher.Match(event, "alerts", values[0], nil)
		if overflow || len(found) != tc.hits {
			t.Fatalf("冻结修订 %d 应有 %d 项，实际 %+v", tc.revision, tc.hits, found)
		}
	}
	for i, name := range []string{"second.child.example.test", "sub.fresh.test", "example.test", "notexample.test", "fresh.test"} {
		event.EventID, event.HTTP.Hostname, event.ReceivedAt = fmt.Sprintf("after_resync_%d", i), name, time.Now().UTC()
		require(t, db.Runtime.RecordIntelHits(ctx, tenant, "alerts", []model.Alert{event}))
	}
	got := hits()
	if len(got) != 3 {
		t.Fatal("子域、裸域或相似域的实时结果错误", got)
	}
	catalog, err := db.Runtime.IntelIndicators(ctx, user, intelligence.Query{Limit: 10})
	require(t, err)
	if len(catalog.Items) != 3 || catalog.Items[0].Kind != "domain_suffix" || catalog.Items[0].CurrentState != "active" {
		t.Fatal("目录未反映新解释", catalog)
	}
	var state, kind, normalized string
	require(t, db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var originalWritable bool
		if err := tx.QueryRow(ctx, `SELECT has_column_privilege(current_user,'intelligence_versions','fingerprint','UPDATE')`).Scan(&originalWritable); err != nil {
			return err
		}
		if originalWritable {
			return errors.New("运行角色可以覆盖原版本指纹")
		}
		return tx.QueryRow(ctx, `SELECT state,kind,reparsed_suffix FROM intelligence_versions WHERE tenant_id=$1 AND source_id=$2 AND upstream_id=$3`, tenant, source.ID, catalog.Items[0].UpstreamID).Scan(&state, &kind, &normalized)
	}))
	if state != "unsupported" || kind != "" || normalized != "example.test" {
		t.Fatal("原始版本或核对后的解释丢失", state, kind, normalized)
	}
}
