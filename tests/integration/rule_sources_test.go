//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesource"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/tests/support/testtuf"
)

func TestRuleSourceSignedImportAdoptionAndTenantIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_rules_"), store.RandomID("it_rules_")
	password := store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "签名规则夹具", id, password, "admin"))
	}
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "签名规则夹具", tenant+"_viewer", password, "viewer"))
	newAPI := func(username string) *liveHTTP {
		return authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime}, username, password)
	}
	owner, other, viewer := newAPI(tenant), newAPI(foreign), newAPI(tenant+"_viewer")
	const path = "/rule-sources"
	root, signer := testtuf.Root(t)
	request := map[string]any{
		"channel":       rulesource.Channel{Name: "签名规则", License: "Apache-2.0", Mode: "offline", Target: "stable.rules"},
		"root_metadata": json.RawMessage(root),
	}
	var source, duplicate rulesource.Source
	owner.request("POST", path, "test-source-create", request, &source, 201)
	owner.request("POST", path, "test-source-create", request, &duplicate, 201)
	if source.ID != duplicate.ID || source.Enabled || source.Revision != 1 {
		t.Fatalf("相同登记请求未复用停用来源：%+v / %+v", source, duplicate)
	}
	viewer.request("POST", path, "test-source-create", request, nil, 403)
	item := path + "/" + source.ID
	other.request("GET", item+"/snapshots", "", nil, nil, 404)
	archive := testtuf.ZIP(t, testtuf.Repository(t, signer, 2))
	owner.request("POST", item+"/import", "", archive, nil, 404)
	owner.request("PATCH", item, "", map[string]any{"enabled": true, "expected_revision": source.Revision}, &source, 200)
	owner.request("PATCH", item, "", map[string]any{"enabled": false, "expected_revision": 1}, nil, 409)
	other.request("POST", item+"/import", "", archive, nil, 404)
	var snapshot, repeated rulesource.Snapshot
	owner.request("POST", item+"/import", "", archive, &snapshot, 200)
	owner.request("POST", item+"/import", "", archive, &repeated, 200)
	if snapshot.ID != repeated.ID || snapshot.Proof.TimestampVersion != 2 || snapshot.RulesText != "" {
		t.Fatalf("验证结果没有复用不可变快照或泄露正文：%+v / %+v", snapshot, repeated)
	}
	detail := item + "/snapshots/" + snapshot.ID
	other.request("GET", detail, "", nil, nil, 404)
	owner.request("GET", detail, "", nil, &repeated, 200)
	if repeated.RulesText != testtuf.Rules || repeated.RulesSHA256 != store.Hash(testtuf.Rules) {
		t.Fatalf("详情缺少签名正文或正文摘要：%+v", repeated)
	}
	adopt := map[string]any{"package_id": "source_draft", "name": "验收草稿", "expected_revision": 0}
	var draft store.RulePackage
	owner.request("POST", detail+"/adopt", "", adopt, &draft, 201)
	owner.request("POST", detail+"/adopt", "", adopt, nil, 409)
	if draft.Revision != 1 || draft.SourceID == nil || *draft.SourceID != source.ID || draft.SnapshotID == nil || *draft.SnapshotID != snapshot.ID {
		t.Fatalf("草稿缺少不可变来源证明：%+v", draft)
	}
	now := time.Now().UTC()
	exception := rulepolicy.Entry{SID: 1000501, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.10/32"},
		Reason: "夹具降噪", ExpiresAt: now.Add(time.Hour)}
	forged, err := rulepolicy.Encode(testtuf.Rules, rulepolicy.Policy{Author: "fixture_forged", RegisteredAt: now, Entries: []rulepolicy.Entry{exception}})
	require(t, err)
	owner.request("POST", "/rule-packages", "", map[string]any{"id": draft.ID, "name": draft.Name, "expected_revision": 1, "text": forged}, nil, 400)
	exceptions := "/rule-packages/" + draft.ID + "/exceptions"
	owner.request("POST", exceptions, "", map[string]any{"expected_revision": 1, "entries": []rulepolicy.Entry{exception}}, nil, 201)
	owner.request("POST", "/rule-packages", "", map[string]any{"id": draft.ID, "name": draft.Name, "expected_revision": 2,
		"text": strings.Replace(testtuf.Rules, "rev:1", "rev:2", 1)}, &draft, 201)
	if draft.Revision != 3 || draft.SourceID == nil || *draft.SourceID != source.ID {
		t.Fatal("常规编辑未保留此前的来源和修订链", draft)
	}
	var policy store.RuleExceptionDraft
	owner.request("GET", exceptions, "", nil, &policy, 200)
	if len(policy.Policy.Entries) != 1 || policy.Policy.Author == "fixture_forged" || !strings.Contains(policy.Compiled, "192.0.2.10/32") {
		t.Fatalf("常规编辑改变了实际例外或作者：%+v", policy)
	}

	// 新应用实例须使用仓库持久记录拒绝旧签名包；历史仍可查询。
	owner = newAPI(tenant)
	rollback := testtuf.ZIP(t, testtuf.Repository(t, signer, 1))
	owner.request("POST", item+"/import", "", rollback, nil, 422)
	owner.request("GET", detail, "", nil, &snapshot, 200)
	owner.request("POST", detail+"/adopt", "", map[string]any{"package_id": "later_draft", "name": "验收草稿", "expected_revision": 0}, nil, 404)
}
