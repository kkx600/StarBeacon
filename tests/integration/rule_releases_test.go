//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func TestRuleReleaseAllCollectorsFreezesDomainArtifactsAndQueuesOffline(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 80*time.Second)
	defer stop()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_release_"), store.RandomID("it_release_")
	password := store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "全量规则发布夹具", id, password, "admin"))
	}
	u, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	pub, signer, err := ed25519.GenerateKey(nil)
	require(t, err)
	samples, err := replay.NewLocal(filepath.Join(t.TempDir(), "samples"), 100<<20)
	require(t, err)
	api := func(account string) *liveHTTP {
		return authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime, Signer: signer, Samples: samples}, account, password)
	}
	owner, other := api(tenant), api(foreign)
	for _, id := range []string{"sample_positive", "sample_negative"} {
		require(t, db.Runtime.ReserveSample(ctx, u, replay.Sample{ID: id, Name: "协议夹具", Size: 32}, 100<<20))
		require(t, db.Runtime.CompleteSample(ctx, u, id, control.Digest([]byte(id)), "pcap", "fixture"))
	}
	const rule = `alert tcp any any -> any any (msg:"发布夹具"; content:"fixture"; sid:1000551; rev:1;)`
	pkg, err := db.Runtime.SaveRulePackage(ctx, u, "test_pkg", "采集器规则", rule, 0, "first")
	require(t, err)
	raw, err := json.Marshal(model.HostHealth{ObservedAt: time.Now().UTC(), RegisteredRulesAvailable: true,
		RegisteredRulesSHA256: control.Digest([]byte("prior")), CommandSignerSHA256: control.Digest(pub),
		TaskCapabilities: []string{"rules.validate", "rules.replay", "rules.apply", control.RuleRollbackCapability}})
	require(t, err)
	for _, sensor := range []struct{ id, domain string }{
		{"probe_a", "远端-A"}, {"probe_b", "远端-B"}, {"probe_c", ""}, {"probe_disabled", "远端-B"},
	} {
		_, err := db.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,registration_id,name,active,last_seen,health)
		 VALUES($1,$2,$2,$2,$3,CASE WHEN $4 THEN now() END,$5)`, tenant, sensor.id, sensor.id != "probe_disabled", sensor.id != "probe_b", raw)
		require(t, err)
		if sensor.domain != "" {
			_, err = db.Owner.Pool.Exec(ctx, `INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,
			 name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
			 VALUES($1,$2,'eve','default',$2,$2,$3,'夹具来源',$4,'active',1,100,8192,now())`, tenant, sensor.id, sensor.domain, u.ID)
			require(t, err)
		}
	}
	asset := func(id, domain, ip string, expected int64) {
		t.Helper()
		raw, err := json.Marshal(inventory.Asset{Name: id, NetworkDomain: domain, Active: true, OrganizationID: "fixture_org",
			Criticality: "normal", Interfaces: []inventory.Interface{{Name: "夹具接口", IPs: []string{ip}}}})
		require(t, err)
		_, err = db.Runtime.SaveInventory(ctx, u, "assets", id, expected, raw, "fixture_asset")
		require(t, err)
	}
	_, err = db.Runtime.SaveInventory(ctx, u, "organizations", "fixture_org", 0, json.RawMessage(`{"name":"夹具组织","active":true}`), "fixture_org")
	require(t, err)
	asset("asset_a", "远端-A", "192.0.2.10", 0)
	asset("asset_b", "远端-B", "192.0.2.20", 0)
	requested := []rulepolicy.Entry{{SID: 1000551, Kind: "suppress", Track: "by_src", Scope: &rulepolicy.Scope{Kind: "organization", ID: "fixture_org"},
		Reason: "合成流量例外", ExpiresAt: time.Now().Add(time.Hour)}}
	var scoped store.RuleExceptionDraft
	owner.request("POST", "/rule-packages/test_pkg/exceptions", "", map[string]any{"expected_revision": 1, "entries": requested}, &scoped, 201)
	if scoped.Revision != 2 || len(scoped.Domains) != 2 || scoped.Policy.Entries[0].Scope.Networks["远端-A"][0] != "192.0.2.10/32" {
		t.Fatal("组织例外没有冻结当前网络域成员", scoped)
	}
	asset("asset_a", "远端-A", "192.0.2.30", 1)
	input := store.RuleReleaseRequest{PackageID: pkg.ID, PackageRevision: scoped.Revision, PositiveSampleID: "sample_positive", NegativeSampleID: "sample_negative"}
	const path = "/rule-releases"
	var release, replayed store.RuleRelease
	owner.request("POST", path, "fixture_release", input, &release, 202)
	owner.request("POST", path, "fixture_release", input, &replayed, 202)
	if release.ID != replayed.ID || release.Targets != 3 || release.NextExpiry == nil {
		t.Fatal("一次提交没有加入所有启用采集器或重试重复创建", release, replayed)
	}
	changed := input
	changed.PackageRevision = 1
	owner.request("POST", path, "fixture_release", changed, nil, 409)
	other.request("GET", path+"/"+release.ID+"/deployments", "", nil, nil, 404)
	var page store.RuleReleaseDeployments
	detail := path + "/" + release.ID + "/deployments"
	owner.request("GET", detail, "", nil, &page, 200)
	if len(page.Items) != 3 || page.Items[0].NetworkDomain != "远端-A" || page.Items[1].NetworkDomain != "远端-B" ||
		page.Items[0].SHA256 == page.Items[1].SHA256 || page.Items[2].SHA256 != control.Digest([]byte(rule)) {
		t.Fatal("各域制品摘要或无域采集器的基础规则不一致", page.Items)
	}
	_, err = db.Runtime.SweepRuleSync(ctx, tenant, signer)
	require(t, err)
	owner.request("GET", detail, "", nil, &page, 200)
	if page.Items[0].State != "validating" || page.Items[1].Code != "sensor_offline" || page.Items[2].State != "validating" {
		t.Fatal("在线采集器未立即排程或离线采集器被遗漏", page.Items)
	}
	assertSigned := func(sensor, ip string) {
		t.Helper()
		identity := transport.SensorIdentity{TenantID: tenant, SensorID: sensor, RegistrationID: sensor}
		pending, err := db.Runtime.NextTask(ctx, identity)
		require(t, err)
		if pending == nil {
			t.Fatal("采集器没有自己的签名任务", sensor)
		}
		command, err := control.Decode(pending.Command, pending.Signature, pub, tenant, sensor, sensor, time.Now())
		require(t, err)
		var target control.RulePackage
		require(t, json.Unmarshal(command.Payload, &target))
		_, policy, err := rulepolicy.Split(target.Text)
		require(t, err)
		compiled, _, err := rulepolicy.Render(policy, nil, time.Now())
		require(t, err)
		if command.Kind != "rules.validate" || !strings.Contains(string(compiled), ip+"/32") || strings.Contains(string(compiled), "192.0.2.30") {
			t.Fatal("任务没有使用已冻结本域的例外", sensor, string(compiled))
		}
	}
	assertSigned("probe_a", "192.0.2.10")
	_, err = db.Owner.Pool.Exec(ctx, `UPDATE sensors SET last_seen=now() WHERE tenant_id=$1 AND id='probe_b'`, tenant)
	require(t, err)
	_, err = db.Owner.Pool.Exec(ctx, `UPDATE rule_sync_plans SET next_at=now() WHERE tenant_id=$1 AND sensor_id='probe_b'`, tenant)
	require(t, err)
	_, err = db.Runtime.SweepRuleSync(ctx, tenant, signer)
	require(t, err)
	assertSigned("probe_b", "192.0.2.20")

	group, err := json.Marshal(inventory.Group{Name: "发布夹具组", Active: true, Rule: &inventory.GroupRule{OrganizationID: "fixture_org"}})
	require(t, err)
	_, err = db.Runtime.SaveInventory(ctx, u, "groups", "fixture_group", 0, group, "fixture_group")
	require(t, err)
	expires := time.Now().Add(6 * time.Second).UTC()
	requested[0].Scope = &rulepolicy.Scope{Kind: "asset_group", ID: "fixture_group"}
	requested[0].ExpiresAt = expires
	owner.request("POST", "/rule-packages/test_pkg/exceptions", "", map[string]any{"expected_revision": 2, "entries": requested}, &scoped, 201)
	if len(scoped.Domains) != 2 || !strings.Contains(scoped.Domains[0].Compiled, "192.0.2.30/32") {
		t.Fatal("动态资产组没有按本次修订解析地址", scoped.Domains)
	}
	input.PackageRevision = scoped.Revision
	var expiring store.RuleRelease
	owner.request("POST", path, "expiring_release", input, &expiring, 202)
	if expiring.NextExpiry == nil {
		t.Fatal("发布记录没有登记例外到期时间")
	}
	timer := time.NewTimer(time.Until(expires) + 30*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	require(t, db.Runtime.SweepRuleReleaseExpiry(ctx, tenant))
	require(t, db.Runtime.SweepRuleReleaseExpiry(ctx, tenant))
	var history store.RuleReleasePage
	owner.request("GET", path, "", nil, &history, 200)
	if len(history.Items) != 3 || history.Items[0].PreviousReleaseID != expiring.ID || history.Items[0].NextExpiry != nil || history.Items[1].SupersededAt == nil {
		t.Fatal("到期处理没有生成唯一后继发布", history.Items)
	}
	owner.request("GET", path+"/"+history.Items[0].ID+"/deployments", "", nil, &page, 200)
	for _, deployment := range page.Items {
		if deployment.SHA256 != control.Digest([]byte(rule)) {
			t.Fatal("到期后仍发布过期例外", deployment)
		}
	}
}
