//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/buildinfo"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/rulepack"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

// 内置规则的原文只能到达执行任务的采集器，不出现在数据库明文列、任务、列表、条目、下载和单条查询中。
func TestBuiltinRulesStaySealedWhileRemainingPublishable(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 80*time.Second)
	defer stop()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_builtin_"), store.RandomID("it_builtin_")
	password := store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "内置规则夹具", id, password, "admin"))
	}
	user, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	vault, err := secrets.New(strings.Repeat("07", 32))
	require(t, err)
	db.Runtime.RuleVault = vault
	keys := t.TempDir()
	require(t, upgrade.Main(ctx, []string{"keys", "--dir", keys}, new(bytes.Buffer), upgrade.Collector{}))
	private, err := upgrade.LoadPrivateKey(filepath.Join(keys, "release.key"))
	require(t, err)
	samples, err := replay.NewLocal(filepath.Join(t.TempDir(), "samples"), 100<<20)
	require(t, err)
	commands, signer, err := ed25519.GenerateKey(nil)
	require(t, err)
	service := &platform.API{DB: db.Runtime, Signer: signer, Samples: samples, Vault: vault, Upgrades: upgrade.Desk{PublicKey: filepath.Join(keys, "release.pub")}}
	owner := authenticatedFaultHTTP(t, ctx, db.Runtime, service, tenant, password)

	const marker = "sealed-marker-content"
	text := func(revision string) string {
		return `alert tcp any any -> any any (msg:"内置夹具"; content:"` + marker + `"; sid:2000551; rev:` + revision + `;)` + "\n"
	}
	header := func(version string, at time.Time, body string) rulepack.Header {
		return rulepack.Header{Name: "平台内置规则", Version: version, ReleasedAt: at, Rules: 1, Bytes: int64(len(body)), SHA256: control.Digest([]byte(body)), Notice: "许可说明"}
	}
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	installed, err := db.Runtime.InstallBuiltinRules(ctx, user, header("1", first, text("1")), text("1"), "install")
	require(t, err)
	if installed.Version != "1" || installed.Revision != 1 || installed.Rules != 1 {
		t.Fatalf("安装结果不正确 %+v", installed)
	}
	if again, err := db.Runtime.InstallBuiltinRules(ctx, user, header("1", first, text("1")), text("1"), "again"); err != nil || again.Revision != 1 {
		t.Fatal("重复安装产生了新修订", again, err)
	}
	if _, err := db.Runtime.InstallBuiltinRules(ctx, user, header("0", first.AddDate(0, 0, -1), text("0")), text("0"), "old"); !errors.Is(err, store.ErrBuiltinOlder) {
		t.Fatal("接受了较早的版本", err)
	}
	// 用户不能覆盖内置规则，例外可以保存并在升级后继续有效。
	if _, err := db.Runtime.SaveRulePackage(ctx, user, installed.PackageID, "覆盖", text("9"), 1, "override"); !errors.Is(err, store.ErrBuiltinRules) {
		t.Fatal("用户规则覆盖了内置规则", err)
	}
	entry := rulepolicy.Entry{SID: 2000551, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.0/24"}, Reason: "夹具例外", ExpiresAt: time.Now().Add(time.Hour).UTC()}
	draft, err := db.Runtime.SaveRuleExceptions(ctx, user, installed.PackageID, 1, []rulepolicy.Entry{entry}, "exception")
	require(t, err)
	if draft.Revision != 2 || strings.Contains(draft.Compiled, marker) {
		t.Fatal("例外结果不正确", draft)
	}
	updated, err := db.Runtime.InstallBuiltinRules(ctx, user, header("2", first.AddDate(0, 0, 9), text("2")), text("2"), "update")
	require(t, err)
	if updated.Revision != 3 || updated.PackageID != installed.PackageID {
		t.Fatalf("没有沿用原规则包 %+v", updated)
	}
	if kept, err := db.Runtime.RuleExceptions(ctx, user, installed.PackageID); err != nil || len(kept.Policy.Entries) != 1 {
		t.Fatal("升级后例外丢失", kept, err)
	}

	// 发布并取得任务固定的正文。
	health, err := json.Marshal(model.HostHealth{ObservedAt: time.Now().UTC(), RegisteredRulesAvailable: true, RegisteredRulesSHA256: control.Digest([]byte("prior")),
		CommandSignerSHA256: control.Digest(commands), TaskCapabilities: []string{"rules.validate", "rules.replay", "rules.apply", control.RuleRollbackCapability, control.RuleTransferCapability}})
	require(t, err)
	_, err = db.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,registration_id,name,active,last_seen,health) VALUES($1,'probe_a','probe_a','夹具探针',true,now(),$2)`, tenant, health)
	require(t, err)
	rules, err := db.Runtime.RulePackageForSensor(ctx, tenant, installed.PackageID, 3, "probe_a", "probe_a")
	require(t, err)
	payload, err := control.RulePayload(rules)
	require(t, err)
	if !strings.Contains(rules.Text, marker) || !rules.Private || bytes.Contains(payload, []byte(marker)) {
		t.Fatal("内置规则写入了任务载荷")
	}
	task, err := db.Runtime.CreateTask(ctx, user, "probe_a", "rules.validate", "validate_builtin", payload, signer)
	require(t, err)
	_, err = db.Owner.Pool.Exec(ctx, `UPDATE sensor_tasks SET state='running' WHERE tenant_id=$1 AND id=$2`, tenant, task)
	require(t, err)
	identity := transport.SensorIdentity{TenantID: tenant, SensorID: "probe_a", RegistrationID: "probe_a"}
	if got, err := db.Runtime.RuleTextForTask(ctx, identity, task, rules.SHA256); err != nil || got != rules.Text {
		t.Fatal("采集器没有取得完整正文", err)
	}

	read := func(path string) string {
		var out json.RawMessage
		owner.request("GET", path, "", nil, &out, 200)
		return string(out)
	}
	list := read("/rule-packages")
	if !strings.Contains(list, `"builtin":true`) || strings.Contains(list, marker) {
		t.Fatal("列表没有标明内置规则或泄露原文", list)
	}
	base := "/rule-packages/" + installed.PackageID + "/3"
	if detail := read(base); strings.Contains(detail, marker) || !strings.Contains(detail, `"rules":1`) {
		t.Fatal("详情泄露原文或没有数量", detail)
	}
	owner.request("GET", base+"/text", "", nil, nil, 403)
	if single := read("/rules/2000551?revision=2"); strings.Contains(single, marker) || !strings.Contains(single, "内置夹具") {
		t.Fatal("单条查询泄露原文", single)
	}
	if state := read("/builtin-rules"); !strings.Contains(state, `"version":"2"`) || strings.Contains(state, "reason") {
		t.Fatal("内置规则状态不正确", state)
	}
	var leaked int
	require(t, db.Owner.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM rule_packages WHERE rules_text<>'')+(SELECT count(*) FROM rule_release_artifacts WHERE rules_text<>'')
		+(SELECT count(*) FROM sensor_tasks WHERE command::text LIKE '%'||$1||'%')+(SELECT count(*) FROM sealed_rule_texts WHERE position(convert_to($1,'UTF8') IN ciphertext)>0)`, marker).Scan(&leaked))
	if leaked != 0 {
		t.Fatal("数据库中仍有原文", leaked)
	}
	// 没有凭据密钥的进程不能读取，密文也不能换到其他组织使用。
	db.Runtime.RuleVault = nil
	if _, err := db.Runtime.RulePackageText(ctx, tenant, installed.PackageID, 3); err == nil {
		t.Fatal("没有密钥仍取得原文")
	}
	db.Runtime.RuleVault = vault

	// 随安装包提供的文件自动装入还没有该版本的组织，不影响已有更新版本的组织。
	bundle := filepath.Join(t.TempDir(), "builtin.sbrules")
	data, err := rulepack.Build(rulepack.Header{Name: "平台内置规则", Version: "1.5", ReleasedAt: first.AddDate(0, 0, 4)}, text("1"), private)
	require(t, err)
	require(t, os.WriteFile(bundle, data, 0o644))
	buildinfo.RulesKey = rulepack.ContentKey(private)
	defer func() { buildinfo.RulesKey = "" }()
	call, cancel := context.WithTimeout(ctx, 9*time.Second)
	service.MaintainBuiltinRules(call, bundle)
	cancel()
	for id, want := range map[string]string{tenant: "2", foreign: "1.5"} {
		current, err := db.Runtime.BuiltinRules(ctx, id)
		require(t, err)
		if current == nil || current.Version != want {
			t.Errorf("自动装入结果不正确 %s %+v", id, current)
		}
	}
	// 页面上传同一发布者的更新版本。
	data, err = rulepack.Build(rulepack.Header{Name: "平台内置规则", Version: "3", ReleasedAt: first.AddDate(0, 1, 0)}, text("3"), private)
	require(t, err)
	var uploaded json.RawMessage
	owner.request("POST", "/builtin-rules", "", data, &uploaded, 201)
	if body := string(uploaded); strings.Contains(body, marker) || !strings.Contains(body, `"version":"3"`) {
		t.Fatal("上传结果不正确", body)
	}
	owner.request("POST", "/builtin-rules", "", data[:len(data)-1], nil, 400)
}
