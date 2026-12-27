//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// 使用真实的 PostgreSQL、发布调度、签名与回执入口，十台设备的执行结果由夹具产生。
func TestRuleReleasePerSensorRollbackAndUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newRolloutFixture(t, ctx)
	f.create(t, ctx, "restore", 10)
	db, tenant := f.f.Runtime, f.u.TenantID
	pub := f.signer.Public().(ed25519.PublicKey)
	config := control.Digest([]byte("检测配置"))
	profile := control.Digest([]byte("检测剖面"))
	heartbeat := func(sensor, sha string, upgraded bool) {
		t.Helper()
		now := time.Now().UTC()
		h := model.HostHealth{ObservedAt: now, RegisteredRulesAvailable: true, RegisteredRulesSHA256: sha, CommandSignerSHA256: control.Digest(pub),
			TaskCapabilities: []string{"rules.validate", "rules.replay", "rules.apply"},
			EngineHealth: &enginehealth.Report{SchemaVersion: enginehealth.Schema, State: "observed", Source: "managed_process", ObservedAt: now, StartedAt: now.Add(-time.Hour),
				PID: 42, ConfigSHA256: config, RulesSHA256: sha, FileRuleCount: 1, RulesLoaded: 1}}
		if upgraded {
			h.TaskCapabilities = append(h.TaskCapabilities, control.RuleRollbackCapability)
		}
		_, err := f.f.Owner.Pool.Exec(ctx, `UPDATE sensors SET last_seen=now(),health=$3 WHERE tenant_id=$1 AND ($2='' OR id=$2)`, tenant, sensor, h)
		require(t, err)
	}
	publish := func(rev int64, key string) store.RuleRelease {
		t.Helper()
		r, err := db.CreateRuleRelease(ctx, f.u, store.RuleReleaseRequest{PackageID: f.rule.ID, PackageRevision: rev, PositiveSampleID: "rollout_sample_0", NegativeSampleID: "rollout_sample_1"}, key, key)
		require(t, err)
		if r.Targets != 10 {
			t.Fatal("遗漏启用设备", r.Targets)
		}
		return r
	}
	pulse := func(r store.RuleRelease) []store.RuleReleaseDeployment {
		t.Helper()
		_, err := f.f.Owner.Pool.Exec(ctx, `UPDATE rule_sync_plans SET next_at=now() WHERE tenant_id=$1 AND release_id IS NOT NULL`, tenant)
		require(t, err)
		_, err = db.SweepRuleSync(ctx, tenant, f.signer)
		require(t, err)
		page, err := db.RuleReleaseDeployments(ctx, f.u, r.ID, "", 20)
		require(t, err)
		if len(page.Items) != 10 {
			t.Fatal("缺少目标", len(page.Items))
		}
		return page.Items
	}
	identity := func(d store.RuleReleaseDeployment) transport.SensorIdentity {
		return transport.SensorIdentity{TenantID: tenant, SensorID: d.SensorID, RegistrationID: d.RegistrationID}
	}
	previous := control.Digest([]byte("previous"))
	const first = "sensor_restore_0"
	heartbeat("", previous, true)
	heartbeat(first, previous, false)
	start := publish(1, "initial")
	rows := pulse(start)
	if rows[0].Code != "upgrade_required" || rows[0].Tasks[0] != "" || rows[1].State != "validating" {
		t.Fatal("旧版等待阻挡了其他设备或提前发出了命令", rows[0], rows[1])
	}
	// 新版采集器未开放发布或采集未启动时，不能提示为需要升级。
	_, err := f.f.Owner.Pool.Exec(ctx, `UPDATE sensors SET health=jsonb_set(health,'{task_capabilities}',$3::jsonb) WHERE tenant_id=$1 AND id=$2`, tenant, first, `["rules.validate","rules.replay","`+control.RuleTransferCapability+`"]`)
	require(t, err)
	if closed := pulse(start)[0]; closed.Code != "rule_apply_unavailable" || closed.Tasks[0] != "" {
		t.Fatal("没有说明采集器未开放规则发布", closed)
	}
	heartbeat(first, previous, true)
	oldTasks := map[string]string{}
	execute := func(d store.RuleReleaseDeployment, stage int, outcome string) {
		t.Helper()
		id := identity(d)
		delivery, err := db.NextTask(ctx, id)
		require(t, err)
		if delivery == nil || delivery.ID != d.Tasks[stage] {
			t.Fatal("未收到目标设备的签名任务", d.SensorID, d.State, stage, d.Code)
		}
		c, err := control.Decode(delivery.Command, delivery.Signature, pub, tenant, id.SensorID, id.RegistrationID, time.Now())
		require(t, err)
		var pkg control.RulePackage
		var sample control.Replay
		if stage == 1 || stage == 2 {
			require(t, json.Unmarshal(c.Payload, &sample))
			pkg = *sample.Package
		} else {
			require(t, json.Unmarshal(c.Payload, &pkg))
		}
		started := time.Now().UTC()
		result := map[string]any{"package_id": pkg.PackageID, "revision": pkg.Revision, "engine_version": pkg.EngineVersion,
			"config_sha256": config, "profile_sha256": profile, "sha256": pkg.SHA256, "syntax": "passed", "replay": "not_run"}
		state, code := "succeeded", ""
		switch stage {
		case 1, 2:
			result["replay"], result["rule_mode"], result["rules_sha256"], result["sample_sha256"] = "completed", "package", pkg.SHA256, sample.SampleSHA256
			result["profile"], result["checksum_validation"], result["packets_processed"] = "offline-bounded-v1", true, "1"
			result["sample_metadata"] = map[string]int{"packets": 1, "truncated_packets": 0}
			result["alert_count"] = 2 - stage
		case 3:
			a := pkg.Authorization
			if a.Deployment <= 0 {
				t.Fatal("缺少部署序号")
			}
			result["active_sha256"], result["applied_at"] = pkg.SHA256, started
			result["engine_ruleset"] = []map[string]int{{"rules_loaded": 1, "rules_failed": 0}}
			if pkg.Revision == 1 {
				if a.Rollback != nil {
					t.Fatal("首发使用了未验证的文件")
				}
				oldTasks[d.SensorID] = c.ID
			} else if pkg.Revision == 2 {
				b := a.Rollback
				if b == nil || b.Deployment <= a.Deployment || b.SourceTaskID != oldTasks[d.SensorID] || b.SHA256 != f.rule.SHA256 || b.Revision != 1 {
					t.Fatal("未绑定本机历史回执", d.SensorID, b)
				}
			}
			if outcome != "" {
				state, code = "failed", outcome
				if outcome == "rule_rollback_confirmed" && a.Rollback != nil {
					b := a.Rollback
					result["rollback_id"], result["deployment"], result["target_sha256"] = b.ID, b.Deployment, pkg.SHA256
					result["revision"], result["sha256"], result["active_sha256"] = b.Revision, b.SHA256, b.SHA256
					if pkg.Revision == 3 {
						result["rollback_id"] = "rollback_other"
					}
				}
			}
		}
		raw, err := json.Marshal(result)
		require(t, err)
		end := time.Now().UTC()
		receipt := control.Receipt{CommandID: c.ID, CommandSHA256: control.Digest(delivery.Command), State: state, Code: code, Result: raw, StartedAt: started, FinishedAt: &end}
		require(t, db.SaveReceipt(ctx, id, receipt))
		if stage == 3 {
			require(t, db.SaveReceipt(ctx, id, receipt))
			heartbeat(d.SensorID, result["active_sha256"].(string), true)
		}
	}
	for stage := 0; stage < 4; stage++ {
		for _, d := range pulse(start) {
			execute(d, stage, "")
		}
	}
	for _, d := range pulse(start) {
		if d.State != "succeeded" || !d.Current || d.LastVerified.Revision != 1 {
			t.Fatal("升级后未接续原发布", d)
		}
	}
	target, err := db.SaveRulePackage(ctx, f.u, f.rule.ID, f.rule.Name, strings.Replace(f.rule.Text, "rev:1;", "rev:2;", 1), 1, "new")
	require(t, err)
	second := publish(target.Revision, "second")
	for stage := 0; stage < 4; stage++ {
		for _, d := range pulse(second) {
			outcome := ""
			if d.SensorID == first {
				outcome = "rule_rollback_confirmed"
			}
			execute(d, stage, outcome)
		}
	}
	rows = pulse(second)
	if rows[0].State != "blocked" || rows[0].Code != "rule_rollback_confirmed" || !rows[0].Current || rows[0].LastVerified.SHA256 != f.rule.SHA256 {
		t.Fatal("失败设备未显示核实后的原包", rows[0])
	}
	for _, d := range rows[1:] {
		if d.State != "succeeded" || !d.Current || d.LastVerified.SHA256 != target.SHA256 {
			t.Fatal("健康设备被回退", d)
		}
	}
	pulse(second)
	var audits, notices int
	require(t, f.f.Owner.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='rules.release.failure'),
		(SELECT count(*) FROM response_notification_outbox WHERE tenant_id=$1 AND kind='device_failed')`, tenant).Scan(&audits, &notices))
	if audits != 1 || notices != 1 {
		t.Fatal("重复调度或回执改变审计和通知数量", audits, notices)
	}
	// 让两台设备分别返回旧包过期和缺乏匹配依据的回退回执，其他设备暂时离线。
	third, err := db.SaveRulePackage(ctx, f.u, f.rule.ID, f.rule.Name, strings.Replace(f.rule.Text, "rev:1;", "rev:3;", 1), 2, "third")
	require(t, err)
	_, err = f.f.Owner.Pool.Exec(ctx, `UPDATE sensors SET last_seen=now()-interval '10 minutes' WHERE tenant_id=$1 AND id>$2`, tenant, rows[1].SensorID)
	require(t, err)
	retry := publish(third.Revision, "retry")
	for stage := 0; stage < 4; stage++ {
		pair := pulse(retry)
		if stage == 3 {
			// 已签名但尚未投递时，设备换回不支持条件回退的程序。
			old := pair[0]
			heartbeat(first, f.rule.SHA256, false)
			task, err := db.NextTask(ctx, identity(old))
			require(t, err)
			if task != nil {
				t.Fatal("向不支持回退协议的旧程序下发了装载命令")
			}
			pulse(retry)
			if got := pulse(retry)[0]; got.Code != "upgrade_required" || got.Tasks[0] != "" {
				t.Fatal("未投递的装载任务没有等待升级", got)
			}
			heartbeat(first, f.rule.SHA256, true)
			for next := 0; next < 3; next++ {
				current := pulse(retry)[0]
				if current.Tasks[next] == old.Tasks[next] {
					t.Fatal("升级后沿用了旧验证", next)
				}
				execute(current, next, "")
			}
			pair = pulse(retry)
			if pair[0].Tasks[3] == old.Tasks[3] {
				t.Fatal("升级后复用了旧命令")
			}
		}
		execute(pair[0], stage, "rule_rollback_expired")
		execute(pair[1], stage, "rule_rollback_confirmed")
	}
	rejected := pulse(retry)
	if rejected[0].Code != "rule_rollback_expired" || rejected[0].Current || rejected[0].LastVerified.Revision != 1 ||
		rejected[1].Code != "rule_rollback_unverified" || rejected[1].Current {
		t.Fatal("把未证实的回退当作当前版本", rejected[:2])
	}
	_, err = f.f.Owner.Pool.Exec(ctx, `UPDATE rule_releases SET next_expiry=now() WHERE tenant_id=$1 AND id=$2`, tenant, retry.ID)
	require(t, err)
	require(t, db.SweepRuleReleaseExpiry(ctx, tenant))
	history, err := db.RuleReleases(ctx, f.u, "", 20)
	require(t, err)
	auto := history.Items[0]
	pulse(auto)
	replacement := pulse(auto)
	if auto.PreviousReleaseID != retry.ID || replacement[0].Code != "rule_rollback_expired" || replacement[0].Tasks[0] != "" {
		t.Fatal("到期换包越过了管理员决定", replacement[0])
	}
	heartbeat(first, f.rule.SHA256, false)
	waiting := publish(1, "waiting")
	pending, err := db.NextTask(ctx, identity(replacement[1]))
	require(t, err)
	if replacement[1].Tasks[0] == "" || pending != nil {
		t.Fatal("新发布后仍投递旧校验任务")
	}
	pulse(waiting)
	stalled := pulse(waiting)
	if stalled[0].Code != "upgrade_required" {
		t.Fatal("旧设备未暂停")
	}
	latest := publish(2, "latest")
	heartbeat(first, f.rule.SHA256, true)
	pulse(latest)
	active := pulse(latest)
	if active[0].State != "validating" || active[0].SHA256 != target.SHA256 || pulse(waiting)[0].State != "paused" {
		t.Fatal("升级后使用已被替代的修订", active[0])
	}
	execute(active[0], 0, "")
	_, err = f.f.Owner.Pool.Exec(ctx, `UPDATE replay_samples SET expires_at=now()+interval '1 minute' WHERE tenant_id=$1 AND id='rollout_sample_0'`, tenant)
	require(t, err)
	if got := pulse(latest)[0]; got.Code != "sample_unavailable" || got.Tasks[1] != "" {
		t.Fatal("已失效样本继续执行", got)
	}
}
