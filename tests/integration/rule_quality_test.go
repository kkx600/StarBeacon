//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/detectionquality"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// PG 和签名、回执、心跳均走正式入口。原生计数和设备命令执行结果使用受控夹具。
func TestRuleQualityRollbackAndBatchPause(t *testing.T) { ruleQualityScenario(t, false) }

// 批准了引擎重启和资源超限后，两台设备分别因这两种异常恢复原规则。
func TestRuleQualityApprovedAnomaliesRollBack(t *testing.T) { ruleQualityScenario(t, true) }

func ruleQualityScenario(t *testing.T, approved bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newRolloutFixture(t, ctx)
	batch := f.create(t, ctx, "quality", 2)
	db, tenant := f.f.Runtime, f.u.TenantID
	pub := f.signer.Public().(ed25519.PublicKey)
	cfg := control.Digest([]byte("受管引擎"))
	profile := control.Digest([]byte("原生剖面"))
	policy := rulesync.QualityPolicy{DropBPS: 200, IncreaseBPS: 150, DurationSeconds: 2, MinPackets: 1000, ObservationSeconds: 30}
	reasons := []string{rulesync.QualityLoss, rulesync.QualityWarning}
	if approved {
		policy.Triggers = []string{rulesync.TriggerEngine, rulesync.TriggerResources}
		reasons = []string{rulesync.QualityEngine, rulesync.QualityResources}
	}
	runs := []string{"engine_quality", "engine_quality"}
	input := store.RuleReleaseRequest{PackageID: f.rule.ID, PackageRevision: 1, PositiveSampleID: "rollout_sample_0", NegativeSampleID: "rollout_sample_1"}
	ids := []transport.SensorIdentity{{TenantID: tenant, SensorID: "sensor_quality_0", RegistrationID: "registration_quality_0"}, {TenantID: tenant, SensorID: "sensor_quality_1", RegistrationID: "registration_quality_1"}}
	beat := func(i int, sha string, at time.Time, loss int, hot bool) {
		t.Helper()
		var tr detectionquality.Tracker
		tr.Start(runs[i], cfg, at.Add(-time.Hour))
		for j := 0; j < 2; j++ {
			ts := at.Add(time.Duration(j-1) * 2 * time.Second)
			raw, err := json.Marshal(map[string]any{"event_type": "stats", "timestamp": ts.Format("2006-01-02T15:04:05.000000-0700"), "stats": map[string]any{"capture": map[string]int{"kernel_packets": 1000 + j*1000, "kernel_drops": 10 + j*loss, "errors": 0}}})
			require(t, err)
			if !tr.Observe(raw, ts) {
				t.Fatal("质量区间无效")
			}
		}
		capture, err := json.Marshal(map[string]any{"managed": true, "config_sha256": cfg, "quality": tr.Snapshot(at, true)})
		require(t, err)
		h := model.HostHealth{ObservedAt: at, Capture: capture, RegisteredRulesAvailable: true, RegisteredRulesSHA256: sha, CommandSignerSHA256: control.Digest(pub),
			TaskCapabilities: []string{"rules.validate", "rules.replay", "rules.apply", control.RuleRollbackCapability, control.RuleQualityCapability},
			EngineHealth:     &enginehealth.Report{SchemaVersion: enginehealth.Schema, State: "observed", Source: "managed_process", ObservedAt: at, StartedAt: at.Add(-time.Hour), PID: 41, ConfigSHA256: cfg, RulesSHA256: sha, FileRuleCount: 1, RulesLoaded: 1}}
		if hot {
			mem := 99.0
			h.MemoryPercent = &mem
		}
		require(t, db.Heartbeat(ctx, ids[i], h))
	}
	pulse := func() {
		t.Helper()
		_, err := f.f.Owner.Pool.Exec(ctx, `UPDATE rule_sync_plans SET next_at=now() WHERE tenant_id=$1 AND enabled`, tenant)
		require(t, err)
		_, err = db.SweepRuleSync(ctx, tenant, f.signer)
		require(t, err)
	}
	execute := func(i, stage int) (control.Command, control.RulePackage) {
		t.Helper()
		id := ids[i]
		task, err := db.NextTask(ctx, id)
		require(t, err)
		if task == nil {
			t.Fatalf("未收到第 %d 台设备第 %d 阶段任务", i, stage)
		}
		c, err := control.Decode(task.Command, task.Signature, pub, tenant, id.SensorID, id.RegistrationID, time.Now())
		require(t, err)
		if c.Kind != rulesync.Kind(stage) {
			t.Fatal("任务类型错误", c.Kind)
		}
		var pkg control.RulePackage
		var replay control.Replay
		if stage == 1 || stage == 2 {
			require(t, json.Unmarshal(c.Payload, &replay))
			pkg = *replay.Package
		} else {
			require(t, json.Unmarshal(c.Payload, &pkg))
		}
		start := time.Now().UTC()
		result := map[string]any{"package_id": pkg.PackageID, "revision": pkg.Revision, "engine_version": pkg.EngineVersion, "config_sha256": cfg, "profile_sha256": profile, "sha256": pkg.SHA256, "syntax": "passed", "replay": "not_run"}
		switch stage {
		case 1, 2:
			result["replay"], result["rule_mode"], result["rules_sha256"], result["sample_sha256"] = "completed", "package", pkg.SHA256, replay.SampleSHA256
			result["profile"], result["checksum_validation"], result["packets_processed"] = "offline-bounded-v1", true, "1"
			result["sample_metadata"] = map[string]int{"packets": 1, "truncated_packets": 0}
			result["alert_count"] = 2 - stage
		case 3:
			result["active_sha256"], result["applied_at"] = pkg.SHA256, start
			result["engine_ruleset"] = []map[string]int{{"rules_loaded": 1, "rules_failed": 0}}
		}
		raw, err := json.Marshal(result)
		require(t, err)
		end := time.Now().UTC()
		receipt := control.Receipt{CommandID: c.ID, CommandSHA256: control.Digest(task.Command), State: "succeeded", Result: raw, StartedAt: start, FinishedAt: &end}
		require(t, db.SaveReceipt(ctx, id, receipt))
		require(t, db.SaveReceipt(ctx, id, receipt))
		return c, pkg
	}
	for i := range ids {
		beat(i, control.Digest([]byte("previous")), time.Now().UTC().Add(-10*time.Second), 0, false)
	}
	_, err := db.CreateRuleRelease(ctx, f.u, input, "initial", "initial")
	require(t, err)
	var old, applied control.Command
	var seq int64
	for stage := 0; stage < 4; stage++ {
		pulse()
		old, _ = execute(0, stage)
		execute(1, stage)
	}
	pulse()
	for i := range ids {
		beat(i, f.rule.SHA256, time.Now().UTC().Add(-4*time.Second), 5, false)
	}
	target, err := db.SaveRulePackage(ctx, f.u, f.rule.ID, f.rule.Name, strings.Replace(f.rule.Text, "rev:1;", "rev:2;", 1), 1, "second")
	require(t, err)
	input.PackageRevision, input.Quality = target.Revision, &policy
	release, err := db.CreateRuleRelease(ctx, f.u, input, "quality", "quality")
	require(t, err)
	// 只支持明确装载失败回退的设备不能降级执行本次授权。
	_, err = f.f.Owner.Pool.Exec(ctx, `UPDATE sensors SET health=jsonb_set(health,'{task_capabilities}',(health->'task_capabilities')-$3::text) WHERE tenant_id=$1 AND id=$2`, tenant, ids[0].SensorID, control.RuleQualityCapability)
	require(t, err)
	pulse()
	pending, err := db.RuleReleaseDeployments(ctx, f.u, release.ID, "", 20)
	require(t, err)
	if pending.Items[0].Code != "upgrade_required" || pending.Items[0].Tasks[0] != "" || pending.Items[1].State != "validating" {
		t.Fatal("质量协议升级未按设备隔离", pending.Items)
	}
	beat(0, f.rule.SHA256, time.Now().UTC().Add(-3*time.Second), 5, false)
	changed := policy
	changed.MinPackets--
	input.Quality = &changed
	if _, err = db.CreateRuleRelease(ctx, f.u, input, "quality", "changed"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("相同幂等键可以改变质量条件", err)
	}
	for stage := 0; stage < 4; stage++ {
		pulse()
		var pkg control.RulePackage
		applied, pkg = execute(0, stage)
		if stage == 3 {
			seq = pkg.Authorization.Deployment
		}
		execute(1, stage)
	}
	pulse()
	if approved {
		runs[0] = "engine_restarted"
	}
	at := time.Now().UTC().Add(2500 * time.Millisecond)
	for i := range ids {
		beat(i, target.SHA256, at, 20, i == 1)
	}
	pulse()
	pulse()
	detail := func() []store.RuleReleaseDeployment {
		t.Helper()
		page, err := db.RuleReleaseDeployments(ctx, f.u, release.ID, "", 20)
		require(t, err)
		if !reflect.DeepEqual(page.Release.Quality, &policy) || len(page.Items) != 2 {
			t.Fatal("未返回批准的原始条件")
		}
		return page.Items
	}
	items := detail()
	if items[0].Code != "quality_reverting" || items[0].Tasks[3] != applied.ID || items[0].Quality == nil || items[0].Quality.RollbackTaskID == "" || items[0].Quality.Decision != reasons[0] || items[1].Quality == nil || items[1].Quality.Decision != reasons[1] || (items[1].Quality.RollbackTaskID != "") != approved {
		t.Fatal("单台回退和其他异常未分开处理", items)
	}
	kept, rollbacks := int64(2), 1
	if approved {
		kept, rollbacks = 1, 2
		if _, pkg := execute(1, 3); pkg.SHA256 != f.rule.SHA256 {
			t.Fatal("资源超限后没有恢复原规则")
		}
	} else if other, err := db.NextTask(ctx, ids[1]); err != nil || other != nil {
		t.Fatal("其他异常也触发了回退", err)
	}
	restore, pkg := execute(0, 3)
	if restore.ID != items[0].Quality.RollbackTaskID || pkg.Authorization.Deployment <= seq || pkg.Authorization.QualitySourceTaskID != old.ID || pkg.SHA256 != f.rule.SHA256 || pkg.Authorization.ExpectedRulesSHA256 != target.SHA256 || pkg.Authorization.Rollback != nil {
		t.Fatal("回退没有绑定本机原包、独立序号与当前版本")
	}
	beat(0, f.rule.SHA256, at.Add(time.Second), 0, false)
	if approved {
		beat(1, f.rule.SHA256, at.Add(time.Second), 0, false)
	}
	pulse()
	pulse()
	items = detail()
	if items[0].Code != "quality_rollback_confirmed" || !items[0].Current || items[0].LastVerified.Revision != 1 || !items[1].Current || items[1].LastVerified.Revision != kept {
		t.Fatal("实际版本或回读错误", items)
	}
	var audits, notices int
	require(t, f.f.Owner.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='rules.release.rollback'),(SELECT count(*) FROM response_notification_outbox WHERE tenant_id=$1 AND kind='device_failed')`, tenant).Scan(&audits, &notices))
	if audits != rollbacks || notices != 2 {
		t.Fatal("重复签发或重复通知", audits, notices)
	}
	if approved {
		return
	}
	// 分批发布时样本门槛同样来自批准的修订。基线不足不能越过首批。
	policy.MinPackets = 1001
	batch.Spec.Quality = &policy
	_, err = db.CreateRuleRollout(ctx, f.u, batch, "batch")
	require(t, err)
	f.pulse(t, ctx, batch.ID)
	for stage := 0; stage < 3; stage++ {
		pulse()
		execute(0, stage)
	}
	pulse()
	r := f.pulse(t, ctx, batch.ID)
	if r.Targets[0].Run == nil || r.Targets[0].Run.Code != rulesync.QualityInsufficient || r.Targets[1].ExecutionRevision != 0 || !reflect.DeepEqual(r.Spec.Quality, &policy) {
		t.Fatal("首批样本不足仍然推进", r)
	}
}
