//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/jobs"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/playbook"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/triage"
)

func automaticStep(kind, id, next string) playbook.Step {
	return playbook.Step{Kind: kind, Name: map[string]string{
		"trigger": "告警触发", "condition": "核对严重级别", "approval": "顺序确认", "triage": "模型研判",
		"record": "保存记录", "notify": "通知值班", "protection": "保护名单", "plugin": "签名任务",
		"gateway": "网关策略", "verify": "设备回读", "compensate": "取消补偿", "end": "结束",
	}[kind], Flow: &playbook.Flow{ID: id, Next: next, TimeoutSeconds: 120, MaxAttempts: 1}}
}

func newPlaybookAlert(tenant, target, severity string) model.Alert {
	now := time.Now().UTC()
	a := model.Alert{SchemaVersion: "alert.v1", TenantID: tenant, EventID: store.Hash(store.Token()), RawSHA256: store.Hash(store.Token()),
		SensorID: "sensor_owned", RegistrationID: "registration_owned", Timestamp: now, ObservedAt: now, ReceivedAt: now,
		Severity: severity, Source: model.Endpoint{IP: "192.0.2.60", Port: 42001}, Destination: model.Endpoint{IP: target, Port: 443}}
	a.Event.Kind, a.Event.Dataset, a.Event.Original = "alert", "suricata.eve", `{"alert":{"category":"受控规则族"}}`
	a.Rule.ID, a.Rule.Revision = "900021", "1"
	a.Network.Transport = "tcp"
	return a
}

func automaticPlaybookRevision(r playbook.Record) playbook.Revision {
	return playbook.Revision{Revision: r.Revision, SHA256: r.SHA256}
}

func advanceAutomaticFixture(t *testing.T, ctx context.Context, db *store.Postgres, tenant string, signer ed25519.PrivateKey) {
	t.Helper()
	_, err := db.SweepAutomaticPlaybooks(ctx, tenant, nil, nil, signer)
	require(t, err)
}

func onlyAutomaticRun(t *testing.T, ctx context.Context, db *store.Postgres, user model.Principal, event string) playbook.Run {
	t.Helper()
	list, err := db.PlaybookRuns(ctx, user, "", 100)
	require(t, err)
	for _, run := range list.Items {
		if run.Alert.EventID == event && run.Automation != nil {
			return run
		}
	}
	t.Fatalf("未找到事件 %s 的自动编排运行", event)
	return playbook.Run{}
}

func TestAutomaticPlaybookAdmissionApprovalAndRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	db, admin, peer, password := accountFixture(t, ctx)
	platformAPI := &platform.API{DB: db.Runtime}
	console := authenticatedFaultHTTP(t, ctx, db.Runtime, platformAPI, admin.Username, password)
	foreign := authenticatedFaultHTTP(t, ctx, db.Runtime, platformAPI, peer.Username, password)
	active := true
	create := func(name string, grant bool) (*liveHTTP, accounts.Record) {
		var account accounts.Record
		console.request("POST", "/users", "add_"+name, accounts.Create{
			Username: name, Password: password, Role: "viewer", Active: &active, DecisionPolicyAccess: &grant,
		}, &account, 200)
		return authenticatedFaultHTTP(t, ctx, db.Runtime, platformAPI, name, password), account
	}
	first, firstAccount := create("playbook_first", true)
	second, secondAccount := create("playbook_second", true)
	noGrant, _ := create("playbook_no_grant", false)
	noGrant.request("GET", "/playbooks/options", "", nil, nil, 403)
	noGrant.request("GET", "/playbooks/connectors", "", nil, nil, 403)
	var options store.PlaybookOptions
	first.request("GET", "/playbooks/options", "", nil, &options, 200)
	if len(options.Approvers) != 3 || len(options.Models) != 0 {
		t.Fatal("编排绑定返回了错误的候选")
	}
	first.request("GET", "/playbooks/connectors?limit=100", "", nil, nil, 200)
	trigger := automaticStep("trigger", "trigger", "choose")
	trigger.MinimumSeverity = "medium"
	branch := automaticStep("condition", "choose", "confirm")
	branch.Flow.Condition, branch.Flow.Otherwise = "high_severity", "record"
	review := automaticStep("approval", "confirm", "record")
	review.Flow.ApprovalCount, review.Flow.ApproverIDs = 2, decision.Approvers{{firstAccount.ID}, {secondAccount.ID}}
	review.Flow.OnTimeout, review.Flow.OnFailure = "end", "record"
	definition := playbook.Definition{Name: "已登记条件自动运行", Steps: []playbook.Step{
		trigger, branch, review, automaticStep("record", "record", "end"), automaticStep("end", "end", ""),
	}, Automation: &playbook.Automation{Level: decision.Approval, RuleIDs: []string{"900021"}, RuleFamilies: []string{"受控规则族"}, CooldownSeconds: 60, MaxHourlyRuns: 2}}
	var record playbook.Record
	first.request("POST", "/playbooks", "automatic_draft", playbook.Change{Definition: definition}, &record, 200)
	path := "/playbooks/" + record.ID
	revision := automaticPlaybookRevision(record)
	first.request("POST", path+"/publish", "", revision, nil, 403)
	early := newPlaybookAlert(admin.TenantID, "198.51.100.20", "high")
	console.request("POST", path+"/publish", "", revision, &record, 200)
	primary := newPlaybookAlert(admin.TenantID, "198.51.100.21", "high")
	repeat := newPlaybookAlert(admin.TenantID, primary.Destination.IP, "high")
	medium := newPlaybookAlert(admin.TenantID, "198.51.100.22", "medium")
	byFamily := newPlaybookAlert(admin.TenantID, "198.51.100.23", "high")
	byFamily.Rule.ID = "900022"
	wrongRule := newPlaybookAlert(admin.TenantID, "198.51.100.24", "high")
	wrongRule.Rule.ID, wrongRule.Event.Original = "900022", `{"alert":{"category":"其他规则族"}}`
	low := newPlaybookAlert(admin.TenantID, "198.51.100.25", "low")
	other := newPlaybookAlert(peer.TenantID, "198.51.100.26", "high")
	require(t, db.Runtime.RecordAutomaticPlaybooks(ctx, admin.TenantID, []model.Alert{early, primary, primary, repeat, medium, byFamily, low, wrongRule, other}))
	expect := onlyAutomaticRun(t, ctx, db.Runtime, admin, primary.EventID)
	skip := onlyAutomaticRun(t, ctx, db.Runtime, admin, byFamily.EventID)
	list, err := db.Runtime.PlaybookRuns(ctx, admin, "", 100)
	require(t, err)
	if len(list.Items) != 3 || expect.Automation.MergedCount != 1 || expect.State != "queued" || skip.State != "skipped" || skip.Automation.Code != "hourly_quota" {
		t.Fatal("索引触发、去重、冷却和小时上限不一致", len(list.Items), expect.Automation, skip.Automation)
	}
	require(t, db.Runtime.RecordAutomaticPlaybooks(ctx, admin.TenantID, []model.Alert{primary, repeat, byFamily}))
	advanceAutomaticFixture(t, ctx, db.Runtime, admin.TenantID, nil)
	advanceAutomaticFixture(t, ctx, db.Runtime, admin.TenantID, nil)
	path = "/playbook-runs/" + expect.ID
	noGrant.request("GET", path, "", nil, nil, 403)
	foreign.request("GET", path, "", nil, nil, 404)
	var pending playbook.Run
	first.request("GET", path, "", nil, &pending, 200)
	if pending.State != "awaiting_confirmation" || pending.Automation.Approval == nil {
		t.Fatal("编排未持久保存待确认状态", pending.State)
	}
	input := playbook.ApprovalInput{SHA256: pending.Automation.Approval.SHA256, Decision: "approve"}
	second.request("POST", path+"/approval", "", input, nil, 403)
	first.request("POST", path+"/steps", "", playbook.Acknowledge{Step: 2, Confirmed: true}, nil, 404)
	console.request("POST", path+"/steps", "", playbook.Acknowledge{Step: 2, Confirmed: true}, nil, 400)
	first.request("POST", path+"/approval", "", input, &pending, 200)
	first.request("POST", path+"/approval", "", input, &pending, 200)
	if got := len(pending.Automation.Approval.Decisions); got != 1 {
		t.Fatal("同一个人重复确认推进了审批", got)
	}
	restarted, err := store.Open(ctx, db.RuntimeDSN)
	require(t, err)
	defer restarted.Close()
	second.request("POST", path+"/approval", "", input, &pending, 200)
	second.request("POST", path+"/approval", "", input, &pending, 200)
	advanceAutomaticFixture(t, ctx, restarted, admin.TenantID, nil)
	advanceAutomaticFixture(t, ctx, restarted, admin.TenantID, nil)
	done := onlyAutomaticRun(t, ctx, restarted, admin, primary.EventID)
	conditional := onlyAutomaticRun(t, ctx, restarted, admin, medium.EventID)
	if done.State != "completed" || len(done.Results) != 5 || done.Results[2].Outcome != "approved" ||
		len(done.Results[2].Approval.Decisions) != 2 || conditional.State != "completed" ||
		len(conditional.Results) != 4 || conditional.Results[1].Outcome != "condition_unmet" {
		t.Fatal("重启后未从已提交步骤恢复，或分支执行错误", done.Results, conditional.Results)
	}
	first.request("POST", "/playbooks/"+record.ID+"/unpublish", "", revision, nil, 403)
	console.request("POST", "/playbooks/"+record.ID+"/unpublish", "", revision, &record, 200)
	if record.PublishedRevision != 0 {
		t.Fatal("停用未撤回发布指针")
	}
	require(t, db.Runtime.RecordAutomaticPlaybooks(ctx, admin.TenantID, []model.Alert{newPlaybookAlert(admin.TenantID, "198.51.100.29", "high")}))
	list, err = db.Runtime.PlaybookRuns(ctx, admin, "", 100)
	require(t, err)
	if len(list.Items) != 3 {
		t.Fatal("停用后还接受新的告警")
	}
	require(t, db.Runtime.TenantTx(ctx, peer.TenantID, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM playbook_run_events WHERE tenant_id=$1", admin.TenantID).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("编排事件去重记录跨租户可见")
		}
		return nil
	}))
}

func TestAutomaticPlaybookStateAndAuditRollbackTogether(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 95*time.Second)
	defer cancel()
	db, user, _, _ := accountFixture(t, ctx)
	approval := automaticStep("approval", "approve", "record")
	approval.Flow.OnFailure = "fallback"
	d := playbook.Definition{Name: "编排事务回滚",
		Automation: &playbook.Automation{Level: decision.Approval, CooldownSeconds: 30, MaxHourlyRuns: 5},
		Steps: []playbook.Step{automaticStep("trigger", "trigger", "approve"), approval, automaticStep("record", "record", "end"),
			automaticStep("record", "fallback", "end"), automaticStep("end", "end", "")},
	}
	record, err := db.Runtime.SavePlaybook(ctx, user, "", "workflow_rollback_draft", playbook.Change{Definition: d})
	require(t, err)
	version := automaticPlaybookRevision(record)
	record, issues, err := db.Runtime.PublishPlaybook(ctx, user, record.ID, version)
	require(t, err)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	snapshot := func() string {
		t.Helper()
		var value string
		require(t, db.Owner.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT jsonb_build_object(
				'publication',(SELECT published_revision FROM playbooks WHERE tenant_id=$1 AND id=$2),
				'runs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM playbook_runs r WHERE tenant_id=$1),
				'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM playbook_run_events e WHERE tenant_id=$1),
				'notices',(SELECT jsonb_agg(to_jsonb(n) ORDER BY kind,object_id,step) FROM response_notification_outbox n WHERE tenant_id=$1)
			)::text`, user.TenantID, record.ID).Scan(&value)
		}))
		return value
	}
	fail := func(name string, prefixes []string, work func(*store.Postgres) error) {
		t.Helper()
		for _, prefix := range prefixes {
			t.Run(name+"/"+prefix, func(t *testing.T) {
				before := snapshot()
				broken, trace := disconnectedStore(t, ctx, db.RuntimeDSN, prefix)
				if err := work(broken); err == nil || !trace.fired.Load() {
					t.Fatal("事务没有在目标位置失败", err)
				}
				if after := snapshot(); after != before {
					t.Fatal("事务失败后留下了部分运行、队列或发布记录")
				}
			})
		}
	}
	alert := newPlaybookAlert(user.TenantID, "198.51.100.31", "high")
	fail("触发", []string{"SELECT EXISTS(SELECT 1 FROM playbooks h", "SELECT pg_advisory_xact_lock_shared",
		"SELECT pg_advisory_xact_lock(", "SELECT COALESCE(a.revision", "SELECT h.id,h.published_revision", "SELECT EXISTS(SELECT 1 FROM playbook_run_events",
		"SELECT id FROM playbook_runs WHERE", "SELECT count(*) FILTER", "INSERT INTO playbook_runs", "INSERT INTO playbook_run_events", "INSERT INTO operation_audits"},
		func(broken *store.Postgres) error {
			return broken.RecordAutomaticPlaybooks(ctx, user.TenantID, []model.Alert{alert})
		})
	require(t, db.Runtime.RecordAutomaticPlaybooks(ctx, user.TenantID, []model.Alert{alert}))
	run := onlyAutomaticRun(t, ctx, db.Runtime, user, alert.EventID)
	fail("进入待确认", []string{"SELECT id FROM playbook_runs WHERE", "SET LOCAL lock_timeout", "SELECT due_at FROM playbook_runs",
		"SELECT r.id,r.playbook_id", "SELECT owner_id,actor_revision,material", "SELECT COALESCE(a.revision", "SELECT h.id FROM playbooks h",
		"INSERT INTO response_notification_outbox", "UPDATE playbook_runs SET automation", "INSERT INTO operation_audits"},
		func(broken *store.Postgres) error {
			_, err := broken.SweepAutomaticPlaybooks(ctx, user.TenantID, nil, nil, nil)
			return err
		})
	advanceAutomaticFixture(t, ctx, db.Runtime, user.TenantID, nil)
	run = onlyAutomaticRun(t, ctx, db.Runtime, user, alert.EventID)
	if run.State != "awaiting_confirmation" || run.Automation.Approval == nil {
		t.Fatal("回滚后不能从原步骤进入待确认", run.Automation)
	}
	input := playbook.ApprovalInput{SHA256: run.Automation.Approval.SHA256, Decision: "reject", Reason: "需要人工核对"}
	fail("驳回", []string{"SELECT u.active,u.role", "SELECT r.id,r.playbook_id", "SELECT revision FROM users",
		"UPDATE playbook_runs SET automation", "INSERT INTO operation_audits"}, func(broken *store.Postgres) error {
		_, err := broken.DecideAutomaticPlaybook(ctx, user, run.ID, input)
		return err
	})
	run, err = db.Runtime.DecideAutomaticPlaybook(ctx, user, run.ID, input)
	require(t, err)
	if run.Automation.StepID != "fallback" || run.Results[len(run.Results)-1].Outcome != "operator_rejected" {
		t.Fatal("驳回没有走发布的失败出口", run)
	}
	fail("取消", []string{"UPDATE response_notification_outbox", "UPDATE notification_deliveries d", "UPDATE playbook_runs SET automation",
		"INSERT INTO operation_audits"}, func(broken *store.Postgres) error {
		_, err := broken.CancelAutomaticPlaybook(ctx, user, run.ID)
		return err
	})
	stop, err := db.Runtime.CancelAutomaticPlaybook(ctx, user, run.ID)
	require(t, err)
	if stop.State != "cancelled" || stop.Automation.CancelledAt == nil {
		t.Fatal("取消未确认", stop)
	}
	second := newPlaybookAlert(user.TenantID, "198.51.100.32", "high")
	require(t, db.Runtime.RecordAutomaticPlaybooks(ctx, user.TenantID, []model.Alert{second}))
	advanceAutomaticFixture(t, ctx, db.Runtime, user.TenantID, nil)
	fail("撤回发布", []string{"SELECT h.id,h.owner_id", "UPDATE playbooks SET published_revision=0", "UPDATE playbook_runs SET due_at", "INSERT INTO operation_audits"},
		func(broken *store.Postgres) error {
			_, err := broken.UnpublishPlaybook(ctx, user, record.ID, version)
			return err
		})
	_, err = db.Runtime.UnpublishPlaybook(ctx, user, record.ID, version)
	require(t, err)
	advanceAutomaticFixture(t, ctx, db.Runtime, user.TenantID, nil)
	closed := onlyAutomaticRun(t, ctx, db.Runtime, user, second.EventID)
	if closed.State != "cancelled" || closed.Automation.Code != "authorization_revoked" {
		t.Fatal("撤回发布后仍保留待确认运行", closed.Automation)
	}
}

func TestAutomaticPlaybookSignedLeaseCompensationAndNotification(t *testing.T) {
	t.Run("封禁来源", func(t *testing.T) { checkAutomaticPlaybookSignedLease(t, false) })
	t.Run("隔离终端", func(t *testing.T) { checkAutomaticPlaybookSignedLease(t, true) })
}

func checkAutomaticPlaybookSignedLease(t *testing.T, isolate bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 110*time.Second)
	defer cancel()
	db, user, signer, connector, _ := responseTaskFixture(t, ctx)
	identity := transport.SensorIdentity{TenantID: user.TenantID, SensorID: "sensor_response", RegistrationID: "registration_response"}
	recommendation, fact := "block_source", "source.ip"
	var assetID, hostID string
	if isolate {
		registered := isolationTestDevice(t, ctx, db, user, signer, connector)
		asset, err := json.Marshal(inventory.Asset{Name: "受控隔离终端", NetworkDomain: "联动验收域", Criticality: "normal", Active: true,
			Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{"198.51.100.42"}}}, EDR: &registered})
		require(t, err)
		saved, err := db.Runtime.SaveInventory(ctx, user, "assets", "workflow_host", 0, asset, "登记需要回读的终端")
		require(t, err)
		assetID, hostID = saved.ID, registered.HostID
		recommendation, fact = decision.IsolateHost, "destination.ip"
	}
	var notifications atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/response-notice" {
			var m notify.Message
			if json.NewDecoder(r.Body).Decode(&m) != nil || m.Response == nil || m.Response.Kind != notify.ResponsePlaybookNotification {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			notifications.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		answer, _ := json.Marshal(triage.Answer{
			Verdict: "confirmed", Outcome: "attempt", Confidence: .96, Reason: "受控编排模型夹具",
			References: []string{fact, "rule.id"}, CounterEvidence: []string{"需检查目标网络域"},
			Missing: []string{"终端记录"}, Recommendation: recommendation, NeedsReview: true,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "response_auto_playbook", "object": "response", "status": "completed", "model": "owned",
			"output": []any{map[string]any{"type": "message", "role": "assistant", "id": "reply_owned", "status": "completed",
				"content": []any{map[string]any{"type": "output_text", "text": string(answer), "annotations": []any{}}}}},
			"usage": map[string]int{"input_tokens": 20, "output_tokens": 30, "total_tokens": 50},
		})
	}))
	defer server.Close()
	loopback, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	outgoing := outbound.Policy{PrivateNetworks: loopback, Roots: roots}
	vault, err := secrets.New(store.Token())
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	partition := time.Now().UTC().Format("2006-01-02")
	index := sharedEventIndex(t, "alerts", partition)
	require(t, es.EnsureIndex(ctx, index, partition))
	t.Cleanup(func() { deleteTenantEvents(t, es, user.TenantID) })
	indexAlert := func(a model.Alert) {
		t.Helper()
		for _, err := range es.Bulk(ctx, index, []model.Alert{a}) {
			require(t, err)
		}
		response, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
		require(t, err)
		require(t, response.Body.Close())
		if response.IsError() {
			t.Fatal("不能刷新独立告警索引", response.Status())
		}
	}
	queue, err := jobs.NewAnalysis(db.Runtime, vault, outgoing, es, nil)
	require(t, err)
	require(t, queue.Start(ctx))
	defer func() {
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		require(t, queue.Stop(shutdown))
	}()
	const providerID = "provider_auto_workflow"
	config := llm.Config{Name: "自动编排夹具", Kind: "openai_responses", BaseURL: server.URL + "/v1", Model: "owned",
		APIKey: "owned-fixture", Enabled: true, MaxOutputTokens: 512, TimeoutSeconds: 8, DailyRequests: 20}
	_, err = db.Runtime.SaveModelProvider(ctx, user, store.ModelChange{ID: providerID, Config: config, ReplaceKey: true}, vault, outgoing, "workflow_provider")
	require(t, err)
	knownAlert := func() model.Alert {
		a := newPlaybookAlert(user.TenantID, "198.51.100.42", "high")
		a.SensorID, a.RegistrationID = identity.SensorID, identity.RegistrationID
		return a
	}
	sample := knownAlert()
	indexAlert(sample)
	evidence, err := triage.Freeze(sample)
	require(t, err)
	input := triage.Request{EventID: sample.EventID, RawSHA256: sample.RawSHA256, ProviderID: providerID, ProviderRevision: 1, AllowContext: true}
	seed, err := db.Runtime.CreateAlertTriage(ctx, user, input, "auto_preflight", evidence, queue, vault, "workflow_shadow")
	require(t, err)
	waitUntil := func(ready func() bool) {
		t.Helper()
		limit := time.Now().Add(25 * time.Second)
		for !ready() {
			if ctx.Err() != nil || !time.Now().Before(limit) {
				t.Fatal("等待受控编排步骤超时")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	waitUntil(func() bool {
		job, err := db.Runtime.AlertTriage(ctx, user, seed.ID)
		require(t, err)
		if job.State != "succeeded" && job.State != "queued" && job.State != "running" {
			t.Fatal("夹具未产生预期的研判结果", job.State, job.Result.Code)
		}
		return job.State == "succeeded"
	})
	change := decisionPolicyInput("policy_workflow")
	change.Definition.CandidateAction = recommendation
	change.Definition.Continuous = &decision.ContinuousConfig{ProviderID: providerID, ProviderRevision: 1}
	shadow, err := db.Runtime.SaveDecisionPolicy(ctx, user, "auto_shadow_policy", change)
	require(t, err)
	proof, err := db.Runtime.CreateDecisionEvaluation(ctx, user, "auto_shadow_evaluation",
		decision.EvaluationRequest{PolicyID: shadow.ID, ExpectedRevision: shadow.Revision, TriageID: seed.ID})
	require(t, err)
	if proof.Result.Status != "matched" {
		t.Fatal("影子样本没有满足原资格门槛", proof.Result.Reasons)
	}
	promotion := decisionPolicyEdit(shadow)
	promotion.Definition.Mode = "approval"
	policy, err := db.Runtime.SaveDecisionPolicy(ctx, user, "auto_approved_policy", promotion)
	require(t, err)
	for id, network := range map[string]inventory.Network{
		"workflow_origin": {Name: "告警来源", Prefix: "192.0.2.0/24", NetworkDomain: "联动验收域", Purpose: "external", Active: true},
		"workflow_target": {Name: "告警目的", Prefix: "198.51.100.0/24", NetworkDomain: "联动验收域", Purpose: "internal", Active: true},
	} {
		data, err := json.Marshal(network)
		require(t, err)
		_, err = db.Runtime.SaveInventory(ctx, user, "networks", id, 0, data, "冻结夹具网络域")
		require(t, err)
	}
	_, err = db.Runtime.ChangeResponseDeviceScope(ctx, user, responseapi.DeviceScopeChange{DeviceScope: responseapi.DeviceScope{
		SensorID: identity.SensorID, RegistrationID: identity.RegistrationID, ConnectorID: connector.ConnectorID,
		DeviceID: "device_protocol", ConfigSHA256: connector.ConfigSHA256, NetworkDomain: "联动验收域",
		ObserverSensorID: identity.SensorID, ObserverRegistrationID: identity.RegistrationID,
	}})
	require(t, err)
	on := true
	channel, err := db.Runtime.SaveNotificationChannel(ctx, user, store.ChannelChange{
		ID: "workflow_selected", Name: "处置通知夹具", Kind: "webhook", Enabled: &on, Streams: []string{notify.ResponseStream},
		Connection: &notify.Config{Kind: "webhook", Endpoint: server.URL + "/response-notice"},
	}, vault, outgoing, "workflow_notice")
	require(t, err)
	_, err = db.Runtime.SaveNotificationChannel(ctx, user, store.ChannelChange{
		ID: "workflow_other", Name: "未选择通知夹具", Kind: "webhook", Enabled: &on, Streams: []string{notify.ResponseStream},
		Connection: &notify.Config{Kind: "webhook", Endpoint: server.URL + "/other-notice"},
	}, vault, outgoing, "workflow_other_notice")
	require(t, err)

	modelStep := automaticStep("triage", "triage", "notice")
	modelStep.Model = &playbook.ModelBinding{ID: providerID, Revision: 1, MinimumConfidence: .9}
	modelStep.Flow.VerdictRoutes = []playbook.VerdictRoute{{Verdict: "confirmed", Next: "notice"}}
	notifyStep := automaticStep("notify", "notice", "protect")
	notifyStep.Flow.ChannelIDs = []string{channel.ID}
	device := automaticStep("plugin", "action", "verify")
	device.Flow.Scope = &playbook.Scope{Sources: []string{"192.0.2.0/24"}, Destinations: []string{"198.51.100.0/24"}}
	device.Plugin = &playbook.PluginBinding{Policy: playbook.PolicyBinding{ID: policy.ID, Revision: policy.Revision},
		SensorID: identity.SensorID, RegistrationID: identity.RegistrationID, ConnectorID: connector.ConnectorID, ConfigSHA256: connector.ConfigSHA256, TTLSeconds: 60}
	if isolate {
		device.Plugin.Action = decision.IsolateHost
	}
	compensation := automaticStep("compensate", "undo", "end")
	compensation.Flow.Compensation = "release"
	d := playbook.Definition{Name: "模型通知与签名租约补偿", Steps: []playbook.Step{
		automaticStep("trigger", "trigger", "triage"), modelStep, notifyStep,
		automaticStep("protection", "protect", "action"), device, automaticStep("verify", "verify", "undo"), compensation, automaticStep("end", "end", ""),
	}, Automation: &playbook.Automation{
		Level: decision.Approval, CooldownSeconds: 30, MaxHourlyRuns: 10, NetworkDomains: []string{"联动验收域"},
		Verdicts: []string{"confirmed"}, MinimumConfidence: .9,
	}}
	saved, err := db.Runtime.SavePlaybook(ctx, user, "", "workflow_save", playbook.Change{Definition: d})
	require(t, err)
	_, issues, err := db.Runtime.PublishPlaybook(ctx, user, saved.ID, automaticPlaybookRevision(saved))
	require(t, err)
	if len(issues) != 0 {
		t.Fatal("夹具编排发布未通过", issues)
	}
	alert := knownAlert()
	indexAlert(alert)
	require(t, db.Runtime.RecordAutomaticPlaybooks(ctx, user.TenantID, []model.Alert{alert}))
	sweep := func() playbook.Run {
		_, err := db.Runtime.SweepAutomaticPlaybooks(ctx, user.TenantID, queue, vault, signer)
		require(t, err)
		return onlyAutomaticRun(t, ctx, db.Runtime, user, alert.EventID)
	}
	var run playbook.Run
	waitUntil(func() bool {
		run = sweep()
		return run.Automation.StepID == "notice"
	})
	run = sweep()
	if run.Automation.StepID != "notice" {
		t.Fatal("通知未等候真实渠道回执")
	}
	require(t, db.Runtime.EnqueueResponseNotices(ctx, user.TenantID, vault))
	notice, err := db.Runtime.LeaseNotification(ctx, user.TenantID, vault)
	require(t, err)
	if notice.Config.Endpoint != server.URL+"/response-notice" || notice.Message.Response == nil || notice.Message.Response.Step != 3 {
		t.Fatal("通知未限定到选择的渠道及步骤")
	}
	outcome := (notify.Sender{Policy: outgoing}).Send(ctx, notice.Config, notice.Message)
	if outcome.State != "accepted" {
		t.Fatal("受控通知渠道未接收", outcome)
	}
	require(t, db.Runtime.FinishNotification(ctx, notice, outcome))
	if _, err := db.Runtime.LeaseNotification(ctx, user.TenantID, vault); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("额外渠道收到了编排通知", err)
	}
	waitUntil(func() bool {
		run = sweep()
		return run.State == "awaiting_confirmation"
	})
	if notifications.Load() != 1 || run.Automation.Approval.ActionID != "action" {
		t.Fatal("已送达通知或待签名动作没有绑定", run.Automation)
	}
	touchSensor := func() {
		t.Helper()
		if isolate {
			isolationTestDevice(t, ctx, db, user, signer, connector)
			return
		}
		now := time.Now().UTC()
		require(t, db.Runtime.Heartbeat(ctx, identity, model.HostHealth{
			ObservedAt: now, CommandSignerSHA256: control.Digest(signer.Public().(ed25519.PublicKey)),
			TaskCapabilities: []string{"response.block", "response.read", "response.revoke"},
			ResponseConnectors: []responseapi.Health{{ConnectorID: connector.ConnectorID, DeviceID: "device_protocol",
				Version: "protocol-fixture/1", ConfigSHA256: connector.ConfigSHA256, Status: "ready", ObservedAt: now, MaxTTLSeconds: 3600}},
		}))
	}
	touchSensor()
	_, err = db.Runtime.DecideAutomaticPlaybook(ctx, user, run.ID, playbook.ApprovalInput{SHA256: run.Automation.Approval.SHA256, Decision: "approve"})
	require(t, err)
	run = sweep()
	if len(run.Automation.Effects) != 1 || run.Automation.StepID != "verify" {
		t.Fatal("确认后未登记对应的一次签名任务", run.Automation)
	}
	first, err := db.Runtime.NextTask(ctx, identity)
	require(t, err)
	if first == nil || first.ID != run.Automation.Effects[0].TaskID {
		t.Fatal("仅投递已登记的签名任务", first)
	}
	if duplicate, err := db.Runtime.NextTask(ctx, identity); err != nil || duplicate != nil {
		t.Fatal("未独立回读已投递任务时发生重发", err)
	}
	receipt := func(delivery *store.TaskDelivery, kind, state string) responseapi.Action {
		t.Helper()
		command, err := control.Decode(delivery.Command, delivery.Signature, signer.Public().(ed25519.PublicKey),
			identity.TenantID, identity.SensorID, identity.RegistrationID, time.Now().UTC())
		require(t, err)
		action, err := responseapi.ReadAction(command.Payload)
		require(t, err)
		if command.Kind != kind {
			t.Fatalf("命令应为 %s，得到 %s", kind, command.Kind)
		}
		if isolate && (action.Host == nil || action.Host.HostID != hostID || action.Host.AssetID != assetID) {
			t.Fatal("签名任务引用了其他终端资产", action.Host)
		}
		finished := time.Now().UTC()
		raw, err := json.Marshal(responseapi.Result{SchemaVersion: "response.result.v1", ConnectorID: action.ConnectorID,
			ConfigSHA256: action.ConfigSHA256, Verified: true, Effect: "not_observed",
			Observation: responseapi.Lease{SchemaVersion: responseapi.LeaseSchema, DeviceID: action.DeviceID, LeaseID: action.LeaseID,
				OwnerSHA256: action.OwnerSHA256, TargetIP: action.TargetIP, HostID: hostID, ExpiresAt: action.ExpiresAt, State: state, ObservedAt: finished}})
		require(t, err)
		require(t, db.Runtime.SaveReceipt(ctx, identity, control.Receipt{CommandID: delivery.ID, CommandSHA256: control.Digest(delivery.Command),
			State: "succeeded", StartedAt: finished, FinishedAt: &finished, Result: raw}))
		return action
	}
	applyKind, releaseKind := "response.block", "response.revoke"
	if isolate {
		applyKind, releaseKind = responseapi.IsolateKind, responseapi.ReleaseKind
	}
	original := receipt(first, applyKind, "active")
	run = sweep()
	if run.Automation.Effects[0].State != "verified" {
		t.Fatal("编排未反映独立设备回读", run.Automation)
	}
	run, err = db.Runtime.CancelAutomaticPlaybook(ctx, user, run.ID)
	require(t, err)
	if run.State != "compensating" || run.Automation.Effects[0].State == "undone" {
		t.Fatal("取消请求被误当作已解除", run.Automation)
	}
	touchSensor()
	run = sweep()
	undo, err := db.Runtime.NextTask(ctx, identity)
	require(t, err)
	if undo == nil || undo.ID != run.Automation.Effects[0].UndoTaskID {
		t.Fatal("原租约没有排入独立补偿任务")
	}
	release := receipt(undo, releaseKind, "revoked")
	if release.LeaseID != original.LeaseID || release.OwnerSHA256 != original.OwnerSHA256 || release.TargetIP != original.TargetIP {
		t.Fatal("补偿任务改变了已授权的租约")
	}
	waitUntil(func() bool {
		run = sweep()
		return run.State == "cancelled"
	})
	if len(run.Automation.Effects) != 1 || run.Automation.Effects[0].State != "undone" {
		t.Fatal("取消未保存独立解除回执", run.Automation)
	}
}

func TestAutomaticPlaybookIndexerDoesNotAcknowledgeUnrecordedTrigger(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	scope := gatewayblock.Scope{Sources: []netip.Prefix{netip.MustParsePrefix("10.203.35.0/24")},
		Destinations: []netip.Prefix{netip.MustParsePrefix("10.203.36.0/24")}}
	f := newGatewayFixture(t, ctx, scope)
	definition := playbook.Definition{Name: "索引触发验收",
		Automation: &playbook.Automation{Level: decision.Observe, RuleIDs: []string{"1003341"}, CooldownSeconds: 30, MaxHourlyRuns: 5},
		Steps: []playbook.Step{automaticStep("trigger", "trigger", "record"),
			automaticStep("record", "record", "end"), automaticStep("end", "end", "")},
	}
	record, err := f.db.Runtime.SavePlaybook(ctx, f.user, "", "workflow_index_save", playbook.Change{Definition: definition})
	require(t, err)
	_, issues, err := f.db.Runtime.PublishPlaybook(ctx, f.user, record.ID, automaticPlaybookRevision(record))
	require(t, err)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	indexer := f.indexer()
	event, data := f.envelope(f.observe("1003341", "10.203.35.10", "10.203.36.10", 43100))
	_, err = f.db.Owner.Pool.Exec(ctx, `REVOKE INSERT ON playbook_run_events FROM starbeacon_app`)
	require(t, err)
	if err := indexer.Process(ctx, data); err == nil {
		t.Fatal("触发去重记录写入失败后仍确认了消息")
	}
	list, err := f.db.Runtime.PlaybookRuns(ctx, f.user, "", 20)
	require(t, err)
	if len(list.Items) != 0 {
		t.Fatal("去重记录失败后遗留了自动运行")
	}
	_, err = f.db.Owner.Pool.Exec(ctx, `GRANT INSERT ON playbook_run_events TO starbeacon_app`)
	require(t, err)
	require(t, indexer.Process(ctx, data))
	require(t, indexer.Process(ctx, data))
	advanceAutomaticFixture(t, ctx, f.db.Runtime, f.user.TenantID, f.signer)
	advanceAutomaticFixture(t, ctx, f.db.Runtime, f.user.TenantID, f.signer)
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Approval, true)
	_, blocked := f.envelope(f.observe("1003341", "10.203.35.11", "10.203.36.12", 43100))
	require(t, indexer.Process(ctx, blocked))
	list, err = f.db.Runtime.PlaybookRuns(ctx, f.user, "", 20)
	require(t, err)
	if len(list.Items) != 1 || list.Items[0].State != "completed" || list.Items[0].Alert.EventID != event.EventID || list.Items[0].Alert.RawSHA256 != event.RawSHA256 {
		t.Fatal("索引重投或暂停导致编排重复执行", list.Items)
	}
}

func TestAutomaticPlaybookGatewayUsesOriginalReviewedLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	scope := gatewayblock.Scope{Sources: []netip.Prefix{netip.MustParsePrefix("10.203.35.0/24")},
		Destinations: []netip.Prefix{netip.MustParsePrefix("10.203.36.0/24")}}
	f := newGatewayFixture(t, ctx, scope)
	f.settings(true, 8)
	f.policies(45)
	health := (gatewayblock.LocalConfig{Enabled: true, Scope: scope}).Binding()
	f.heartbeat(&health, gatewayblock.RevokeKind)
	_, seed := decisionArchiveFixture(t, ctx, f.db, f.user)
	job, err := f.db.Runtime.AlertTriage(ctx, f.user, seed.TriageID)
	require(t, err)
	modelStep := automaticStep("triage", "triage", "protect")
	modelStep.Model = &playbook.ModelBinding{ID: job.Request.ProviderID, Revision: job.Request.ProviderRevision, MinimumConfidence: .8}
	action := automaticStep("gateway", "gateway", "verify")
	action.Gateway = &playbook.PolicyBinding{ID: testReviewPolicy, Revision: 1}
	action.Flow.Scope = &playbook.Scope{Sources: []string{"10.203.35.0/24"}, Destinations: []string{"10.203.36.0/24"}}
	compensation := automaticStep("compensate", "undo", "end")
	compensation.Flow.Compensation = "release"
	definition := playbook.Definition{Name: "原连接的受控网关编排",
		Automation: &playbook.Automation{Level: decision.Approval, CooldownSeconds: 30, MaxHourlyRuns: 5},
		Steps: []playbook.Step{automaticStep("trigger", "trigger", "triage"), modelStep,
			automaticStep("protection", "protect", "gateway"), action, automaticStep("verify", "verify", "undo"),
			compensation, automaticStep("end", "end", "")}}
	saved, err := f.db.Runtime.SavePlaybook(ctx, f.user, "", "workflow_gateway_autosave", playbook.Change{Definition: definition})
	require(t, err)
	_, issues, err := f.db.Runtime.PublishPlaybook(ctx, f.user, saved.ID, automaticPlaybookRevision(saved))
	require(t, err)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	alert := f.observe("1003341", "10.203.35.12", "10.203.36.12", 42130)
	f.indexAlerts(alert)
	f.assessment(alert, 0, "confirmed")
	require(t, f.db.Runtime.RecordAutomaticPlaybooks(ctx, f.user.TenantID, []model.Alert{alert}))
	run := onlyAutomaticRun(t, ctx, f.db.Runtime, f.user, alert.EventID)
	// 此用例固定模型结果，另一个用例通过队列执行真实的 HTTPS 夹具研判。
	evidence, err := triage.Freeze(alert)
	require(t, err)
	frozen := triage.Request{EventID: alert.EventID, RawSHA256: alert.RawSHA256, ProviderID: job.Request.ProviderID,
		ProviderRevision: job.Request.ProviderRevision, AllowContext: true, ManualOnly: true}
	key := "pb_auto_" + store.Hash(run.ID + "/triage/1")[:48]
	require(t, f.db.Owner.TenantTx(ctx, f.user.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO alert_triage_jobs(tenant_id,id,created_by,event_id,raw_sha256,provider_id,provider_revision,
			request,request_hash,idempotency_key_hash,template,evidence,prompt,prompt_hash,answer,state,result,deadline,playbook_run_id)
			VALUES($1,'triage_gateway_workflow',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'workflow fixture',$8,$12,'succeeded',$13,
				now()+interval '1 minute',$14)`, f.user.TenantID, f.user.ID, alert.EventID, alert.RawSHA256,
			frozen.ProviderID, frozen.ProviderRevision, frozen, triage.InputHash(frozen), store.Hash(key), triage.TemplateVersion,
			evidence, job.Answer, job.Result, run.ID)
		return err
	}))
	sweep := func() playbook.Run {
		t.Helper()
		advanceAutomaticFixture(t, ctx, f.db.Runtime, f.user.TenantID, f.signer)
		return onlyAutomaticRun(t, ctx, f.db.Runtime, f.user, alert.EventID)
	}
	for range 3 {
		run = sweep()
	}
	if run.State != "awaiting_confirmation" || run.Automation.Approval == nil || run.Automation.Approval.ActionID != "gateway" {
		t.Fatal("网关动作在当前级别没有等待确认", run.Automation)
	}
	if task := f.next(); task != nil {
		t.Fatal("确认前签发了网关任务")
	}
	_, err = f.db.Runtime.DecideAutomaticPlaybook(ctx, f.user, run.ID,
		playbook.ApprovalInput{SHA256: run.Automation.Approval.SHA256, Decision: "approve"})
	require(t, err)
	run = sweep()
	if len(run.Automation.Effects) != 1 || run.Automation.StepID != "verify" {
		t.Fatal("确认后未产生对应网关请求", run.Automation)
	}
	f.heartbeat(&health, gatewayblock.RevokeKind)
	dispatch := f.next()
	command, item := f.command(dispatch, gatewayblock.Review)
	f.receipt(dispatch, gatewayblock.Result{RequestID: item.RequestID, ConfigSHA256: item.ConfigSHA256, Flow: item.Flow,
		LeaseUntil: item.LeaseUntil, VerifiedAt: time.Now().UTC()}, false)
	run = sweep()
	if effect := run.Automation.Effects[0]; effect.State != "verified" || effect.TaskID != dispatch.ID {
		t.Fatal("设备回读没有绑定网关任务", effect)
	}
	run, err = f.db.Runtime.CancelAutomaticPlaybook(ctx, f.user, run.ID)
	require(t, err)
	if run.State != "compensating" || run.Automation.CancelledAt == nil {
		t.Fatal("取消请求未单独登记", run.Automation)
	}
	run = sweep()
	undo, err := f.db.Runtime.NextTask(ctx, f.id)
	require(t, err)
	if undo == nil || undo.ID != run.Automation.Effects[0].UndoTaskID {
		t.Fatal("网关租约未产生独立撤销任务")
	}
	undoCommand, err := control.Decode(undo.Command, undo.Signature, f.signer.Public().(ed25519.PublicKey),
		f.id.TenantID, f.id.SensorID, f.id.RegistrationID, time.Now().UTC())
	require(t, err)
	release, err := gatewayblock.ReadRevocation(undoCommand.Payload, undoCommand.IssuedAt, undoCommand.ExpiresAt)
	require(t, err)
	if undoCommand.Kind != gatewayblock.RevokeKind || release.Flow != item.Flow || release.OriginalTaskID != command.ID || release.VerifyExpired {
		t.Fatal("解除任务超出原网关授权", release)
	}
	now := time.Now().UTC()
	raw, err := json.Marshal(gatewayblock.RevocationResult{Revocation: release, State: "revoked", VerifiedAt: now})
	require(t, err)
	require(t, f.db.Runtime.SaveReceipt(ctx, f.id, control.Receipt{CommandID: undo.ID, CommandSHA256: control.Digest(undo.Command),
		State: "succeeded", StartedAt: now, FinishedAt: &now, Result: raw}))
	time.Sleep(playbookFixturePoll)
	run = sweep()
	run = sweep()
	if run.State != "cancelled" || run.Automation.Effects[0].State != "undone" || run.Automation.CancelledAt == nil {
		t.Fatal("已核对原网关租约后仍未完成取消", run.Automation)
	}
}

const playbookFixturePoll = 2100 * time.Millisecond

func TestPlaybookGatewayStepAllowsStrategyGrantForItsOriginalRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	scope := gatewayblock.Scope{Sources: []netip.Prefix{netip.MustParsePrefix("10.203.35.0/24")},
		Destinations: []netip.Prefix{netip.MustParsePrefix("10.203.36.0/24")}}
	f := newGatewayFixture(t, ctx, scope)
	f.settings(true, 8)
	f.policies(20)
	health := (gatewayblock.LocalConfig{Enabled: true, Scope: scope}).Binding()
	f.heartbeat(&health)
	grant := true
	password := store.Token()
	operator, err := f.db.Runtime.CreateUser(ctx, f.user, "workflow_delegate", accounts.Create{
		Username: "workflow_delegate", Role: "viewer", Password: password, Active: &grant, DecisionPolicyAccess: &grant,
	})
	require(t, err)
	api := &platform.API{DB: f.db.Runtime, ES: f.es, Signer: f.signer, Wakeup: f.wake}
	console := authenticatedFaultHTTP(t, ctx, f.db.Runtime, api, operator.Username, password)
	definition := playbook.Definition{Name: "授权用户的受控编排", Steps: append([]playbook.Step{{Kind: "trigger", Name: "原告警"}},
		protectedPlaybookSteps(playbook.Step{Kind: "gateway", Name: "验证已有网关策略", Gateway: &playbook.PolicyBinding{ID: testReviewPolicy, Revision: 1}})...)}
	record, err := f.db.Runtime.SavePlaybook(ctx, f.user, "", "workflow_scoped_gateway", playbook.Change{Definition: definition})
	require(t, err)
	version := automaticPlaybookRevision(record)
	_, issues, err := f.db.Runtime.PublishPlaybook(ctx, f.user, record.ID, version)
	require(t, err)
	if len(issues) > 0 {
		t.Fatal("已登记网关策略无法发布", issues)
	}
	alert := f.observe("1003341", "10.203.35.11", "10.203.36.11", 42512)
	f.indexAlerts(alert)
	var run playbook.Run
	console.request("POST", "/playbooks/"+record.ID+"/runs", "workflow_gateway_start",
		playbook.Start{Revision: version, EventID: alert.EventID, RawSHA256: alert.RawSHA256}, &run, 201)
	path := "/playbook-runs/" + run.ID
	console.request("POST", path+"/gateway-review", "", struct{}{}, nil, 409)
	console.request("POST", path+"/steps", "", playbook.Acknowledge{Step: 1, Confirmed: true}, &run, 200)
	console.request("POST", path+"/steps", "", playbook.Acknowledge{Step: 2, Confirmed: true}, &run, 200)
	console.request("POST", path+"/gateway-review", "", struct{}{}, nil, 409)
	request := f.assessment(alert, 0, "confirmed")
	console.request("POST", "/alerts/"+alert.EventID+"/gateway-blocks", run.StepKey, request, nil, 403)
	f.peer.request("POST", path+"/gateway-review", "", struct{}{}, nil, 404)
	f.viewer.request("POST", path+"/gateway-review", "", struct{}{}, nil, 403)
	f.client.request("POST", path+"/gateway-review", "", struct{}{}, nil, 404)
	var initial, repeat gatewayblock.Request
	console.request("POST", path+"/gateway-review", "", struct{}{}, &initial, 202)
	console.request("POST", path+"/gateway-review", "", struct{}{}, &repeat, 202)
	if initial.ID != repeat.ID || initial.EventID != alert.EventID {
		t.Fatal("授权用户的提交没有固定原网关请求")
	}
	console.request("POST", path+"/steps", "", playbook.Acknowledge{Step: 3, Confirmed: true}, &run, 200)
	if run.Results[3].Outcome != "requested" {
		t.Fatal("尚未设备回读时已有错误的执行结论")
	}
	delivery := f.next()
	_, command := f.command(delivery, gatewayblock.Review)
	f.receipt(delivery, gatewayblock.Result{RequestID: command.RequestID, ConfigSHA256: command.ConfigSHA256,
		Flow: command.Flow, LeaseUntil: command.LeaseUntil, VerifiedAt: time.Now().UTC()}, false)
	console.request("POST", path+"/steps", "", playbook.Acknowledge{Step: 4, Confirmed: true}, &run, 200)
	if run.Results[4].Outcome != "gateway_readback" {
		t.Fatal("只启用策略权限的操作员未读到自己运行的实际回执", run.Results)
	}
}
