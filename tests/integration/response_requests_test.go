//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/triage"
)

type approvalEnv struct {
	*isolatedDatabase
	t         *testing.T
	ctx       context.Context
	admin     model.Principal
	signer    ed25519.PrivateKey
	block     responseapi.Request
	password  string
	lead      model.Principal
	duty      model.Principal
	requester *liveHTTP
	leadHTTP  *liveHTTP
	dutyHTTP  *liveHTTP
}

// 三个账号：提交申请的管理员、一名管理员审批人和一名只有处置权限的值班员。
func newApprovalEnv(t *testing.T, ctx context.Context) *approvalEnv {
	t.Helper()
	f, admin, signer, block, password := responseTaskFixture(t, ctx)
	e := &approvalEnv{isolatedDatabase: f, t: t, ctx: ctx, admin: admin, signer: signer, block: block, password: password}
	e.lead, e.duty = e.account("安全主管", "admin"), e.account("值班员", "viewer")
	api := func() *platform.API { return &platform.API{DB: f.Runtime, Signer: signer} }
	e.requester = authenticatedFaultHTTP(t, ctx, f.Runtime, api(), admin.Username, password)
	e.leadHTTP = authenticatedFaultHTTP(t, ctx, f.Runtime, api(), e.lead.Username, password)
	e.dutyHTTP = authenticatedFaultHTTP(t, ctx, f.Runtime, api(), e.duty.Username, password)
	return e
}

func (e *approvalEnv) account(name, role string) model.Principal {
	e.t.Helper()
	active, access := true, true
	create := accounts.Create{Username: name, Password: e.password, Role: role, Active: &active}
	if role == "viewer" {
		create.DecisionPolicyAccess = &access
	}
	record, err := e.Runtime.CreateUser(e.ctx, e.admin, store.RandomID("account_"), create)
	require(e.t, err)
	user, _, err := e.Runtime.Password(e.ctx, record.Username)
	require(e.t, err)
	return user
}

func (e *approvalEnv) approvers(levels decision.Approvers, status int) {
	e.t.Helper()
	state, err := e.Runtime.DecisionAutomation(e.ctx, e.admin)
	require(e.t, err)
	paused := state.Settings.Paused
	e.requester.request("PUT", "/decision-automation", "", decision.AutomationChange{ExpectedRevision: state.Settings.Revision, Ceiling: state.Settings.Ceiling,
		Paused: &paused, ManualApprovers: levels}, nil, status)
}

func (e *approvalEnv) submit(key string, status int) string {
	e.t.Helper()
	var out struct {
		ID string `json:"id"`
	}
	e.requester.request("POST", "/sensors/sensor_response/response-tasks", key, e.block, &out, status)
	return out.ID
}

func (e *approvalEnv) count(sql string, args ...any) (n int) {
	e.t.Helper()
	require(e.t, e.Owner.Pool.QueryRow(e.ctx, sql, args...).Scan(&n))
	return n
}

func TestManualResponseWaitsForEachAssignedApprover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	e := newApprovalEnv(t, ctx)
	e.approvers(decision.Approvers{{"user_missing"}}, 409)
	e.approvers(decision.Approvers{{e.duty.ID}, {}}, 200)
	id := e.submit("manual_block_original", 202)
	if !strings.HasPrefix(id, "request_") || e.submit("manual_block_original", 202) != id {
		t.Fatal("需要审批的封禁没有登记为同一条申请", id)
	}
	tasks := func() int {
		return e.count(`SELECT count(*) FROM sensor_tasks WHERE tenant_id=$1 AND kind='response.block'`, e.admin.TenantID)
	}
	if tasks() != 0 {
		t.Fatal("审批之前签发了设备任务")
	}
	path := "/response-requests/" + id + "/decision"
	approve := store.ResponseRequestDecision{Decision: "approve"}
	e.requester.request("POST", path, "", approve, nil, 403)
	e.leadHTTP.request("POST", path, "", approve, nil, 403)
	e.dutyHTTP.request("POST", path, "", store.ResponseRequestDecision{Decision: "reject"}, nil, 400)
	e.dutyHTTP.request("POST", path, "", store.ResponseRequestDecision{Decision: "withdraw"}, nil, 403)
	var request store.ResponseRequest
	e.dutyHTTP.request("POST", path, "", approve, &request, 200)
	if request.State != "pending" || len(request.Approvals) != 1 || request.Approvals[0].ActorID != e.duty.ID || tasks() != 0 {
		t.Fatal("第一级通过后的状态有误", request)
	}
	e.dutyHTTP.request("POST", path, "", approve, &request, 200)
	if len(request.Approvals) != 1 {
		t.Fatal("重复提交被记为第二级审批", request)
	}
	if n := e.count(`SELECT count(*) FROM response_notification_outbox WHERE tenant_id=$1 AND object_id=$2 AND level IN (0,2)`, e.admin.TenantID, id); n != 2 {
		t.Fatal("没有逐级通知审批人", n)
	}
	e.leadHTTP.request("POST", path, "", approve, &request, 200)
	if request.State != "issued" || request.TaskID == "" || tasks() != 1 {
		t.Fatal("全部通过后没有签发任务", request)
	}
	if n := e.count(`SELECT count(*) FROM sensor_tasks WHERE tenant_id=$1 AND id=$2 AND created_by=$3 AND state='queued'`, e.admin.TenantID, request.TaskID, e.admin.ID); n != 1 {
		t.Fatal("任务没有以申请人的身份签发")
	}
	e.dutyHTTP.request("POST", path, "", store.ResponseRequestDecision{Decision: "reject", Reason: "已经签发"}, nil, 409)
	var page struct {
		Items []store.ResponseRequest `json:"items"`
	}
	e.dutyHTTP.request("GET", "/response-requests", "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].Intent.TargetIP != e.block.TargetIP || page.Items[0].SensorName != "受控联动" {
		t.Fatal("申请列表不完整", page.Items)
	}
	e.dutyHTTP.request("GET", "/response-requests?state=all", "", nil, nil, 400)
}

func TestManualResponseRequestEndsWithoutIssuing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	e := newApprovalEnv(t, ctx)
	e.approvers(decision.Approvers{{e.lead.ID}}, 200)
	decide := func(user model.Principal, id, choice, reason string) (store.ResponseRequest, error) {
		return e.Runtime.DecideResponseRequest(ctx, user, id, store.ResponseRequestDecision{Decision: choice, Reason: reason}, e.signer)
	}
	rejected := e.submit("manual_block_rejected", 202)
	request, err := decide(e.lead, rejected, "reject", "目标是合作方的出口地址")
	require(t, err)
	if request.State != "rejected" || request.Note == "" || request.ClosedAt == nil {
		t.Fatal("驳回没有记录原因", request)
	}
	withdrawn := e.submit("manual_block_withdrawn", 202)
	if request, err = decide(e.admin, withdrawn, "withdraw", ""); err != nil || request.State != "withdrawn" {
		t.Fatal("申请人不能撤回", request, err)
	}
	expired := e.submit("manual_block_expired", 202)
	_, err = e.Owner.Pool.Exec(ctx, `UPDATE response_requests SET created_at=now()-interval '2 hours',confirm_until=now()-interval '1 hour' WHERE tenant_id=$1 AND id=$2`, e.admin.TenantID, expired)
	require(t, err)
	if _, err = decide(e.lead, expired, "approve", ""); !errors.Is(err, store.ErrRequestClosed) {
		t.Fatal("超过时限仍可审批", err)
	}
	items, err := e.Runtime.ResponseRequests(ctx, e.lead)
	require(t, err)
	states := map[string]string{}
	for _, item := range items {
		states[item.ID] = item.State
	}
	if states[rejected] != "rejected" || states[withdrawn] != "withdrawn" || states[expired] != "expired" {
		t.Fatal("申请状态有误", states)
	}
	// 设备离线时审批失败，但不消耗这次审批，恢复后可以继续。
	waiting := e.submit("manual_block_offline", 202)
	online := func(at string) {
		_, err := e.Owner.Pool.Exec(ctx, `UPDATE sensors SET last_seen=`+at+`,health=jsonb_set(jsonb_set(health,'{observed_at}',v.at),'{response_connectors,0,observed_at}',v.at)
			FROM (SELECT to_jsonb(to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')) AS at) v WHERE tenant_id=$1`, e.admin.TenantID)
		require(t, err)
	}
	online(`now()-interval '5 minutes'`)
	if _, err = decide(e.lead, waiting, "approve", ""); !errors.Is(err, responseapi.ErrUnavailable) {
		t.Fatal("设备离线时签发了任务", err)
	}
	if id := e.submit("manual_block_refused", 409); id != "" {
		t.Fatal("设备离线时仍接受申请", id)
	}
	online(`now()`)
	if request, err = decide(e.lead, waiting, "approve", ""); err != nil || request.State != "issued" {
		t.Fatal("设备恢复后不能继续审批", request, err)
	}
	// 只有申请人自己能审批时，提交时就提示。
	e.approvers(decision.Approvers{{e.admin.ID}}, 200)
	e.submit("manual_block_nobody", 409)
	// 关闭审批后恢复为直接签发，审批期间登记的请求键不受影响。
	e.approvers(decision.Approvers{}, 200)
	if e.submit("manual_block_rejected", 202) != rejected {
		t.Fatal("关闭审批后，原请求键创建了新的任务")
	}
	e.block.TargetIP = "198.51.100.77"
	if id := e.submit("manual_block_direct", 409); id != "" {
		t.Fatal("同一设备已有在途任务时没有拒绝", id)
	}
}

func TestDecisionPolicyAssignsApproversPerLevel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f, admin, signer, original, input, evidence, password := decisionResponseFixture(t, ctx, 2)
	e := &approvalEnv{isolatedDatabase: f, t: t, ctx: ctx, admin: admin, password: password}
	blind, lead, duty := e.account("系统管理员", "admin"), e.account("安全主管", "viewer"), e.account("值班员", "viewer")
	policy, err := f.Runtime.DecisionPolicy(ctx, admin, original.Policy.ID, original.Policy.Revision)
	require(t, err)
	edit := decisionPolicyEdit(policy)
	for key, id := range map[string]string{"assign_missing": "user_missing", "assign_blind": blind.ID} {
		edit.Definition.ApproverIDs = decision.Approvers{{id}, {}}
		if _, err := f.Runtime.SaveDecisionPolicy(ctx, admin, key, edit); !errors.Is(err, decision.ErrApprovers) {
			t.Fatal("接受了不存在或看不到处置方案的审批人", key, err)
		}
	}
	edit.Definition.ApproverIDs = decision.Approvers{{duty.ID}, {lead.ID, admin.ID}}
	policy, err = f.Runtime.SaveDecisionPolicy(ctx, admin, "assign_levels", edit)
	require(t, err)
	evaluation, err := f.Runtime.CreateDecisionEvaluation(ctx, admin, "assigned_archive", decision.EvaluationRequest{PolicyID: policy.ID, ExpectedRevision: policy.Revision, TriageID: original.Result.TriageID})
	require(t, err)
	input.EvaluationSHA256 = evaluation.SHA256
	submit := func(user model.Principal, key string) (decision.ResponseRecord, *decision.ApprovalProgress, error) {
		return f.Runtime.SubmitDecisionResponse(ctx, user, evaluation.ID, key, input, evidence, signer)
	}
	if _, _, err := submit(lead, "assigned_out_of_turn"); !errors.Is(err, decision.ErrNotTurn) {
		t.Fatal("第二级审批人越过了第一级", err)
	}
	_, progress, err := submit(duty, "assigned_first_level")
	require(t, err)
	if progress == nil || len(progress.Approvals) != 1 {
		t.Fatal("第一级没有登记", progress)
	}
	if n := e.count(`SELECT count(*) FROM response_notification_outbox WHERE tenant_id=$1 AND kind='decision_pending' AND level=2`, admin.TenantID); n != 1 {
		t.Fatal("没有通知第二级审批人", n)
	}
	record, progress, err := submit(lead, "assigned_second_level")
	require(t, err)
	if progress != nil || record.TaskID == "" {
		t.Fatal("两级通过后没有签发任务", record, progress)
	}
}

func TestAutomaticResponseRequiresVerifiedDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f, c, signer, job, _ := continuousAutomationFixtureWithLimit(t, ctx, "automatic", decision.Full, decision.Full, 10)
	u, a := c.Principal, c.Policy.Definition.Continuous.Automatic
	blockers := func() string {
		t.Helper()
		state, err := f.Runtime.DecisionAutomation(ctx, u)
		require(t, err)
		return strings.Join(state.Scenes[0].Blockers, ",")
	}
	run := func(name string, source triage.Job, ip string) decision.ContinuousRecord {
		t.Helper()
		next := insertContinuousTriage(t, ctx, f, u, source, "triage_"+name, "event_"+name, ip)
		_, record := completeContinuous(t, ctx, f, c, next, signer)
		return record
	}
	if got := blockers(); got != "" {
		t.Fatal("设备已验证时仍提示不能自动执行", got)
	}
	if record := run("verified", job, "192.0.2.31"); record.State != "queued" {
		t.Fatal("设备已验证时没有自动执行", record)
	}
	_, err := f.Owner.Pool.Exec(ctx, `UPDATE sensor_tasks SET state='cancelled' WHERE tenant_id=$1 AND created_by<>'fixture'`, u.TenantID)
	require(t, err)
	fail := func(state string) {
		deviceTask(t, f.Owner, u.TenantID, a.SensorID, a.ConnectorID, a.ConfigSHA256, "response.block", store.RandomID("failing_"), state, "", "")
	}
	bump := func() {
		_, err := f.Owner.Pool.Exec(ctx, `UPDATE sensor_tasks SET updated_at=now()-interval '1 day' WHERE tenant_id=$1 AND id LIKE 'failing_%'`, u.TenantID)
		require(t, err)
	}
	fail("failed")
	fail("unknown")
	bump()
	if got := blockers(); got != "" {
		t.Fatal("两次失败就停止自动执行", got)
	}
	fail("failed")
	bump()
	if got := blockers(); got != "device_failing" {
		t.Fatal("连续三次失败后没有停止自动执行", got)
	}
	if record := run("failing", job, "192.0.2.32"); record.State != "awaiting_confirmation" || record.TaskID != "" {
		t.Fatal("设备连续失败时仍自动执行", record)
	}
	_, err = f.Owner.Pool.Exec(ctx, `DELETE FROM sensor_tasks WHERE tenant_id=$1 AND created_by='fixture'`, u.TenantID)
	require(t, err)
	if got := blockers(); got != "device_unverified" {
		t.Fatal("没有验证记录时没有提示", got)
	}
	page, err := f.Runtime.ResponseConnectors(ctx, u, responseapi.ConnectorQuery{Limit: 10})
	require(t, err)
	if len(page.Items) != 1 || page.Items[0].Qualification != store.DeviceUnverified {
		t.Fatal("设备目录没有显示验证状态", page.Items)
	}
}
