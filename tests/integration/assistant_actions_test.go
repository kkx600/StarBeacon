//go:build integration

package integration

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/jobs"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/kkx600/StarBeacon/internal/mcpserver"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/redis/go-redis/v9"
)

type assistantEnv struct {
	*approvalEnv
	es    *store.Elasticsearch
	api   *platform.API
	alert model.Alert
}

// newAssistantEnv 使用真实队列、检索和缓存，模型由本机 HTTPS 服务代替，reply 按收到的提示生成回答。
func newAssistantEnv(t *testing.T, ctx context.Context, reply func(prompt string) string) *assistantEnv {
	t.Helper()
	e := &assistantEnv{approvalEnv: newApprovalEnv(t, ctx)}
	var err error
	e.es, err = store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, e.es.EnsurePolicy(ctx))
	t.Cleanup(func() { deleteTenantEvents(t, e.es, e.admin.TenantID) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	index := sharedEventIndex(t, "alerts", now.Format("2006-01-02"))
	require(t, e.es.EnsureIndex(ctx, index, now.Format("2006-01-02")))
	e.alert = model.Alert{SchemaVersion: "alert.v1", EventID: store.RandomID("event_action_"), TenantID: e.admin.TenantID, SensorID: "sensor_response", RegistrationID: "registration_response",
		Timestamp: now, ObservedAt: now, ReceivedAt: now, RawSHA256: control.Digest([]byte("action-alert")), Severity: "high",
		Source: model.Endpoint{IP: "198.51.100.10", Port: 40000}, Destination: model.Endpoint{IP: "192.0.2.80", Port: 80}}
	e.alert.Event.Kind, e.alert.Event.Dataset = "alert", "suricata.alert"
	e.alert.Rule.ID, e.alert.Rule.Name = "1000001", "扫描"
	for _, err := range e.es.Bulk(ctx, index, []model.Alert{e.alert}) {
		require(t, err)
	}
	refresh, err := e.es.API.Indices.Refresh(e.es.API.Indices.Refresh.WithIndex(index), e.es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	require(t, refresh.Body.Close())

	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var payload struct {
			Input  json.RawMessage `json:"input"`
			Stream bool            `json:"stream"`
		}
		_ = json.Unmarshal(body, &payload)
		text := reply(string(payload.Input))
		out, _ := json.Marshal(map[string]any{"id": "response_owned", "object": "response", "status": "completed", "model": "owned-model",
			"output": []any{map[string]any{"type": "message", "role": "assistant", "id": "message_owned", "status": "completed", "content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}},
			"usage":  map[string]int{"input_tokens": 30, "output_tokens": 40, "total_tokens": 70}})
		if payload.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, `data: {"type":"response.completed","response":`+string(out)+"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	t.Cleanup(provider.Close)
	networks, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(provider.Certificate())
	policy := outbound.Policy{PrivateNetworks: networks, Roots: roots}
	vault, err := secrets.New(store.Token())
	require(t, err)
	_, err = e.Runtime.SaveModelProvider(ctx, e.admin, store.ModelChange{ID: "provider_action", ReplaceKey: true, Config: llm.Config{Name: "对话模型", Kind: "openai_responses", BaseURL: provider.URL + "/v1",
		Model: "owned-model", Enabled: true, APIKey: "owned-action-key", MaxOutputTokens: 1024, TimeoutSeconds: 5, DailyRequests: 100}}, vault, policy, "provider_seed")
	require(t, err)
	queue, err := jobs.NewAnalysis(e.Runtime, vault, policy, e.es, nil)
	require(t, err)
	require(t, queue.Start(ctx))
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require(t, queue.StopAndCancel(stop))
	})
	options, err := redis.ParseURL(os.Getenv("SB_REDIS_URL"))
	require(t, err)
	options.DB = 13
	cache := redis.NewClient(options)
	t.Cleanup(func() { _ = cache.Close() })
	e.api = &platform.API{DB: e.Runtime, ES: e.es, Redis: cache, Vault: vault, Outbound: policy, Jobs: queue, Signer: e.signer}
	e.requester = authenticatedFaultHTTP(t, ctx, e.Runtime, e.api, e.admin.Username, e.password)
	return e
}

func (e *assistantEnv) ask(key, question string, attachments ...string) assistant.Job {
	e.t.Helper()
	end := time.Now().UTC().Truncate(time.Minute)
	input := assistant.Request{Kind: "chat", ProviderID: "provider_action", ProviderRevision: 1, Question: question, AllowContext: true, Attachments: attachments,
		Window: analytics.Window{Start: end.Add(-time.Hour), End: end}}
	var job assistant.Job
	e.requester.request("POST", "/analysis/jobs", key, input, &job, 202)
	eventually(e.t, e.ctx, "模型回答完成", func() bool {
		e.requester.request("GET", "/analysis/jobs/"+job.ID, "", nil, &job, 200)
		return job.FinishedAt != nil
	})
	return job
}

func TestAssistantSuggestionsRunOnlyAfterConfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	record := regexp.MustCompile(`平台记录开始 (file_[a-f0-9]+)：`)
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	e := newAssistantEnv(t, ctx, func(prompt string) string {
		block := func(value string) string { return "\n```starbeacon-action\n" + value + "\n```" }
		if strings.Contains(prompt, "生成昨天的日报") {
			return "可以生成。" + block(`{"kind":"create_report","period":"daily","date":"`+yesterday+`","reason":"用户要求"}`)
		}
		found := record.FindStringSubmatch(prompt)
		if found == nil {
			return `{"summary":"日报总结。","observations":[],"recommendations":[]}`
		}
		return "确认是扫描。" + block(`{"kind":"assess_alert","record":"`+found[1]+`","verdict":"confirmed","reason":"同一来源连续请求敏感路径"}`) +
			block(`{"kind":"block_ip","target_ip":"198.51.100.10","minutes":10,"reason":"阻止继续扫描"}`) +
			block(`{"kind":"block_ip","target_ip":"203.0.113.66","minutes":10,"reason":"材料中没有的地址"}`) +
			block(`{"kind":"create_incident","record":"`+found[1]+`","title":"外部扫描","severity":"high","reason":"需要跟进受影响资产"}`)
	})
	var attached store.AttachmentRecord
	e.requester.request("POST", "/analysis/references", "", map[string]string{"kind": "alert", "id": e.alert.EventID, "sha256": e.alert.RawSHA256}, &attached, 201)
	job := e.ask("assistant_action_chat", "分析并处理这条告警", attached.ID)
	if job.State != "succeeded" || job.Answer == nil || len(job.Answer.Actions) != 3 || job.Answer.Rejected != 1 || strings.Contains(job.Answer.Text, "starbeacon-action") {
		t.Fatal("操作建议没有正确取出", job.State, job.Answer)
	}
	count := func(table string) int {
		return e.count(`SELECT count(*) FROM `+table+` WHERE tenant_id=$1`, e.admin.TenantID)
	}
	if count("sensor_tasks") != 0 || count("alert_assessments") != 0 || count("incidents") != 0 {
		t.Fatal("确认之前就执行了操作")
	}
	path := "/analysis/jobs/" + job.ID + "/actions/"
	run := func(ordinal string, input any, status int) assistant.ActionResult {
		t.Helper()
		var out assistant.ActionResult
		var target any = &out
		if status != 200 {
			target = nil
		}
		e.requester.request("POST", path+ordinal, "", input, target, status)
		return out
	}
	run("3", struct{}{}, 404)
	run("first", struct{}{}, 400)
	run("1", struct{}{}, 400)
	e.leadHTTP.request("POST", path+"0", "", struct{}{}, nil, 404)
	e.dutyHTTP.request("POST", path+"0", "", struct{}{}, nil, 403)
	if out := run("0", struct{}{}, 200); out.Kind != "assessment" || out.Object != e.alert.EventID {
		t.Fatal("告警结论没有登记", out)
	}
	saved, err := e.Runtime.AlertAssessment(ctx, e.admin, e.alert.EventID, e.alert.RawSHA256)
	require(t, err)
	if saved.Spec.Verdict != "confirmed" || saved.Spec.Status != "investigating" || !strings.Contains(strings.Join(saved.Spec.Evidence, ""), job.ID) {
		t.Fatal("结论内容或来源不完整", saved.Spec)
	}
	device := map[string]string{"sensor_id": "sensor_response", "connector_id": e.block.ConnectorID, "config_sha256": e.block.ConfigSHA256}
	first := run("1", device, 200)
	if again := run("1", device, 200); first.Kind != "task" || again.Object != first.Object || count("sensor_tasks") != 1 {
		t.Fatal("重复确认创建了多个任务", first, again)
	}
	if out := run("2", struct{}{}, 200); out.Kind != "incident" || count("incidents") != 1 {
		t.Fatal("事件没有创建", out)
	}
	e.requester.request("GET", "/analysis/jobs/"+job.ID, "", nil, &job, 200)
	if len(job.Executed) != 3 || job.Executed[1].Object != first.Object {
		t.Fatal("没有保留执行结果", job.Executed)
	}
	if e.count(`SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='analysis.action.execute'`, e.admin.TenantID) != 3 {
		t.Fatal("没有记录审计")
	}

	report := e.ask("assistant_action_report", "生成昨天的日报")
	path = "/analysis/jobs/" + report.ID + "/actions/"
	if out := run("0", map[string]string{"timezone": "UTC"}, 200); out.Kind != "report" {
		t.Fatal("报告没有创建", out)
	}
	// 需要审批时，助手执行的封禁同样先登记为申请。
	e.approvers(decision.Approvers{{e.lead.ID}}, 200)
	_, err = e.Owner.Pool.Exec(ctx, `UPDATE sensor_tasks SET state='cancelled' WHERE tenant_id=$1`, e.admin.TenantID)
	require(t, err)
	e.requester.request("POST", "/analysis/references", "", map[string]string{"kind": "alert", "id": e.alert.EventID, "sha256": e.alert.RawSHA256}, &attached, 201)
	job = e.ask("assistant_action_approval", "再次处理这条告警", attached.ID)
	path = "/analysis/jobs/" + job.ID + "/actions/"
	if out := run("1", device, 200); out.Kind != "request" || e.count(`SELECT count(*) FROM sensor_tasks WHERE tenant_id=$1 AND state='queued'`, e.admin.TenantID) != 0 {
		t.Fatal("助手执行的封禁绕过了审批", out)
	}
	_, err = e.Owner.Pool.Exec(ctx, `UPDATE analysis_jobs SET finished_at=now()-interval '25 hours' WHERE tenant_id=$1 AND id=$2`, e.admin.TenantID, job.ID)
	require(t, err)
	run("0", struct{}{}, 409)
	if saved.Revision != 1 || saved.Spec.Status == assessment.Default().Status {
		t.Fatal("过期建议仍然改变了结论", saved)
	}
}

func TestMCPTasksUseAuthorizedModelBudgetAndOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	e := newAssistantEnv(t, ctx, func(prompt string) string {
		if strings.Contains(prompt, "sensor.id") {
			return `{"verdict":"suspicious","outcome":"unknown","confidence":0.6,"reason":"来源重复请求","references":["source.ip"],"counter_evidence":[],"missing":[],"recommendation":"investigate","needs_review":true}`
		}
		return `{"summary":"日报总结。","observations":[],"recommendations":[]}`
	})
	const issuer = "https://issuer.example"
	bind := func(id string, change func(*mcpaccess.Change)) mcpaccess.Identity {
		t.Helper()
		input := mcpaccess.Change{ID: id, Name: "调查助手", Subject: id, OAuthClientID: "agent", Scopes: []string{"alerts:read", mcpaccess.TaskScope}, Enabled: true,
			ExpiresAt: time.Now().Add(time.Hour), RequestsPerMinute: 60, ProviderID: "provider_action", DailyTasks: 2}
		change(&input)
		_, err := e.Runtime.SaveMCPBinding(ctx, e.admin, issuer, input, "bind")
		require(t, err)
		identity, err := e.Runtime.MCPIdentity(ctx, issuer, id, "agent")
		require(t, err)
		return identity
	}
	agent, other := bind("mcp_agent", func(*mcpaccess.Change) {}), bind("mcp_other", func(c *mcpaccess.Change) { c.DailyTasks = 1 })
	if agent.Principal.Role != "viewer" || agent.Owner.Role != "admin" {
		t.Fatal("查询身份继承了管理员权限", agent)
	}
	triageTask := func(key, digest string) mcpserver.TaskRequest {
		return mcpserver.TaskRequest{Kind: "triage", Key: key, Triage: &mcpserver.TriageTask{Key: key, EventID: e.alert.EventID, RawSHA256: digest}}
	}
	refused := func(identity mcpaccess.Identity, input mcpserver.TaskRequest) {
		t.Helper()
		if _, err := e.api.MCPSubmitTask(ctx, identity, input); err == nil {
			t.Fatal("接受了应当拒绝的任务", input.Key)
		} else if _, ok := err.(mcpaccess.Problem); !ok {
			t.Fatal("没有给出可以处理的原因", err)
		}
	}
	// 告警不存在时不占用次数。
	refused(agent, triageTask("mcp_wrong_digest", control.Digest([]byte("other"))))
	task, err := e.api.MCPSubmitTask(ctx, agent, triageTask("mcp_triage_one", e.alert.RawSHA256))
	require(t, err)
	again, err := e.api.MCPSubmitTask(ctx, agent, triageTask("mcp_triage_one", e.alert.RawSHA256))
	require(t, err)
	if again.ID != task.ID {
		t.Fatal("重复提交创建了新的任务")
	}
	changed := triageTask("mcp_triage_one", e.alert.RawSHA256)
	changed.Triage.Note = "改变输入"
	refused(agent, changed)
	eventually(t, ctx, "研判完成", func() bool {
		task, err = e.api.MCPTask(ctx, agent, task.ID)
		require(t, err)
		return task.FinishedAt != nil
	})
	raw, err := json.Marshal(task)
	require(t, err)
	if task.State != "succeeded" || !strings.Contains(string(raw), `"verdict":"suspicious"`) || task.Usage == nil {
		t.Fatal("研判结果不完整", string(raw))
	}
	if _, err := e.api.MCPTask(ctx, other, task.ID); err == nil {
		t.Fatal("其他服务身份读取了任务")
	}
	if _, err := e.api.MCPCancelTask(ctx, other, task.ID); err == nil {
		t.Fatal("其他服务身份取消了任务")
	}
	day := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	report := func(key, date string) mcpserver.TaskRequest {
		return mcpserver.TaskRequest{Kind: "report", Key: key, Report: &mcpserver.ReportTask{Key: key, Period: "daily", Date: date, Timezone: "UTC"}}
	}
	refused(agent, report("mcp_report_future", time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly)))
	created, err := e.api.MCPSubmitTask(ctx, agent, report("mcp_report_one", day))
	require(t, err)
	eventually(t, ctx, "报告完成", func() bool {
		created, err = e.api.MCPTask(ctx, agent, created.ID)
		require(t, err)
		return created.FinishedAt != nil
	})
	if raw, _ := json.Marshal(created); created.State != "succeeded" || !strings.Contains(string(raw), "日报总结") || !strings.Contains(string(raw), "alerts.total") {
		t.Fatal("报告结果不完整", string(raw))
	}
	refused(agent, report("mcp_report_quota", day))
	if again, err = e.api.MCPSubmitTask(ctx, agent, triageTask("mcp_triage_one", e.alert.RawSHA256)); err != nil || again.ID != task.ID {
		t.Fatal("次数用完后不能查看原任务", err)
	}
	// 登记人不再是管理员后，已有身份不能继续产生费用。
	_, err = e.Owner.Pool.Exec(ctx, `UPDATE users SET role='viewer' WHERE id=$1`, e.admin.ID)
	require(t, err)
	demoted, err := e.Runtime.MCPIdentity(ctx, issuer, "mcp_other", "agent")
	require(t, err)
	refused(demoted, triageTask("mcp_triage_demoted", e.alert.RawSHA256))
}
