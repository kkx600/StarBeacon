//go:build integration

package integration

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kkx600/StarBeacon/internal/clientip"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/jobs"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/redis/go-redis/v9"
)

// 本测试验证持久队列、真实依赖与受控生成协议；不冒充外部模型的领域效果验收。
func TestAnalysisPersistentJobsReportsOwnershipBudgetsAndCancellation(t *testing.T) {
	if os.Getenv("SB_MODE") != "development" || os.Getenv("SB_MIGRATION_DATABASE_URL") == "" {
		t.Skip("需要独立开发依赖")
	}
	ctx, stop := context.WithTimeout(context.Background(), 120*time.Second)
	defer stop()
	owner, err := store.Open(ctx, os.Getenv("SB_MIGRATION_DATABASE_URL"))
	require(t, err)
	defer owner.Close()
	db, err := store.Open(ctx, os.Getenv("SB_DATABASE_URL"))
	require(t, err)
	defer db.Close()
	require(t, db.VerifyRuntimeRole(ctx))
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	options, err := redis.ParseURL(os.Getenv("SB_REDIS_URL"))
	require(t, err)
	options.DB = 13
	cache := redis.NewClient(options)
	defer cache.Close()
	password := store.Token()
	tenant := store.RandomID("it_analysis_")
	foreign := store.RandomID("it_analysis_b_")
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, owner, id, "智能分析验收", id, password, "admin"))
		defer func() {
			clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require(t, owner.TenantTx(clean, id, func(tx pgx.Tx) error {
				if _, err := tx.Exec(clean, `DELETE FROM starbeacon_jobs.river_job WHERE args->>'tenant_id'=$1`, id); err != nil {
					return err
				}
				for _, table := range []string{"notification_deliveries", "notification_batches", "notification_channel_versions", "notification_channels", "analysis_attachments", "analysis_jobs", "analysis_threads", "model_task_routes", "model_capability_checks", "model_provider_versions", "model_providers", "operation_audits", "login_audits", "retention_policies"} {
					if _, err := tx.Exec(clean, "DELETE FROM "+table+" WHERE tenant_id=$1", id); err != nil {
						return err
					}
				}
				for _, query := range []string{"DELETE FROM sessions WHERE user_id IN(SELECT id FROM users WHERE tenant_id=$1)", "DELETE FROM users WHERE tenant_id=$1", "DELETE FROM tenants WHERE id=$1"} {
					if _, err := tx.Exec(clean, query, id); err != nil {
						return err
					}
				}
				return nil
			}))
		}()
	}
	require(t, admin.Bootstrap(ctx, owner, tenant, "智能分析验收", tenant+"_other", password, "admin"))
	require(t, admin.Bootstrap(ctx, owner, tenant, "智能分析验收", tenant+"_viewer", password, "viewer"))
	window := analytics.Window{Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC().Truncate(time.Minute)}
	index := sharedEventIndex(t, "alerts", window.Start.Format("2006-01-02"))
	require(t, es.EnsurePolicy(ctx))
	require(t, es.EnsureIndex(ctx, index, window.Start.Format("2006-01-02")))
	// 共享索引同时承载其他租户，只回收本租户文档；事件标识即文档 _id，按用例生成。
	defer deleteTenantEvents(t, es, tenant)
	item := model.Alert{SchemaVersion: "alert.v1", EventID: store.RandomID("owned_event_"), TenantID: tenant, SensorID: "probe_owned", Timestamp: window.Start.Add(time.Minute), ObservedAt: window.Start.Add(time.Minute), ReceivedAt: window.Start.Add(time.Minute), RawSHA256: control.Digest([]byte("owned")), Severity: "high"}
	item.Event.Kind = "alert"
	item.Event.Dataset = "suricata.alert"
	item.Rule.ID = "1000001"
	item.Network.Protocol = "http"
	for _, err := range es.Bulk(ctx, index, []model.Alert{item}) {
		require(t, err)
	}
	response, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	require(t, response.Body.Close())
	vault, err := secrets.New(store.Token())
	require(t, err)
	var calls atomic.Int32
	var requests atomic.Value
	started := make(chan struct{}, 1)
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var payload struct {
			Input  json.RawMessage `json:"input"`
			Model  string          `json:"model"`
			Store  bool            `json:"store"`
			Stream bool            `json:"stream"`
			Max    int64           `json:"max_output_tokens"`
		}
		if r.URL.Path != "/v1/responses" || r.Header.Get("Authorization") != "Bearer owned-analysis-key" || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload) != nil || payload.Store || payload.Model != "owned-model" {
			w.WriteHeader(400)
			return
		}
		received := string(payload.Input)
		if single := ""; json.Unmarshal(payload.Input, &single) == nil {
			received = single
		}
		requests.Store(received)
		if strings.Contains(received, "接口结果未知") {
			w.WriteHeader(503)
			return
		}
		if strings.Contains(received, "请求取消") {
			select {
			case started <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return
		}
		text := `{"summary":"检测事件需要人工核实。","observations":[{"text":"规则命中不证明攻击成功。","sources":["alerts.total"]}],"recommendations":[{"text":"核对监测范围与原始证据。","sources":["window"]}]}`
		if payload.Stream {
			text = "共有告警 1 条 [[alerts.total]]，443 端口需要核实。"
			if strings.Contains(received, "无效引用") {
				text += "来源不明 [[foreign.source]]。"
			}
		} else if strings.Contains(received, "值班编排草稿") {
			var prompt map[string]string
			if json.Unmarshal([]byte(received), &prompt) != nil || len(prompt) != 1 || prompt["description"] != "值班编排草稿" {
				w.WriteHeader(400)
				return
			}
			text = `{"summary":"告警进入后通知值班人","steps":[{"kind":"trigger","description":"等待已记录的告警"},{"kind":"notify","description":"通知值班人"}]}`
		}
		reply, _ := json.Marshal(map[string]any{"id": "response_owned", "object": "response", "status": "completed", "model": "owned-model", "output": []any{map[string]any{"type": "message", "role": "assistant", "id": "message_owned", "status": "completed", "content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}}, "usage": map[string]int{"input_tokens": 30, "output_tokens": 40, "total_tokens": 70}})
		if payload.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			delta, _ := json.Marshal(map[string]string{"type": "response.output_text.delta", "delta": text})
			_, _ = io.WriteString(w, "data: "+string(delta)+"\n\n")
			w.(http.Flusher).Flush()
			if strings.Contains(received, "中途停止") {
				started <- struct{}{}
				<-r.Context().Done()
				return
			}
			_, _ = io.WriteString(w, `data: {"type":"response.completed","response":`+string(reply)+"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	}))
	defer provider.Close()
	networks, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(provider.Certificate())
	policy := outbound.Policy{PrivateNetworks: networks, Roots: roots}
	queue, err := jobs.NewAnalysis(db, vault, policy, nil, nil)
	require(t, err)
	auth := httpapi.NewAuth(db, cache, "", "it_analysis", false)
	const reportFixture = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
	pdfService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, _, err := r.FormFile("files")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		document, err := io.ReadAll(io.LimitReader(file, 1024*1024))
		if err != nil || !strings.Contains(string(document), "统计来源") || !strings.Contains(string(document), "alerts.total") {
			t.Error("报告渲染请求丢失冻结统计来源")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = io.WriteString(w, reportFixture)
	}))
	defer pdfService.Close()
	renderer, err := assistant.NewReportRenderer(pdfService.URL)
	require(t, err)
	api := &platform.API{DB: db, ES: es, Redis: cache, Auth: auth, Vault: vault, Outbound: policy, Jobs: queue, ReportRenderer: renderer}
	server := httptest.NewServer(httpapi.Middleware(api.Handler(), clientip.Policy{}))
	defer server.Close()
	auth.Origin = server.URL
	login := func(name string) (*liveHTTP, model.Principal) {
		jar, err := cookiejar.New(nil)
		require(t, err)
		client := &liveHTTP{t: t, ctx: ctx, client: &http.Client{Jar: jar, Timeout: 15 * time.Second}, origin: server.URL, prefix: "/api/v1"}
		client.login(name, password)
		var user model.Principal
		client.request("GET", "/auth/me", "", nil, &user, 200)
		return client, user
	}
	a, user := login(tenant)
	b, _ := login(foreign)
	other, _ := login(tenant + "_other")
	viewer, _ := login(tenant + "_viewer")
	config := llm.Config{Name: "协议验收提供方", Kind: "openai_responses", BaseURL: provider.URL + "/v1", Model: "owned-model", APIKey: "owned-analysis-key", Enabled: true, MaxOutputTokens: 512, TimeoutSeconds: 5, DailyRequests: 5}
	var saved llm.Provider
	a.request("POST", "/models/providers", "", store.ModelChange{ID: "provider_owned", Config: config, ReplaceKey: true}, &saved, 200)
	input := assistant.Request{Kind: "chat", ProviderID: saved.ID, ProviderRevision: 1, Window: window, Question: "有哪些统计需要调查？", AllowContext: true}
	var cancelled assistant.Job
	a.request("POST", "/analysis/jobs", "cancel_before_run", input, &cancelled, 202)
	a.request("POST", "/analysis/jobs/"+cancelled.ID+"/cancel", "", struct{}{}, &cancelled, 200)
	if cancelled.State != "cancelled" || calls.Load() != 0 {
		t.Fatal("未执行取消发生了模型调用", cancelled, calls.Load())
	}
	eventsPath := "/analysis/jobs/" + cancelled.ID + "/events"
	eventResponse, err := a.client.Get(server.URL + "/api/v1" + eventsPath)
	require(t, err)
	stream, err := io.ReadAll(io.LimitReader(eventResponse.Body, 4096))
	require(t, err)
	require(t, eventResponse.Body.Close())
	if eventResponse.StatusCode != 200 || !strings.HasPrefix(eventResponse.Header.Get("Content-Type"), "text/event-stream") ||
		!strings.Contains(string(stream), "event: job\ndata: ") || !strings.Contains(string(stream), `"state":"cancelled"`) || !strings.Contains(string(stream), cancelled.ID) {
		t.Fatal("SSE 未返回同一作业的持久终态", eventResponse.StatusCode, string(stream))
	}
	b.request("GET", eventsPath, "", nil, nil, 404)
	other.request("GET", eventsPath, "", nil, nil, 404)
	viewer.request("GET", eventsPath, "", nil, nil, 403)
	var preleased assistant.Job
	a.request("POST", "/analysis/jobs", "lease_lost_owned", input, &preleased, 202)
	var riverID int64
	require(t, owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT river_job_id FROM analysis_jobs WHERE tenant_id=$1 AND id=$2`, tenant, preleased.ID).Scan(&riverID)
	}))
	lease, err := db.StartAnalysis(ctx, assistant.Args{TenantID: tenant, JobID: preleased.ID}, riverID, vault)
	require(t, err)
	if !lease.Execute {
		t.Fatal("未取得执行资格")
	}
	require(t, owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE analysis_jobs SET deadline=now()-interval '1 second' WHERE tenant_id=$1 AND id=$2`, tenant, preleased.ID)
		return err
	}))
	a.request("GET", "/analysis/jobs/"+preleased.ID, "", nil, &preleased, 200)
	if preleased.State != "uncertain" || preleased.Result.DurationMS != nil || preleased.Result.Usage != nil {
		t.Fatal("失联请求被伪造为明确结果", preleased)
	}
	if err := db.FinishAnalysis(ctx, tenant, lease, llm.Result{State: "succeeded", Code: "completed"}, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatal("迟到结果覆盖未知状态", err)
	}
	var unavailable assistant.Job
	a.request("POST", "/analysis/jobs", "credentials_unavailable_owned", input, &unavailable, 202)
	require(t, owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT river_job_id FROM analysis_jobs WHERE tenant_id=$1 AND id=$2`, tenant, unavailable.ID).Scan(&riverID)
	}))
	wrongVault, err := secrets.New(strings.Repeat("9", 64))
	require(t, err)
	lease, err = db.StartAnalysis(ctx, assistant.Args{TenantID: tenant, JobID: unavailable.ID}, riverID, wrongVault)
	require(t, err)
	a.request("GET", "/analysis/jobs/"+unavailable.ID, "", nil, &unavailable, 200)
	if lease.Execute || unavailable.State != "failed" || unavailable.Result.Code != "provider_config_unavailable" || calls.Load() != 0 {
		t.Fatal("凭据不可用时未保存未调用模型的明确失败状态", unavailable)
	}
	// 换修订后再运行队列，旧配置作业必须在出站调用前终止。
	var stale assistant.Job
	a.request("POST", "/analysis/jobs", "revision_stale_owned", input, &stale, 202)
	config.DailyRequests = 30
	config.APIKey = ""
	a.request("POST", "/models/providers", "", store.ModelChange{ID: saved.ID, ExpectedRevision: 1, Config: config}, &saved, 200)
	input.ProviderRevision = 2
	work, workStop := context.WithCancel(context.WithoutCancel(ctx))
	defer workStop()
	require(t, queue.Start(work))
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require(t, queue.StopAndCancel(clean))
	}()
	wait := func(id string) assistant.Job {
		for {
			var job assistant.Job
			a.request("GET", "/analysis/jobs/"+id, "", nil, &job, 200)
			if job.State != "queued" && job.State != "running" {
				return job
			}
			select {
			case <-ctx.Done():
				t.Fatal("作业未进入终态")
			case <-time.After(40 * time.Millisecond):
			}
		}
	}
	stale = wait(stale.ID)
	if stale.Result.Code != "provider_revision_changed" || calls.Load() != 0 {
		t.Fatal("旧配置作业调用了提供方", stale, calls.Load())
	}
	var job assistant.Job
	a.request("POST", "/analysis/jobs", "first_chat_owned", input, &job, 202)
	job = wait(job.ID)
	if job.State != "succeeded" || job.Answer == nil || !strings.Contains(job.Answer.Text, "[[alerts.total]]") || job.Evidence.Chat == nil || job.Evidence.Segments[0].Events.Total != "1" || job.Request.ThreadID == "" || job.Result.Usage.TotalTokens != 70 || job.ExpiresAt.Sub(job.CreatedAt) < 179*24*time.Hour {
		t.Fatal("对话生成或统计、留存错误", job)
	}
	var duplicate assistant.Job
	a.request("POST", "/analysis/jobs", "first_chat_owned", input, &duplicate, 200)
	if duplicate.ID != job.ID || duplicate.Evidence.SHA256 != job.Evidence.SHA256 || calls.Load() != 1 {
		t.Fatal("幂等重试重复生成", duplicate, calls.Load())
	}
	changed := input
	changed.Question = "改变问题"
	a.request("POST", "/analysis/jobs", "first_chat_owned", changed, nil, 409)
	for _, client := range []*liveHTTP{b, other} {
		client.request("GET", "/analysis/jobs/"+job.ID, "", nil, nil, 404)
		client.request("GET", "/analysis/threads/"+job.Request.ThreadID, "", nil, nil, 404)
		client.request("POST", "/analysis/jobs/"+job.ID+"/cancel", "", struct{}{}, nil, 404)
	}
	viewer.request("GET", "/analysis/jobs/"+job.ID, "", nil, nil, 403)
	var conversation store.AnalysisConversation
	a.request("GET", "/analysis/threads/"+job.Request.ThreadID, "", nil, &conversation, 200)
	if len(conversation.Jobs) != 1 || conversation.Jobs[0].ID != job.ID {
		t.Fatal("对话记录未保存", conversation)
	}
	var threads store.AnalysisThreadsPage
	a.request("GET", "/analysis/threads", "", nil, &threads, 200)
	if len(threads.Items) == 0 {
		t.Fatal("对话目录为空")
	}
	history, err := db.AnalysisHistory(ctx, user, job.Request.ThreadID)
	require(t, err)
	if len(history) != 1 || history[0].Summary != job.Answer.Text {
		t.Fatal("历史上下文不一致", history)
	}
	input.ThreadID, input.ParentID, input.Question = job.Request.ThreadID, job.ID, "请继续给出调查建议。"
	var second assistant.Job
	a.request("POST", "/analysis/jobs", "second_chat_owned", input, &second, 202)
	second = wait(second.ID)
	if second.State != "succeeded" || second.Evidence.Chat.Turns != 1 || !strings.Contains(requests.Load().(string), "有哪些统计需要调查？") {
		t.Fatal("追问没有带上前一轮", second.Evidence.Chat, second.Result)
	}
	a.request("POST", "/analysis/jobs", "stale_parent_owned", input, nil, 409)
	input.ThreadID, input.ParentID, input.Question = "", "", "无效引用"
	a.request("POST", "/analysis/jobs", "bad_citation_owned", input, &job, 202)
	job = wait(job.ID)
	if job.State != "succeeded" || job.Answer.Unverified != 1 || strings.Contains(job.Answer.Text, "foreign.source") {
		t.Fatal("伪造引用被接受", job)
	}
	input.Question = "接口结果未知"
	a.request("POST", "/analysis/jobs", "uncertain_owned", input, &job, 202)
	job = wait(job.ID)
	if job.State != "uncertain" || job.Answer != nil || job.Result.Usage != nil {
		t.Fatal("接口故障被伪造为成功", job)
	}
	input.Question = "请求取消"
	a.request("POST", "/analysis/jobs", "running_cancel_owned", input, &job, 202)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("提供方未收到调用")
	}
	a.request("POST", "/analysis/jobs/"+job.ID+"/cancel", "", struct{}{}, nil, 200)
	job = wait(job.ID)
	if !job.CancelRequested || job.State != "uncertain" {
		t.Fatal("已发请求取消被误报为未执行", job)
	}
	reportInput := assistant.Request{Kind: "daily", Period: time.Now().In(time.FixedZone("CST", 8*3600)).AddDate(0, 0, -1).Format("2006-01-02"), Timezone: "Asia/Shanghai"}
	var report assistant.Job
	a.request("POST", "/analysis/jobs", "stats_report_owned", reportInput, &report, 202)
	if report.Answer != nil || report.State != "succeeded" || report.Result.Code != "statistics_only" {
		t.Fatal("统计报告行为错误", report)
	}
	request, err := http.NewRequestWithContext(ctx, "GET", server.URL+"/api/v1/analysis/jobs/"+report.ID+"/report", nil)
	require(t, err)
	exported, err := a.client.Do(request)
	require(t, err)
	raw, err := io.ReadAll(exported.Body)
	require(t, err)
	require(t, exported.Body.Close())
	if exported.StatusCode != 200 || string(raw) != reportFixture || exported.Header.Get("Content-Type") != "application/pdf" ||
		!strings.Contains(exported.Header.Get("Content-Disposition"), "attachment") || !strings.Contains(exported.Header.Get("Content-Disposition"), ".pdf") {
		t.Fatal("统计报告未导出", exported.StatusCode)
	}
	b.request("GET", "/analysis/jobs/"+report.ID+"/report", "", nil, nil, 404)
	other.request("GET", "/analysis/jobs/"+report.ID+"/report", "", nil, nil, 404)
	a.request("POST", "/analysis/jobs", "stats_report_revision_owned", reportInput, &duplicate, 202)
	if duplicate.Revision != report.Revision+1 || duplicate.ID == report.ID {
		t.Fatal("报告修订覆盖旧记录", duplicate)
	}
	for i := range 9 {
		a.request("POST", "/analysis/jobs", fmt.Sprintf("stats_report_page_%02d", i), reportInput, nil, 202)
	}
	var page store.AnalysisPage
	a.request("GET", "/analysis/jobs?group=reports&limit=10", "", nil, &page, 200)
	if len(page.Items) != 10 || page.Next != page.Items[9].ID {
		t.Fatal("报告分页错误", page)
	}
	a.request("GET", "/analysis/jobs?group=reports&limit=10&before="+page.Next, "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].ID != report.ID || page.Next != "" {
		t.Fatal("报告分页重复或遗漏", page)
	}
	b.request("GET", "/analysis/jobs?group=reports", "", nil, &page, 200)
	if len(page.Items) != 0 {
		t.Fatal("跨租户读取报告", page)
	}
	var topic assistant.Job
	a.request("POST", "/analysis/jobs", "topic_report_owned", assistant.Request{Kind: "topic", Title: "夜间资产观测", Window: window}, &topic, 202)
	if topic.Request.Title != "夜间资产观测" || topic.State != "succeeded" || !topic.Evidence.Window.Start.Equal(window.Start) {
		t.Fatal("专题报告未冻结选择的统计范围", topic)
	}
	enabled := true
	for _, spec := range []struct{ id, stream string }{{"owned_report", "reports"}, {"owned_alerts", "alerts"}} {
		a.request("POST", "/notifications/channels", "", store.ChannelChange{ID: spec.id, Name: spec.id, Kind: "webhook", Enabled: &enabled,
			Streams: []string{spec.stream}, Severities: []string{"high"}, Connection: &notify.Config{Endpoint: provider.URL + "/fixture"}}, nil, 200)
	}
	publicationPath := "/analysis/jobs/" + topic.ID + "/publication"
	downloadingPath := "/analysis/jobs/" + topic.ID + "/report"
	var publication store.ReportPublication
	a.request("POST", publicationPath, "", store.ReportPublicationChange{Action: "publish"}, nil, 409)
	other.request("GET", downloadingPath, "", nil, nil, 404)
	a.request("POST", publicationPath, "", store.ReportPublicationChange{Action: "submit"}, &publication, 200)
	if publication.State != "pending" || publication.Revision != 1 {
		t.Fatal("报告没有进入待审批状态", publication)
	}
	other.request("GET", "/analysis/jobs?group=reports", "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].ID != topic.ID || page.Items[0].ReportOwner || page.Items[0].PublicationState != "pending" {
		t.Fatal("审批人未取得同租户待审批报告", page)
	}
	b.request("GET", downloadingPath, "", nil, nil, 404)
	viewer.request("GET", downloadingPath, "", nil, nil, 403)
	other.request("POST", publicationPath, "", store.ReportPublicationChange{Action: "approve"}, nil, 409)
	other.request("POST", publicationPath, "", store.ReportPublicationChange{Action: "return", ExpectedRevision: 1}, &publication, 200)
	if publication.State != "draft" || publication.Revision != 2 {
		t.Fatal("退回没有恢复报告草稿", publication)
	}
	other.request("GET", downloadingPath, "", nil, nil, 404)
	a.request("POST", publicationPath, "", store.ReportPublicationChange{Action: "submit", ExpectedRevision: 2}, &publication, 200)
	other.request("POST", publicationPath, "", store.ReportPublicationChange{Action: "approve", ExpectedRevision: 3}, &publication, 200)
	before, _, err := db.NotificationDeliveries(ctx, tenant, "", "", 10)
	require(t, err)
	if publication.State != "approved" || len(before) != 0 {
		t.Fatal("审批阶段已分发报告", publication, before)
	}
	publish := store.ReportPublicationChange{Action: "publish", ExpectedRevision: 4}
	other.request("POST", publicationPath, "", publish, &publication, 200)
	var retry store.ReportPublication
	other.request("POST", publicationPath, "", publish, &retry, 200)
	if publication.State != "published" || publication.PublishedAt == nil || retry.Revision != publication.Revision {
		t.Fatal("发布及幂等重试没有保留同一回执", publication, retry)
	}
	storedDeliveries, _, err := db.NotificationDeliveries(ctx, tenant, "", "", 10)
	require(t, err)
	if len(storedDeliveries) != 1 || storedDeliveries[0].ChannelID != "owned_report" || storedDeliveries[0].Stream != "reports" {
		t.Fatal("通知订阅未隔离或重复入队", storedDeliveries)
	}
	notificationLease, err := db.LeaseNotification(ctx, tenant, vault)
	require(t, err)
	if notificationLease.Message.Report == nil || !strings.HasSuffix(notificationLease.Message.Report.DownloadURL, "/reports/records?download="+topic.ID) {
		t.Fatal("报告发布通知没有按本次 PDF 生成下载链接", notificationLease.Message.Report)
	}
	resp, err := other.client.Get(server.URL + "/api/v1" + downloadingPath)
	require(t, err)
	require(t, resp.Body.Close())
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/pdf" {
		t.Fatal("同租户审批人无法下载已发布报告", resp.StatusCode)
	}
	for _, query := range []string{"?limit=invalid", "?limit=0", "?limit=51", "?group=invalid", "?before=bad/id"} {
		a.request("GET", "/analysis/jobs"+query, "", nil, nil, 400)
	}
	verifyChatAttachments(t, a, other, viewer, saved, config, input, wait, started, &requests)
	bad := input
	bad.AllowContext = false
	a.request("POST", "/analysis/jobs", "no_context_owned", bad, nil, 400)
	draft := input
	draft.Purpose, draft.Question = assistant.PlaybookDraft, "值班编排草稿"
	var generated assistant.Job
	a.request("POST", "/analysis/jobs", "private_playbook_draft", draft, &generated, 202)
	generated = wait(generated.ID)
	if generated.Template != assistant.PlaybookDraftTemplate || generated.Answer == nil ||
		len(generated.Answer.Steps) != 2 || len(generated.Evidence.Segments) != 0 {
		t.Fatal("编排结果或模型材料边界不正确", generated)
	}
	other.request("GET", "/analysis/jobs/"+generated.ID, "", nil, nil, 404)
	viewer.request("POST", "/analysis/jobs", "viewer_playbook_draft", draft, nil, 403)
	history, err = db.AnalysisHistory(ctx, user, generated.Request.ThreadID)
	require(t, err)
	if len(history) != 0 {
		t.Fatal("私有草稿进入通用统计对话上下文")
	}
	wrongThread := input
	wrongThread.ThreadID, wrongThread.ParentID, wrongThread.Question = generated.Request.ThreadID, generated.ID, "继续"
	a.request("POST", "/analysis/jobs", "unsafe_playbook_continue", wrongThread, nil, 409)
	// 最后降低额度，业务调用和连接验证必须同时受已有提交量约束。
	config.DailyRequests = 1
	a.request("POST", "/models/providers", "", store.ModelChange{ID: saved.ID, ExpectedRevision: 2, Config: config}, &saved, 200)
	input.ProviderRevision = 3
	input.Question = "额度检查"
	a.request("POST", "/analysis/jobs", "budget_owned", input, nil, 429)
	a.request("POST", "/models/providers/"+saved.ID+"/test", "budget_test_owned", map[string]int{"expected_revision": 3}, nil, 429)
	var denied bool
	require(t, db.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,'starbeacon_jobs.river_migration','INSERT') OR has_schema_privilege(current_user,'starbeacon_jobs','CREATE')`).Scan(&denied)
	}))
	if denied {
		t.Fatal("运行角色持有队列迁移权限")
	}
}
