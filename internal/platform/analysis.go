package platform

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerAnalysis(m *http.ServeMux) {
	a.registerReportPlans(m)
	a.registerChat(m)
	m.HandleFunc("POST /api/v1/analysis/jobs", a.Auth.Require(true, a.createAnalysis))
	m.HandleFunc("GET /api/v1/analysis/jobs", a.Auth.RequireCapability(model.ReportReadAccess, a.analysisJobs))
	m.HandleFunc("GET /api/v1/analysis/jobs/{id}", a.Auth.RequireCapability(model.ReportReadAccess, a.analysisJob))
	m.HandleFunc("GET /api/v1/analysis/jobs/{id}/events", a.Auth.Require(true, a.analysisJobEvents))
	m.HandleFunc("POST /api/v1/analysis/jobs/{id}/cancel", a.Auth.Require(true, a.cancelAnalysis))
	m.HandleFunc("POST /api/v1/analysis/jobs/{id}/actions/{ordinal}", a.Auth.Require(true, a.executeAnalysisAction))
	m.HandleFunc("GET /api/v1/analysis/jobs/{id}/report", a.Auth.RequireCapability(model.ReportReadAccess, a.exportAnalysisReport))
	m.HandleFunc("POST /api/v1/analysis/jobs/{id}/publication", a.Auth.Require(true, a.changeReportPublication))
	m.HandleFunc("GET /api/v1/analysis/threads", a.Auth.Require(true, a.analysisThreads))
	m.HandleFunc("GET /api/v1/analysis/threads/{id}", a.Auth.Require(true, a.analysisConversation))
}
func analysisFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case writeProblem(w, r, err):
	case errors.Is(err, assistant.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_analysis", "分析输入无效，请核对模型、范围、周期、时区与本次数据使用许可")
	case errors.Is(err, assistant.ErrContext):
		httpapi.Fail(w, r, 400, "context_exceeded", "问题和附件超出了所选模型的上下文大小，请减少附件、缩短问题或换用上下文更大的模型")
	case errors.Is(err, assistant.ErrVision), errors.Is(err, assistant.ErrSearch):
		httpapi.Fail(w, r, 400, "model_capability_missing", err.Error()+"，请更换模型或在模型配置中开启")
	case errors.Is(err, store.ErrAttachmentMissing), errors.Is(err, store.ErrAttachmentQuota):
		httpapi.Fail(w, r, 409, "attachment_unavailable", err.Error())
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "分析作业或对话不存在、已过期或不可访问")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "analysis_conflict", "输入、模型修订或对话已变化，请刷新后核对；相同请求键不能改变输入")
	default:
		modelFailure(w, r, err)
	}
}
func (a *API) createAnalysis(w http.ResponseWriter, r *http.Request) {
	var input assistant.Request
	if httpapi.Decode(w, r, &input) != nil {
		analysisFailure(w, r, assistant.ErrInput)
		return
	}
	input, err := input.Normalize(time.Now())
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	job, existing, err := a.submitAnalysis(r.Context(), httpapi.Principal(r), input, r.Header.Get("Idempotency-Key"), httpapi.RequestID(r))
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	status := 202
	if existing {
		status = 200
	}
	httpapi.JSON(w, status, job)
}

// submitAnalysis 冻结统计并提交对话或报告。input 须已核对，第二个返回值表示同一请求键已经提交过。
func (a *API) submitAnalysis(ctx context.Context, user model.Principal, input assistant.Request, key, requestID string) (assistant.Job, bool, error) {
	var job assistant.Job
	if a.DB == nil {
		return job, false, problem{status: 503, code: "analysis_unavailable", message: "分析数据服务异常，请稍后重试"}
	}
	prior, err := a.DB.ExistingAnalysis(ctx, user, key, store.AnalysisInputHash(input))
	if !errors.Is(err, pgx.ErrNoRows) {
		return prior, err == nil, err
	}
	if input.ProviderID != "" && (a.Jobs == nil || (a.JobsReady != nil && !a.JobsReady())) {
		return job, false, problem{status: 503, code: "analysis_unavailable", message: "模型分析执行服务异常，请稍后重试。仍可生成统计报告"}
	}
	if a.ES == nil && input.Purpose != assistant.PlaybookDraft {
		return job, false, problem{status: 503, code: "analysis_unavailable", message: "统计服务异常，模型调用未提交。请稍后重试"}
	}
	ctx, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	var evidence assistant.Evidence
	if input.Purpose == assistant.PlaybookDraft {
		evidence, err = assistant.DraftEvidence(input.Window)
	} else if input.Kind == "chat" {
		evidence, err = a.prepareAnalysisEvidence(ctx, user, input.Window, chatEvidence)
	} else {
		evidence, err = a.ReportEvidence(ctx, user, input.Window)
	}
	if errors.Is(err, errOverviewQuota) {
		return job, false, problem{status: 429, code: "overview_quota_exceeded", message: "统计请求过于频繁，分析尚未提交，请稍后重试", retryAfter: "60"}
	}
	if err != nil {
		return job, false, problem{status: 503, code: "analysis_unavailable", message: "统计未能完整返回，分析尚未提交"}
	}
	history, err := a.DB.AnalysisHistory(ctx, user, input.ThreadID)
	if err != nil {
		return job, false, err
	}
	prompt := ""
	if input.ProviderID != "" {
		if input.Template() == assistant.ChatTemplate {
			prompt, err = a.composeChat(ctx, user, input, &evidence, history)
		} else {
			prompt, err = assistant.Prompt(evidence, input, history)
		}
		if err != nil {
			return job, false, err
		}
	}
	job, err = a.DB.CreateAnalysis(ctx, user, input, key, evidence, prompt, a.Jobs, a.Vault, requestID)
	return job, false, err
}

// ReportEvidence 供手动和定时报告共用。月报跨分段时仍按整期去重资产、按期末冻结评分。
func (a *API) ReportEvidence(ctx context.Context, user model.Principal, window analytics.Window) (assistant.Evidence, error) {
	return a.prepareAnalysisEvidence(ctx, user, window, reportEvidence)
}

type evidencePurpose uint8

const (
	chatEvidence evidencePurpose = iota
	reportEvidence
	completedReportEvidence
)

func (a *API) prepareAnalysisEvidence(ctx context.Context, user model.Principal, window analytics.Window, purpose evidencePurpose) (assistant.Evidence, error) {
	var segments []analytics.Snapshot
	var sourceProgress []analytics.ReportSourceProgress
	for _, w := range assistant.Windows(window) {
		value, err := a.Overview(ctx, user, w)
		if err != nil {
			return assistant.Evidence{}, err
		}
		// 后台补算等待全期来源送齐，再读取和冻结各读者的报告快照。
		if purpose == completedReportEvidence && !value.AlertProgress.Complete() {
			return assistant.Evidence{}, nil
		}
		if value.AlertProgress != nil {
			progress := *value.AlertProgress
			if purpose != chatEvidence && len(progress.Pending) > 0 {
				sourceProgress = append(sourceProgress, analytics.ReportSourceProgress{Window: w, Pending: progress.Pending})
			}
			progress.Pending = nil
			value.AlertProgress = &progress
		}
		segments = append(segments, value)
	}
	e, err := assistant.Freeze(window, segments)
	if err != nil || purpose == chatEvidence {
		return e, err
	}
	var key ed25519.PublicKey
	if len(a.Signer) == ed25519.PrivateKeySize {
		key = a.Signer.Public().(ed25519.PublicKey)
	}
	e.ReportRisks, err = a.DB.FreezeReportRisks(ctx, a.ES, user, window, key)
	for i := range e.ReportRisks {
		if e.ReportRisks[i].Risk.Scope.Group == "" {
			e.ReportRisks[i].SourceProgress = sourceProgress
		}
	}
	return e, err
}

func (a *API) analysisJob(w http.ResponseWriter, r *http.Request) {
	actor := httpapi.Principal(r)
	var job assistant.Job
	var err error
	if actor.Role == "admin" {
		job, err = a.DB.AnalysisJob(r.Context(), actor, r.PathValue("id"))
	} else {
		job, err = a.DB.AnalysisJobForReport(r.Context(), actor, r.PathValue("id"))
	}
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, job)
}
func (a *API) analysisJobs(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	group := r.URL.Query().Get("group")
	if group == "" {
		group = "reports"
	}
	actor := httpapi.Principal(r)
	if actor.Role != "admin" && group != "reports" {
		httpapi.Fail(w, r, 403, "forbidden", "当前账号只能读取已发布的报告")
		return
	}
	page, err := a.DB.AnalysisJobs(r.Context(), actor, group, r.URL.Query().Get("before"), limit)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": page.Items, "next_cursor": page.Next, "model_execution_available": a.Vault != nil && a.Jobs != nil && (a.JobsReady == nil || a.JobsReady())})
}
func (a *API) cancelAnalysis(w http.ResponseWriter, r *http.Request) {
	var input struct{}
	if httpapi.Decode(w, r, &input) != nil {
		analysisFailure(w, r, assistant.ErrInput)
		return
	}
	job, err := a.DB.CancelAnalysis(r.Context(), httpapi.Principal(r), r.PathValue("id"), a.Jobs, httpapi.RequestID(r))
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, job)
}

func (a *API) analysisThreads(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	page, err := a.DB.AnalysisThreads(r.Context(), httpapi.Principal(r), r.URL.Query().Get("before"), limit)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, page)
}
func (a *API) analysisConversation(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	page, err := a.DB.AnalysisConversation(r.Context(), httpapi.Principal(r), r.PathValue("id"), r.URL.Query().Get("before"), limit)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, page)
}
func (a *API) exportAnalysisReport(w http.ResponseWriter, r *http.Request) {
	job, err := a.DB.ReportForDownload(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	html, err := assistant.ReportHTML(job)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	data, err := a.ReportRenderer.Render(r.Context(), html)
	if !a.auditRead(w, r, "report.download", job.ID, err) {
		return
	}
	if err != nil {
		httpapi.Fail(w, r, 503, "report_pdf_unavailable", "报告 PDF 生成服务暂不可用，请稍后重试")
		return
	}
	date := job.Request.Period
	if date == "" {
		date = job.Request.Window.Start.Format("2006-01-02")
	}
	name := fmt.Sprintf("starbeacon-%s-%s-%s.pdf", job.Request.Kind, date, job.ID)
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (a *API) changeReportPublication(w http.ResponseWriter, r *http.Request) {
	var change store.ReportPublicationChange
	if httpapi.Decode(w, r, &change) != nil {
		analysisFailure(w, r, assistant.ErrInput)
		return
	}
	id := r.PathValue("id")
	download := strings.TrimRight(a.Auth.Origin, "/") + "/reports/records?download=" + id
	result, err := a.DB.ChangeReportPublication(r.Context(), httpapi.Principal(r), id, change, a.Vault, httpapi.RequestID(r), download)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, result)
}
