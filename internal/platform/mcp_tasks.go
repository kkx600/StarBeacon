package platform

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/kkx600/StarBeacon/internal/mcpserver"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/triage"
)

// MCPSubmitTask 以登记服务身份的管理员提交任务。登记时指定的模型和每日次数即费用授权。
func (a *API) MCPSubmitTask(ctx context.Context, i mcpaccess.Identity, input mcpserver.TaskRequest) (mcpserver.Task, error) {
	var none mcpserver.Task
	if a.DB == nil || i.Owner.Role != "admin" {
		return none, mcpaccess.Problem("登记服务身份的账号不再是管理员，不能提交任务")
	}
	provider, err := a.DB.ModelProvider(ctx, i.Owner.TenantID, i.Binding.ProviderID)
	if err != nil || !provider.Enabled {
		return none, mcpaccess.Problem("服务身份指定的模型不存在或已停用，请管理员重新选择")
	}
	submit, digest, err := a.taskSubmission(ctx, i.Owner, input, provider.ID, provider.Revision)
	if err != nil {
		return none, taskProblem(err)
	}
	task, err := a.DB.ReserveMCPTask(ctx, i, input.Kind, input.Key, digest)
	if err != nil {
		return none, taskProblem(err)
	}
	if task.Object == "" {
		// 请求键由任务编号派生，提交后中断的重试得到同一个作业。
		task.Object, err = submit("mcp_" + store.Hash(task.ID)[:40])
		if err != nil {
			task.Object = ""
		}
		save, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if err := errors.Join(err, a.DB.SettleMCPTask(save, i.Owner.TenantID, task.ID, task.Object)); err != nil {
			return none, taskProblem(err)
		}
	}
	return a.taskView(ctx, i.Owner, task)
}

// taskSubmission 核对输入，返回提交方法和输入摘要。模型修订不计入摘要，重试时模型已更新不算输入变化。
func (a *API) taskSubmission(ctx context.Context, owner model.Principal, input mcpserver.TaskRequest, provider string, revision int64) (func(string) (string, error), string, error) {
	request := model.RequestMetadataFrom(ctx).RequestID
	switch {
	case input.Triage != nil:
		in := triage.Request{EventID: input.Triage.EventID, RawSHA256: input.Triage.RawSHA256, ProviderID: provider, ProviderRevision: revision, Note: input.Triage.Note, AllowContext: true, ObservationOnly: true}
		return func(key string) (string, error) {
			job, _, err := a.submitTriage(ctx, owner, in, key, request)
			return job.ID, err
		}, decision.Digest(input.Triage), in.Validate()
	case input.Rule != nil:
		in := rulegen.Request{Description: input.Rule.Description, Source: "natural_language", ProviderID: provider, ProviderRevision: revision, CandidateCount: max(1, input.Rule.Candidates), AllowContext: true}
		return func(key string) (string, error) {
			job, _, err := a.submitRuleGeneration(ctx, owner, in, key, request)
			return job.ID, err
		}, decision.Digest(input.Rule), in.Validate()
	case input.Report != nil:
		in, err := assistant.Request{Kind: input.Report.Period, Period: input.Report.Date, Timezone: input.Report.Timezone, ProviderID: provider, ProviderRevision: revision, AllowContext: true}.Normalize(time.Now())
		if err == nil && in.Kind == "topic" {
			err = assistant.ErrInput
		}
		return func(key string) (string, error) {
			job, _, err := a.submitAnalysis(ctx, owner, in, key, request)
			return job.ID, err
		}, decision.Digest(input.Report), err
	}
	return nil, "", assistant.ErrInput
}

func (a *API) MCPTask(ctx context.Context, i mcpaccess.Identity, id string) (mcpserver.Task, error) {
	task, err := a.DB.MCPTask(ctx, i, id)
	if err != nil {
		return mcpserver.Task{}, taskProblem(err)
	}
	return a.taskView(ctx, i.Owner, task)
}

func (a *API) MCPCancelTask(ctx context.Context, i mcpaccess.Identity, id string) (mcpserver.Task, error) {
	task, err := a.DB.MCPTask(ctx, i, id)
	if err != nil {
		return mcpserver.Task{}, taskProblem(err)
	}
	request := model.RequestMetadataFrom(ctx).RequestID
	switch task.Kind {
	case "triage":
		_, err = a.DB.CancelAlertTriage(ctx, i.Owner, task.Object, a.Jobs, request)
	case "rule":
		_, err = a.DB.CancelRuleGeneration(ctx, i.Owner, task.Object, a.Jobs, request)
	default:
		_, err = a.DB.CancelAnalysis(ctx, i.Owner, task.Object, a.Jobs, request)
	}
	if err != nil {
		return mcpserver.Task{}, taskProblem(err)
	}
	return a.taskView(ctx, i.Owner, task)
}

func (a *API) taskView(ctx context.Context, owner model.Principal, task store.MCPTask) (mcpserver.Task, error) {
	out := mcpserver.Task{ID: task.ID, Kind: task.Kind}
	switch task.Kind {
	case "triage":
		job, err := a.DB.AlertTriage(ctx, owner, task.Object)
		if err != nil {
			return out, taskProblem(err)
		}
		out.State, out.Code, out.CreatedAt, out.FinishedAt, out.Usage, out.Cost = job.State, job.Result.Code, job.CreatedAt, job.FinishedAt, job.Result.Usage, job.Result.Cost
		if job.Answer != nil {
			out.Result = struct {
				EventID     string              `json:"event_id"`
				Answer      *triage.Answer      `json:"answer"`
				Calibration *triage.Calibration `json:"calibration"`
			}{job.Request.EventID, job.Answer, job.Calibration}
		}
	case "rule":
		job, err := a.DB.RuleGeneration(ctx, owner, task.Object)
		if err != nil {
			return out, taskProblem(err)
		}
		out.State, out.Code, out.CreatedAt, out.FinishedAt, out.Usage, out.Cost = job.State, job.Result.Code, job.CreatedAt, job.FinishedAt, job.Result.Usage, job.Result.Cost
		if len(job.Candidates) > 0 {
			out.Result = struct {
				Candidates []rulegen.Candidate `json:"candidates"`
			}{job.Candidates}
		}
	default:
		job, err := a.DB.AnalysisJob(ctx, owner, task.Object)
		if err != nil {
			return out, taskProblem(err)
		}
		out.State, out.Code, out.CreatedAt, out.FinishedAt, out.Usage, out.Cost = job.State, job.Result.Code, job.CreatedAt, job.FinishedAt, job.Result.Usage, job.Result.Cost
		if job.Answer != nil {
			out.Result = struct {
				ReportID string            `json:"report_id"`
				Window   any               `json:"window"`
				Facts    []assistant.Fact  `json:"facts"`
				Answer   *assistant.Answer `json:"answer"`
			}{job.ID, job.Request.Window, job.Evidence.Facts(), job.Answer}
		}
	}
	return out, nil
}

func taskProblem(err error) error {
	var known mcpaccess.Problem
	var reason problem
	switch {
	case errors.As(err, &known):
		return known
	case errors.As(err, &reason):
		return mcpaccess.Problem(reason.message)
	case errors.Is(err, triage.ErrInput), errors.Is(err, rulegen.ErrInput), errors.Is(err, assistant.ErrInput):
		return mcpaccess.Problem("任务参数无效，请核对编号、摘要、说明长度和报告周期，报告周期必须已经结束")
	case errors.Is(err, store.ErrAlertIdentity), errors.Is(err, pgx.ErrNoRows):
		return mcpaccess.Problem("告警或任务不存在、已过期，或摘要与当前记录不一致")
	case errors.Is(err, store.ErrConflict):
		return mcpaccess.Problem("相同的 idempotency_key 已用于其他输入，或模型配置刚刚变化，请核对后重试")
	case errors.Is(err, store.ErrModelQuota):
		return mcpaccess.Problem("模型的请求额度或并发名额不足，请稍后重试")
	}
	return err
}
