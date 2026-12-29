// Package jobs 使用 River 社区核心库调度持久业务作业；队列参数不携带证据或凭据。
package jobs

import (
	"context"
	"errors"
	"runtime"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/plugingen"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

type AnalysisWorker struct {
	river.WorkerDefaults[assistant.Args]
	DB     *store.Postgres
	Vault  *secrets.Vault
	Client llm.Client
}

func (w *AnalysisWorker) Work(ctx context.Context, job *river.Job[assistant.Args]) error {
	lease, err := w.DB.StartAnalysis(ctx, job.Args, job.ID, w.Vault)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, store.ErrConflict) {
		return river.JobCancel(errors.New("分析作业不存在或执行资格已变化"))
	}
	if err != nil {
		return errors.New("分析作业读取失败")
	}
	if !lease.Execute {
		return nil
	}
	if lease.Job.Template == assistant.ChatTemplate {
		return w.chat(ctx, job.Args.TenantID, lease)
	}
	name, schema := lease.Job.Request.Schema()
	result := w.Client.GenerateJSON(ctx, lease.Config, lease.Job.Request.Instructions(), lease.Prompt, lease.Config.MaxOutputTokens, name, schema)
	var answer *assistant.Answer
	if result.State == "succeeded" {
		var value assistant.Answer
		var err error
		if lease.Job.Request.Purpose == assistant.PlaybookDraft {
			value, err = assistant.DecodePlaybookDraft(result.Text)
		} else {
			value, err = assistant.DecodeAnswer(result.Text, lease.Job.Evidence)
		}
		if err != nil {
			result.State, result.Code = "failed", "invalid_analysis_output"
		} else {
			answer = &value
		}
	} else if result.Code == "request_cancelled" {
		result.State = "cancelled"
	}
	return w.finish(ctx, job.Args.TenantID, lease, result, answer)
}

// Timeout 覆盖队列默认期限，长回答由模型配置的超时控制。
func (w *AnalysisWorker) Timeout(*river.Job[assistant.Args]) time.Duration { return modelJobTimeout }

const modelJobTimeout = llm.MaxTimeout + 30*time.Second

// 取消已发送的请求无法证明供应商没有执行；仍保留未知状态与实际用量。
func (w *AnalysisWorker) finish(ctx context.Context, tenant string, lease store.AnalysisLease, result llm.Result, answer *assistant.Answer) error {
	save, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	if err := w.DB.FinishAnalysis(save, tenant, lease, result, answer); err != nil {
		return errors.New("分析作业结果保存失败，不自动重复模型调用")
	}
	return nil
}

// partialInterval 控制写入已生成文本的频率，兼顾显示流畅与数据库写入量。
const partialInterval = 300 * time.Millisecond

func (w *AnalysisWorker) chat(ctx context.Context, tenant string, lease store.AnalysisLease) error {
	request := lease.Job.Request
	frozen, err := assistant.ParseChat(lease.Prompt)
	var messages []llm.Message
	if err == nil {
		messages, err = w.DB.AnalysisImages(ctx, tenant, lease.Job.ID, frozen)
	}
	if err != nil {
		return w.finish(ctx, tenant, lease, llm.Result{State: "failed", Code: "analysis_input_invalid"}, nil)
	}
	var saved time.Time
	result := w.Client.Converse(ctx, lease.Config, llm.Conversation{Instructions: request.Instructions(), Messages: messages,
		MaxTokens: lease.Config.MaxOutputTokens, WebSearch: request.WebSearch, OnText: func(text string) {
			if time.Since(saved) < partialInterval {
				return
			}
			saved = time.Now()
			// 中间内容只用于显示，写入失败不影响最终结果。
			_ = w.DB.SaveAnalysisPartial(ctx, tenant, lease, text)
		}})
	var answer *assistant.Answer
	if result.Text != "" {
		value, err := assistant.DecodeChat(result.Text, result.Links, lease.Job.Evidence, assistant.Material(frozen))
		if err == nil {
			answer = &value
		} else if result.State == "succeeded" {
			result.State, result.Code = "failed", "empty_response"
		}
	}
	if result.Code == "request_cancelled" {
		result.State = "cancelled"
	}
	return w.finish(ctx, tenant, lease, result, answer)
}

func NewAnalysis(db *store.Postgres, vault *secrets.Vault, policy outbound.Policy, source TriageSource, packets *PacketAnalysisWorker, reports ...ReportEvidence) (*river.Client[pgx.Tx], error) {
	workers := river.NewWorkers()
	river.AddWorker(workers, &AnalysisWorker{DB: db, Vault: vault, Client: llm.Client{Policy: policy}})
	var evidence ReportEvidence
	if len(reports) > 0 {
		evidence = reports[0]
	}
	river.AddWorker(workers, &ReportPlanWorker{DB: db, Vault: vault, Evidence: evidence})
	river.AddWorker(workers, &RuleGenerationWorker{DB: db, Vault: vault, Client: llm.Client{Policy: policy}})
	river.AddWorker(workers, &PluginGenerationWorker{DB: db, Vault: vault, Client: llm.Client{Policy: policy}})
	river.AddWorker(workers, &AlertTriageWorker{DB: db, Vault: vault, Client: llm.Client{Policy: policy}, Source: source})
	intelSource, _ := source.(IntelligenceSource)
	river.AddWorker(workers, &IntelligenceWorker{DB: db, Source: intelSource})
	// 自动研判影响自动处置时延，模型调用以等待为主，同时执行多条。费用与次数由策略和模型预算限制。
	queues := map[string]river.QueueConfig{
		"assistant": {MaxWorkers: 3}, "reports": {MaxWorkers: 1}, "report_plans": {MaxWorkers: 1},
		"rule_generation": {MaxWorkers: 1}, "alert_triage": {MaxWorkers: 4}, plugingen.Queue: {MaxWorkers: 1},
		intelligence.Queue: {MaxWorkers: 1},
	}
	if packets == nil {
		packets = &PacketAnalysisWorker{DB: db}
	}
	river.AddWorker(workers, packets)
	if packets.Parser != nil {
		// 每个解析器最多占用一个处理器核心和 4 GiB 内存，按处理器数量保留余量。
		queues[packetanalysis.Queue] = river.QueueConfig{MaxWorkers: min(4, max(1, runtime.GOMAXPROCS(0)/8))}
	}
	return river.NewClient(riverpgxv5.New(db.Pool), &river.Config{
		Schema: assistant.QueueSchema, Workers: workers, Queues: queues,
		MaxAttempts: 1, JobTimeout: 140 * time.Second, RescueStuckJobsAfter: 3 * time.Minute, SoftStopTimeout: 5 * time.Second,
		// 运行账号不持有 REINDEX 权限；索引维护由受控运维命令承担。
		ReindexerIndexNames:         []string{},
		CompletedJobRetentionPeriod: 180 * 24 * time.Hour, CancelledJobRetentionPeriod: 180 * 24 * time.Hour, DiscardedJobRetentionPeriod: 180 * 24 * time.Hour,
	})
}
