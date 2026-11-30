package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/playbook"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func playbookTestStep(kind, id, next string) playbook.Step {
	return playbook.Step{Kind: kind, Name: id, Flow: &playbook.Flow{ID: id, Next: next, MaxAttempts: 3, TimeoutSeconds: 90}}
}

func playbookTestRun(now time.Time) (automaticPlaybookRun, playbook.Step) {
	step := playbookTestStep("plugin", "action", "verify")
	step.Flow.OnFailure = "record"
	deadline := now.Add(90 * time.Second)
	return automaticPlaybookRun{Run: playbook.Run{
		ID: "pbr_fixture", State: "running", CreatedAt: now,
		Definition: playbook.Definition{Automation: &playbook.Automation{Level: decision.Approval},
			Steps: []playbook.Step{step, playbookTestStep("verify", "verify", "end"), playbookTestStep("record", "record", "end"), playbookTestStep("end", "end", "")}},
		Automation: &playbook.Execution{State: "running", StepID: "action", Attempt: 1, Deadline: &deadline},
		Alert:      playbook.Alert{EventID: "event_fixture", Severity: "high"},
	}, actor: model.Principal{TenantID: "tenant_fixture", ID: "operator_fixture", Role: "admin"}}, step
}

func TestPlaybookDeviceFailurePolicyDoesNotRetryUncertainWork(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	result := playbook.Result{Kind: "plugin", StepID: "action", At: now, Attempt: 1}
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"保护对象", watchlist.ErrProtected, "protected"},
		{"预算用尽", responseapi.ErrQuota, "action_quota"},
		{"网关上限", gatewayblock.ErrLimit, "action_quota"},
		{"原数据缺失", pgx.ErrNoRows, "authorization_denied"},
		{"原修订变化", playbook.ErrSource, "authorization_denied"},
		{"作用范围变化", responseapi.ErrDeviceScope, "authorization_denied"},
		{"终端绑定变化", responseapi.ErrHostBinding, "authorization_denied"},
		{"网关授权尚未满足", gatewayblock.ErrIneligible, "authorization_denied"},
		{"事务连接中断", sql.ErrConnDone, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, step := playbookTestRun(now)
			next := now
			err := playbookActionFailure(&r, step, result, &next, tc.err)
			if tc.code == "" {
				if !errors.Is(err, tc.err) || len(r.Results) != 0 || r.Automation.StepID != "action" {
					t.Fatal("事务失败不能写入其他结果", err, r.Automation)
				}
				return
			}
			if err != nil || r.Automation.StepID != "record" || r.Automation.Code != tc.code ||
				len(r.Results) != 1 || r.Results[0].Outcome != tc.code || r.Automation.Attempt != 1 ||
				r.Automation.Deadline == nil || !r.Automation.Deadline.Equal(now.Add(90*time.Second)) {
				t.Fatal("确定性失败未沿失败出口推进", err, r.Automation, r.Results)
			}
		})
	}
	r, step := playbookTestRun(now)
	next := now
	if err := playbookActionFailure(&r, step, result, &next, responseapi.ErrUnavailable); err != nil ||
		r.Automation.Code != "retry_waiting" || r.Automation.Attempt != 2 || !next.Equal(now.Add(2*time.Second)) {
		t.Fatal("安全重试未持久记录退避和次数", err, r.Automation, next)
	}
	r.Automation.Attempt = 3
	retryPlaybookStep(&r, step, result, "device_unavailable", &next)
	if r.Automation.StepID != "record" || r.Results[1].Outcome != "device_unavailable" {
		t.Fatal("已用完重试仍未转入失败出口", r.Automation)
	}
	r, step = playbookTestRun(now)
	deadline := now.Add(time.Second)
	r.Automation.Deadline = &deadline
	retryPlaybookStep(&r, step, result, "device_unavailable", &next)
	if r.Automation.StepID != "record" {
		t.Fatal("即将超时的步骤仍排入重试", r.Automation)
	}
}

func TestPlaybookConditionalBranchesUseLastDurableModelResult(t *testing.T) {
	now := time.Now().UTC()
	r, _ := playbookTestRun(now)
	condition := playbookTestStep("condition", "choose", "record")
	condition.Flow.Condition, condition.Flow.Otherwise = "confirmed", "end"
	r.Results = []playbook.Result{{Kind: "triage", Outcome: "triage_failed"}, {Kind: "triage", Outcome: "triage_confirmed", Verdict: "confirmed"}}
	for _, key := range []string{"confirmed", "high_severity", "confidence_met"} {
		if !matchPlaybookCondition(r, key) {
			t.Fatal("条件未按当前持久结果匹配", key)
		}
	}
	if matchPlaybookCondition(r, "unknown") {
		t.Fatal("未登记的条件匹配")
	}
	next := now
	if _, err := runPlaybookStep(t.Context(), nil, &r, condition, nil, decision.AutomationSettings{}, now, &next); err != nil ||
		r.Automation.StepID != "record" || r.Results[len(r.Results)-1].Outcome != "condition_met" {
		t.Fatal("满足条件应进入记录", err, r.Automation)
	}
	r.Results = append(r.Results, playbook.Result{Kind: "triage", Outcome: "below_threshold", Verdict: "confirmed"})
	if matchPlaybookCondition(r, "confidence_met") {
		t.Fatal("低于门槛的结果仍通过")
	}
	if _, err := runPlaybookStep(t.Context(), nil, &r, condition, nil, decision.AutomationSettings{}, now, &next); err != nil ||
		r.Automation.StepID != "end" || r.Results[len(r.Results)-1].Outcome != "condition_unmet" {
		t.Fatal("未满足条件未进入结束出口", err, r.Automation)
	}
	invalid := playbookTestStep("other", "other", "end")
	if _, err := runPlaybookStep(t.Context(), nil, &r, invalid, nil, decision.AutomationSettings{}, now, &next); !errors.Is(err, playbook.ErrSource) {
		t.Fatal("未登记的步骤进入执行", err)
	}
}

func TestPlaybookCompensationKeepsOriginalStopAndResumeStates(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		effects []playbook.Effect
		branch  string
		end     string
		code    string
	}{
		{[]playbook.Effect{{State: "undone"}, {State: "not_applied"}}, "", "cancelled", "operator_cancelled"},
		{[]playbook.Effect{{State: "undone"}}, "record", "running", "operator_cancelled"},
		{[]playbook.Effect{{State: "undone"}, {State: "unknown"}}, "record", "unknown", "compensation_unknown"},
	} {
		r, _ := playbookTestRun(now)
		r.Automation.State, r.Automation.FinalState, r.Automation.ResumeAt, r.Automation.Code = "compensating", "cancelled", tc.branch, "operator_cancelled"
		r.Automation.Effects = tc.effects
		next := now
		if err := compensatePlaybook(t.Context(), nil, &r, nil, now, &next); err != nil || r.Automation.State != tc.end ||
			r.Automation.Code != tc.code || r.Automation.ResumeAt != "" {
			t.Fatal("未按独立回读结果决定停止或继续", err, r.Automation)
		}
		if tc.end == "running" && r.Automation.StepID != "record" {
			t.Fatal("未恢复到登记的失败出口", r.Automation)
		}
	}
}

// 域校验无法访问持久存储时，允许调用方重试，不能把未核对的设备状态登记为成功。
type playbookFaultTx struct {
	pgx.Tx
	err    error
	values func([]any) error
	row    func(string, []any) error
	exec   func(string, []any) error
}

type playbookTestScan func(...any) error

func (scan playbookTestScan) Scan(values ...any) error { return scan(values...) }

func (x *playbookFaultTx) QueryRow(_ context.Context, query string, _ ...any) pgx.Row {
	if x.row != nil {
		return playbookTestScan(func(values ...any) error { return x.row(query, values) })
	}
	return x
}

func (x *playbookFaultTx) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	if x.exec != nil {
		return pgconn.NewCommandTag("UPDATE 1"), x.exec(query, args)
	}
	return pgconn.NewCommandTag("UPDATE 1"), x.err
}

func (x *playbookFaultTx) Scan(values ...any) error {
	if x.values != nil {
		return x.values(values)
	}
	return x.err
}

func TestPlaybookModelWaitRetryAndUncertainOutcomes(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	result := playbook.Result{Kind: "triage", StepID: "triage", At: now, Attempt: 1}
	step := playbookTestStep("triage", "triage", "record")
	step.Model = &playbook.ModelBinding{ID: "model_test", Revision: 2, MinimumConfidence: .85}
	for _, tc := range []struct {
		name, state, verdict, outcome, current string
		confidence                             float64
		verdicts                               []string
		queryErr                               error
	}{
		{name: "还没有提交模型作业", queryErr: pgx.ErrNoRows, current: "action"},
		{name: "模型作业连接中断", queryErr: sql.ErrConnDone, current: "action"},
		{name: "等待队列", state: "queued", current: "action"},
		{name: "等待模型", state: "running", current: "action"},
		{name: "模型明确失败允许重试", state: "failed", outcome: "triage_failed", current: "action"},
		{name: "模型断线结果未知", state: "uncertain", outcome: "model_result_unknown"},
		{name: "置信度低于门槛", state: "succeeded", verdict: "confirmed", confidence: .65, outcome: "below_threshold"},
		{name: "研判结论过滤", state: "succeeded", verdict: "suspicious", confidence: .95, verdicts: []string{"confirmed"}, outcome: "trigger_not_matched"},
		{name: "符合研判结论", state: "succeeded", verdict: "confirmed", confidence: .95, outcome: "triage_confirmed", current: "record"},
		{name: "记录研判的替代结论", state: "succeeded", verdict: "suspicious", confidence: .96, outcome: "triage_observed", current: "record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := playbookTestRun(now)
			r.Definition.Steps = append(r.Definition.Steps, step)
			r.Definition.Automation.Verdicts = tc.verdicts
			tx := &playbookFaultTx{err: tc.queryErr}
			if tc.queryErr == nil {
				body := triage.Job{ID: "triage_fixture", State: tc.state,
					Answer: &triage.Answer{Verdict: tc.verdict, Confidence: tc.confidence}}
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				tx.values = func(values []any) error { *values[0].(*[]byte) = raw; return nil }
			}
			next := now
			work, err := runPlaybookTriage(t.Context(), tx, &r, step, result, &next)
			switch tc.queryErr {
			case pgx.ErrNoRows:
				if err != nil || work == nil || work.input.ProviderID != step.Model.ID || !work.input.ManualOnly ||
					work.key != playbookModelKey(r, step) || !next.Equal(now.Add(playbookPollInterval)) {
					t.Fatal("未登记模型作业时没有生成单用途研判请求", work, err)
				}
			case sql.ErrConnDone:
				if !errors.Is(err, sql.ErrConnDone) || work != nil {
					t.Fatal("读取失败时又提交新模型作业", work, err)
				}
			default:
				if err != nil || work != nil {
					t.Fatal("已有模型作业时发生了额外提交", work, err)
				}
			}
			last := lastPlaybookResult(r.Run, "triage")
			if last.Outcome != tc.outcome || r.Automation.StepID != tc.current {
				t.Fatal("处理模型结果后状态不符合预期", last, r.Automation)
			}
		})
	}
}

func TestPlaybookUndoRequiresVerifiedTerminalReceipt(t *testing.T) {
	now := time.Now().UTC()
	end := now.Add(time.Minute)
	for _, tc := range []struct {
		task, receipt, effect string
	}{
		{"succeeded", "revoked", "undone"},
		{"succeeded", "expired", "undone"},
		{"succeeded", "active", "unknown"},
		{"running", "", "verified"},
		{"failed", "", "unknown"},
		{"unknown", "", "unknown"},
	} {
		r := playbook.Effect{UndoTaskID: "task_undo", UndoUntil: &end, State: "verified"}
		tx := &playbookFaultTx{values: func(values []any) error {
			*values[0].(*string), *values[1].(*string) = tc.task, tc.receipt
			return nil
		}}
		next := now
		if err := reconcilePlaybookUndo(t.Context(), tx, "tenant_fixture", &r, now, &next); err != nil || tc.effect != r.State ||
			tc.task == "running" && !next.Equal(now.Add(playbookPollInterval)) {
			t.Fatal("补偿未按原回执推进", err, tc.task, tc.receipt, r.State)
		}
	}
	r := playbook.Effect{UndoTaskID: "task_undo", UndoUntil: &end, State: "verified"}
	next := now
	if err := reconcilePlaybookUndo(t.Context(), &playbookFaultTx{err: sql.ErrConnDone}, "tenant_fixture", &r, now, &next); !errors.Is(err, sql.ErrConnDone) || r.State != "verified" {
		t.Fatal("连接失败时改变了设备结果", err, r.State)
	}
	if err := reconcilePlaybookUndo(t.Context(), &playbookFaultTx{err: pgx.ErrNoRows}, "tenant_fixture", &r, now, &next); err != nil || r.State != "unknown" {
		t.Fatal("缺少原任务不能声明补偿成功", err, r.State)
	}
}

func TestPlaybookProgressHonorsPersistentAutomationGates(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	older := now.Add(-time.Hour)
	for _, tc := range []struct {
		name, step, state, code                   string
		paused, stopped, revoked, timedOut, stale bool
		settingsError, publisherError             error
	}{
		{name: "读取统一管控失败", step: "record", state: "running", settingsError: sql.ErrConnDone},
		{name: "发布修订查询失败", step: "record", state: "running", publisherError: sql.ErrConnDone},
		{name: "暂停时保留当前步骤", step: "record", state: "running", paused: true},
		{name: "应急停止", step: "record", state: "cancelled", stopped: true, code: "authorization_revoked"},
		{name: "发布权限收回", step: "record", state: "cancelled", revoked: true, code: "authorization_revoked"},
		{name: "跨过接收水位", step: "record", state: "cancelled", stale: true, code: "execution_window_closed"},
		{name: "步骤超时使用明确出口", step: "record", state: "running", timedOut: true, code: "step_timeout"},
		{name: "当前步骤执行后立即选择下一步", step: "record", state: "running"},
		{name: "最后一步结束", step: "end", state: "completed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := playbookTestRun(now)
			r.material.Alert.ObservedAt, r.material.Alert.ReceivedAt = older, older
			r.Automation.StepID = tc.step
			record, _ := r.Definition.Step("record")
			record.Flow.OnTimeout = "end"
			if tc.timedOut {
				r.Automation.Deadline = &older
			}
			tx := &playbookFaultTx{row: func(query string, values []any) error {
				switch {
				case strings.Contains(query, "LEFT JOIN decision_automation_settings"):
					*values[1].(*decision.Level), *values[2].(*bool), *values[3].(*bool) = decision.Approval, tc.paused, tc.stopped
					if tc.stale {
						*values[5].(**time.Time) = &now
					}
					return tc.settingsError
				case strings.Contains(query, "FOR SHARE OF h"):
					if tc.revoked {
						return pgx.ErrNoRows
					}
					*values[0].(*string) = "published_playbook"
					return tc.publisherError
				default:
					t.Fatal("编排运行超出预期的存储操作")
					return sql.ErrConnDone
				}
			}}
			next := now
			work, err := advancePlaybookRunTx(t.Context(), tx, &r, nil, now, &next)
			if expected := errors.Join(tc.settingsError, tc.publisherError); work != nil || (expected == nil) != (err == nil) {
				t.Fatal("存储异常后发起了额外执行或未返回错误", work, err)
			}
			if r.Automation.State != tc.state || r.Automation.Code != tc.code {
				t.Fatal("管控触发了错误状态", r.Automation)
			}
			if tc.paused && (!next.Equal(now.Add(playbookPollInterval)) || len(r.Results) != 0) {
				t.Fatal("暂停时继续执行或丢弃预定重试", r.Automation, r.Results)
			}
			if tc.timedOut && (r.Automation.StepID != "end" || len(r.Results) != 1 || r.Results[0].Outcome != "step_timeout") {
				t.Fatal("超时未登记或执行了旧步骤", r.Automation, r.Results)
			}
		})
	}
}

func TestPlaybookNotificationUsesRecordedDeliveryResult(t *testing.T) {
	now := time.Now().UTC()
	result := playbook.Result{StepID: "notice", Kind: "notify", At: now}
	for _, tc := range []struct {
		name, outcome, state                string
		queued, processed                   bool
		total, waiting, accepted, uncertain int
		readErr                             error
	}{
		{name: "送达", outcome: "notification_accepted", state: "running", processed: true, queued: true, total: 1, accepted: 1},
		{name: "尚未生成投递", state: "running"},
		{name: "投递排队", state: "running", processed: true, total: 1, waiting: 1},
		{name: "所有配置的渠道不可用", outcome: "notification_failed", state: "failed", processed: true},
		{name: "已发送但投递结果未知", outcome: "notification_unknown", state: "unknown", processed: true, total: 1, uncertain: 1},
		{name: "投递状态查询失败", state: "running", processed: true, readErr: sql.ErrConnDone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := playbookTestRun(now)
			step := playbookTestStep("notify", "notice", "record")
			step.Flow.ChannelIDs = []string{"channel_owned"}
			r.Definition.Steps = append(r.Definition.Steps, step)
			tx := &playbookFaultTx{row: func(_ string, values []any) error {
				if len(values) == 1 {
					*values[0].(*bool) = tc.processed
					return nil
				}
				*values[0].(*int), *values[1].(*int), *values[2].(*int), *values[3].(*int) = tc.total, tc.waiting, tc.accepted, tc.uncertain
				return tc.readErr
			}}
			next := now
			if err := deliverPlaybookNotice(t.Context(), tx, &r, step, result, &next); !errors.Is(err, tc.readErr) {
				t.Fatal("通知存储错误被隐瞒", err)
			}
			last := lastPlaybookResult(r.Run, "notify")
			if last.Outcome != tc.outcome || r.Automation.State != tc.state {
				t.Fatal("投递回执分类错误", last, r.Automation)
			}
			if tc.queued && r.Automation.StepID != "record" {
				t.Fatal("真实送达后没有推进下一步")
			}
		})
	}
}
