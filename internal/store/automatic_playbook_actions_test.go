package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/playbook"
)

func TestPlaybookDeliveryRequiresCurrentRunOrApproval(t *testing.T) {
	now := time.Now().UTC()
	r, action := playbookTestRun(now)
	r.material.Alert.ObservedAt, r.material.Alert.ReceivedAt = now, now
	r.Definition.Automation.Level = decision.Full
	prepared := playbookAction{level: decision.Conditional, approvals: 1}
	for _, tc := range []struct {
		name     string
		settings decision.AutomationSettings
		allowed  bool
	}{
		{"场景或租户的观察上限", decision.AutomationSettings{Ceiling: decision.Observe}, false},
		{"已暂停", decision.AutomationSettings{Ceiling: decision.Full, Paused: true}, false},
		{"应急停止", decision.AutomationSettings{Ceiling: decision.Full, EmergencyStopped: true}, false},
		{"动作范围需要人工确认", decision.AutomationSettings{Ceiling: decision.Approval}, false},
		{"条件自动允许本次动作", decision.AutomationSettings{Ceiling: decision.Conditional}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, err := playbookActionDispatchable(t.Context(), nil, r, action, prepared, tc.settings, now)
			if err != nil || allowed != tc.allowed {
				t.Fatal("当前级别核对错误", allowed, err)
			}
		})
	}
	threshold := now.Add(time.Minute)
	settings := decision.AutomationSettings{Ceiling: decision.Full, AutomaticAfter: &threshold}
	if allowed, err := playbookActionDispatchable(t.Context(), nil, r, action, prepared, settings, now); err != nil || allowed {
		t.Fatal("接收水位前的告警未得到批准却继续派发", allowed, err)
	}
	for _, fault := range []error{pgx.ErrNoRows, sql.ErrConnDone} {
		tx := &playbookFaultTx{err: fault}
		gateway, err := playbookGatewayDispatchable(t.Context(), tx, r.actor.TenantID,
			gatewayEvidence{PlaybookRunID: r.ID}, gatewayblock.Policy{}, settings, now)
		if gateway || fault == pgx.ErrNoRows && err != nil || fault != pgx.ErrNoRows && !errors.Is(err, fault) {
			t.Fatal("网关运行缺失或不可核对后仍允许执行", gateway, err)
		}
		plugin, err := playbookTaskDispatchable(t.Context(), tx, r.actor.TenantID, r.ID, "task_owned", now)
		if plugin || fault == pgx.ErrNoRows && err != nil || fault != pgx.ErrNoRows && !errors.Is(err, fault) {
			t.Fatal("插件运行缺失或不可核对后仍允许执行", plugin, err)
		}
	}
}

func TestPlaybookVerificationRetainsPendingAndExplicitUnknownDeviceResults(t *testing.T) {
	now := time.Now().UTC()
	step := playbookTestStep("verify", "verify", "end")
	result := playbook.Result{Kind: "verify", StepID: "verify", At: now}
	r, _ := playbookTestRun(now)
	r.Automation.Effects = []playbook.Effect{{Kind: "plugin", State: "pending", TaskID: "task_owned", Reference: "task_owned"}}
	for _, status := range []string{"delivered", "unknown"} {
		tx := &playbookFaultTx{values: func(values []any) error {
			*values[0].(*string) = status
			return nil
		}}
		next := now
		if err := runPlaybookVerification(t.Context(), tx, &r, step, result, &next); err != nil {
			t.Fatal(err)
		}
		if status == "delivered" {
			if len(r.Results) != 0 || !next.Equal(now.Add(playbookPollInterval)) {
				t.Fatal("仅投递的任务不能作为核验结果", r.Results)
			}
		} else if r.Automation.State != "compensating" || r.Results[0].Outcome != "receipt_unknown" ||
			r.Automation.Effects[0].State != "pending" {
			t.Fatal("未知结果没有交给原任务的补偿核对", r.Automation)
		}
	}
	r.Automation.Effects = nil
	next := now
	if err := runPlaybookVerification(t.Context(), nil, &r, step, result, &next); !errors.Is(err, playbook.ErrSource) {
		t.Fatal("缺失原任务仍进入设备核验", err)
	}
}

func TestPlaybookCompensationDoesNotResendPendingOrUnknownActions(t *testing.T) {
	now := time.Now().UTC()
	r, _ := playbookTestRun(now)
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, kind, state, storedKind, task, want string
		writes                                    []string
		delivered                                 int
		readFault                                 error
		notReady                                  bool
	}{
		{name: "取消未签发的网关请求", kind: "gateway", state: "pending", want: "not_applied", writes: []string{"UPDATE gateway_block_requests"}},
		{name: "网关请求已丢失", kind: "gateway", readFault: pgx.ErrNoRows, want: "unknown"},
		{name: "取消未发出的插件任务", kind: "plugin", state: "queued", task: "task_owned", want: "not_applied",
			writes: []string{"UPDATE sensor_tasks SET state='cancelled'"}},
		{name: "仅等候已投递任务结果", kind: "plugin", state: "running", task: "task_owned", want: "pending", delivered: 1, notReady: true},
		{name: "核对已过期的未知任务", kind: "plugin", state: "delivered", storedKind: "response.block", task: "task_owned",
			want: "unknown", delivered: 1, writes: []string{"UPDATE sensor_tasks SET state='unknown'"}},
		{name: "任务查询中断", kind: "plugin", task: "task_owned", readFault: sql.ErrConnDone, want: "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wrote []string
			tx := &playbookFaultTx{
				row: func(query string, values []any) error {
					switch {
					case strings.Contains(query, "SELECT COALESCE(task_id,'')"):
						*values[1].(*string) = tc.state
						return tc.readFault
					case strings.Contains(query, "SELECT sensor_id,registration_id,kind,state"):
						*values[0].(*string), *values[1].(*string) = "sensor_owned", "registration_owned"
						*values[2].(*string), *values[3].(*string), *values[4].(*int) = tc.storedKind, tc.state, tc.delivered
						*values[5].(*time.Time) = now.Add(-time.Second)
						if tc.notReady {
							*values[5].(*time.Time) = now.Add(time.Minute)
						}
						return tc.readFault
					case strings.Contains(query, "SELECT command,signature"):
						return pgx.ErrNoRows
					default:
						t.Fatal("未核对时访问了无关任务", query)
						return sql.ErrConnDone
					}
				},
				exec: func(query string, args []any) error {
					if len(wrote) >= len(tc.writes) || !strings.HasPrefix(query, tc.writes[len(wrote)]) || len(args) < 2 || args[0] != r.actor.TenantID {
						t.Fatal("补偿事务执行了不对应的写入", query)
					}
					wrote = append(wrote, query)
					return nil
				},
			}
			effect := playbook.Effect{Kind: tc.kind, State: "pending", TaskID: tc.task, Reference: "request_owned", Method: "release"}
			next := now
			err := compensatePlaybookEffect(t.Context(), tx, r, &effect, signer, now, &next)
			if tc.readFault == sql.ErrConnDone && !errors.Is(err, sql.ErrConnDone) || tc.readFault != sql.ErrConnDone && err != nil ||
				len(wrote) != len(tc.writes) || effect.State != tc.want || effect.UndoTaskID != "" {
				t.Fatal("待确认或未知的动作产生了未经验证的结果", err, effect, wrote)
			}
		})
	}
}
