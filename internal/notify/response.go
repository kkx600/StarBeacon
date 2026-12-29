package notify

import (
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const (
	ResponseStream               = "response"
	ResponseDecisionPending      = "decision_pending"
	ResponseDecisionNotification = "decision_notification"
	ResponsePlaybookPending      = "playbook_pending"
	ResponsePlaybookUnknown      = "playbook_unknown"
	ResponsePlaybookNotification = "playbook_notification"
	ResponseDeviceFailed         = "device_failed"
	ResponseDeviceUnknown        = "device_unknown"
	ResponseEmergencyStarted     = "emergency_started"
	ResponseEmergencyResumed     = "emergency_resumed"
	ResponseCalibrationDegraded  = "calibration_degraded"
	ResponseExecutorSwitched     = "executor_switched"
	ResponseRequestPending       = "request_pending"
)

// 处置通知仅外发用于平台核对的标识和时间。
type ResponseEvent struct {
	Kind         string     `json:"kind"`
	ObjectID     string     `json:"object_id"`
	OccurredAt   time.Time  `json:"occurred_at"`
	ConfirmUntil *time.Time `json:"confirm_until,omitempty"`
	Step         int        `json:"step,omitempty"`
	// Level 是等待确认的审批级别，第一级不注明。
	Level int `json:"level,omitempty"`
}

func (e ResponseEvent) Valid() bool {
	if !contract.ValidID(e.ObjectID) || e.OccurredAt.Year() < 2000 || e.OccurredAt.Year() > 2100 ||
		e.Level != 0 && (e.Level < 2 || e.Level > 3 || e.Kind != ResponseDecisionPending && e.Kind != ResponsePlaybookPending && e.Kind != ResponseRequestPending) {
		return false
	}
	switch e.Kind {
	case ResponseDecisionPending, ResponseRequestPending:
		return e.Step == 0 && e.ConfirmUntil != nil && e.ConfirmUntil.After(e.OccurredAt) && e.ConfirmUntil.Year() <= 2100
	case ResponsePlaybookPending, ResponsePlaybookUnknown, ResponsePlaybookNotification:
		return e.Step >= 1 && e.Step <= 32 && e.ConfirmUntil == nil
	case ResponseDecisionNotification, ResponseDeviceFailed, ResponseDeviceUnknown, ResponseEmergencyStarted, ResponseEmergencyResumed, ResponseCalibrationDegraded, ResponseExecutorSwitched:
		return e.Step == 0 && e.ConfirmUntil == nil
	default:
		return false
	}
}

func (m Message) HasResponse() bool {
	return m.Response != nil || m.DecisionTimeout != nil || m.Gateway != nil
}

func validResponseEvent(c Config, m Message) bool {
	e := m.Response
	return e == nil || !m.Test && c.Accepts(ResponseStream) && e.Valid() && contract.ValidID(m.TenantID) &&
		m.BatchID == e.ObjectID && len(m.Alerts) == 0 && len(m.Logs) == 0 && len(m.Quality) == 0 &&
		m.DecisionTimeout == nil && m.Gateway == nil
}

func (e ResponseEvent) text(id string) string {
	titles := map[string]string{
		ResponseDecisionPending:      "处置方案进入待确认",
		ResponseDecisionNotification: "决策策略通知",
		ResponsePlaybookPending:      "编排进入待确认",
		ResponsePlaybookUnknown:      "编排结果未知",
		ResponsePlaybookNotification: "自动化编排通知",
		ResponseDeviceFailed:         "设备动作失败",
		ResponseDeviceUnknown:        "设备动作结果未知",
		ResponseEmergencyStarted:     "应急停止已生效",
		ResponseEmergencyResumed:     "应急停止已解除",
		ResponseCalibrationDegraded:  "模型准确率下降，自动处置已改为人工确认",
		ResponseExecutorSwitched:     "联动设备已改由另一台采集器执行",
		ResponseRequestPending:       "人工处置申请等待审批",
	}
	text := "星烽 StarBeacon " + titles[e.Kind] + "\n记录 " + e.ObjectID
	if e.Step > 0 {
		text += " · 步骤 " + strconv.Itoa(e.Step)
	}
	if e.Level > 0 {
		text += "\n等待第 " + strconv.Itoa(e.Level) + " 级审批"
	}
	if e.ConfirmUntil != nil {
		text += "\n确认截止 " + e.ConfirmUntil.UTC().Format(time.RFC3339)
	}
	return text + "\n请在平台核对记录。\n投递标识：" + id
}
