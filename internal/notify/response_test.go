package notify

import (
	"strings"
	"testing"
	"time"
)

func TestResponseNoticeKeepsOnlyBoundIdentifiersAndTimes(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 30, 0, 0, time.UTC)
	deadline := now.Add(15 * time.Minute)
	c := Config{Kind: "webhook", Streams: []string{ResponseStream}}
	for _, tc := range []struct {
		kind, title string
		deadline    *time.Time
		step        int
	}{
		{ResponseDecisionPending, "处置方案进入待确认", &deadline, 0},
		{ResponsePlaybookPending, "编排进入待确认", nil, 2},
		{ResponsePlaybookUnknown, "编排结果未知", nil, 5},
		{ResponseDeviceFailed, "设备动作失败", nil, 0},
		{ResponseDeviceUnknown, "设备动作结果未知", nil, 0},
		{ResponseEmergencyStarted, "应急停止已生效", nil, 0},
		{ResponseEmergencyResumed, "应急停止已解除", nil, 0},
	} {
		e := ResponseEvent{Kind: tc.kind, ObjectID: "object_owned", OccurredAt: now, ConfirmUntil: tc.deadline, Step: tc.step}
		m := Message{ID: "delivery_owned", TenantID: "tenant_owned", BatchID: e.ObjectID, Response: &e}
		if !e.Valid() || !m.HasResponse() || !validResponseEvent(c, m) || !strings.Contains(m.Text(), tc.title) ||
			!strings.Contains(m.Text(), e.ObjectID) || !strings.Contains(m.Text(), m.ID) {
			t.Fatal("处置摘要不完整", e, m.Text())
		}
		if tc.deadline != nil && !strings.Contains(m.Text(), deadline.Format(time.RFC3339)) {
			t.Fatal("待确认消息缺少确定的截止时间", m.Text())
		}
		if tc.step > 0 && !strings.Contains(m.Text(), "步骤 ") {
			t.Fatal("编排消息缺少步骤", m.Text())
		}
		for _, stream := range []string{"alerts", "quality", "operations", "logins"} {
			if validResponseEvent(Config{Streams: []string{stream}}, m) {
				t.Fatal("其他订阅意外接受处置摘要", stream)
			}
		}
	}
	for _, e := range []ResponseEvent{
		{Kind: "unrecognized", ObjectID: "object_owned", OccurredAt: now},
		{Kind: ResponseDeviceFailed, ObjectID: "foreign/id", OccurredAt: now},
		{Kind: ResponseDeviceFailed, ObjectID: "object_owned", OccurredAt: time.Time{}},
		{Kind: ResponseDecisionPending, ObjectID: "object_owned", OccurredAt: now},
		{Kind: ResponseDecisionPending, ObjectID: "object_owned", OccurredAt: now, ConfirmUntil: &now},
		{Kind: ResponsePlaybookPending, ObjectID: "object_owned", OccurredAt: now, Step: 33},
		{Kind: ResponsePlaybookUnknown, ObjectID: "object_owned", OccurredAt: now},
		{Kind: ResponseEmergencyStarted, ObjectID: "object_owned", OccurredAt: now, ConfirmUntil: &deadline},
	} {
		if e.Valid() {
			t.Fatal("接受无效处置事件", e)
		}
	}
	e := &ResponseEvent{Kind: ResponseDeviceUnknown, ObjectID: "task_owned", OccurredAt: now}
	for _, mutate := range []func(*Message){
		func(m *Message) { m.Test = true },
		func(m *Message) { m.TenantID = "" },
		func(m *Message) { m.BatchID = "task_other" },
		func(m *Message) { m.Alerts = []Summary{{}} },
		func(m *Message) { m.Logs = []AuditLog{{}} },
		func(m *Message) { m.Quality = []QualitySummary{{}} },
		func(m *Message) { m.DecisionTimeout = &DecisionTimeout{} },
		func(m *Message) { m.Gateway = &GatewaySummary{} },
	} {
		m := Message{ID: "delivery_owned", TenantID: "tenant_owned", BatchID: e.ObjectID, Response: e}
		mutate(&m)
		if validResponseEvent(c, m) {
			t.Fatal("处置摘要绕过分类或绑定检查", m)
		}
	}
	if !ValidStreams("syslog_tls", []string{"alerts", "quality", ResponseStream, "operations", "logins"}) ||
		!ValidStreams("webhook", []string{ResponseStream}) ||
		ValidStreams("webhook", []string{ResponseStream, ResponseStream}) ||
		ValidStreams("email", []string{ResponseStream, "logins"}) {
		t.Fatal("处置订阅与 Syslog 权限边界不符")
	}
}
