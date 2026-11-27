package notify

import (
	"strings"
	"testing"
	"time"
)

func TestDecisionTimeoutNoticeUsesOnlyOperationalSummary(t *testing.T) {
	config := Config{Kind: "webhook", Streams: []string{ResponseStream}}
	message := Message{TenantID: "tenant_owned", BatchID: "continuous_owned", ID: "delivery_owned",
		DecisionTimeout: &DecisionTimeout{PlanID: "continuous_owned", ExpiredAt: time.Now().UTC()}}
	if !validDecisionTimeout(config, message) || !strings.Contains(message.Text(), "已超过确认时限") {
		t.Fatal("值班摘要未通过验证")
	}
	for _, stream := range []string{"alerts", "quality"} {
		if validDecisionTimeout(Config{Streams: []string{stream}}, message) {
			t.Fatal("超时消息误入其他通知分类", stream)
		}
	}
	message.BatchID = "different"
	if validDecisionTimeout(config, message) {
		t.Fatal("未绑定原方案")
	}
	message.DecisionTimeout = nil
	if !validDecisionTimeout(config, message) {
		t.Fatal("旧通知类型受影响")
	}
}
