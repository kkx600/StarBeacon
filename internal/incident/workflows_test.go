package incident

import "testing"

func TestEscalationSettingsRejectUnscopedRules(t *testing.T) {
	valid := EscalationRule{ID: "critical_incident", Enabled: true, Severity: []string{"high"}, AssetIDs: []string{"registered_asset"}, OwnerID: "incident_owner"}
	settings := DefaultSettings()
	settings.Rules = []EscalationRule{valid}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Settings){
		func(s *Settings) { s.Rules[0].AssetIDs = []string{} },
		func(s *Settings) { s.Rules[0].AssetIDs = []string{"a", "a"} },
		func(s *Settings) { s.Rules[0].Severity = []string{"unknown"} },
		func(s *Settings) { s.Rules[0].Severity = []string{"high", "high"} },
		func(s *Settings) { s.Rules[0].OwnerID = "" },
		func(s *Settings) { s.Rules = append(s.Rules, valid) },
		func(s *Settings) { s.Targets.TriageSeconds = 0 },
	} {
		settings.Rules = []EscalationRule{valid}
		settings.Targets = DefaultSettings().Targets
		change(&settings)
		if settings.Validate() == nil {
			t.Fatal("允许范围、责任人或计时口径无效的配置", settings)
		}
	}
}

func TestKnowledgeRequiresIndependentRedactionAcknowledgement(t *testing.T) {
	valid := Knowledge{Title: "清点处置证据", Lesson: "复测结论取自独立读回", Actions: "维护关键变更的复测记录"}
	for _, sensitive := range []string{
		"主机IP:192.0.2.22。", "地址说明 IP:2001:db8::1。", "MAC 02:11:22:33:44:55",
		"contact@example.invalid", "https://example.invalid/upload", "password=fixture", "密钥：夹具值",
	} {
		draft := valid
		draft.Lesson = sensitive
		if draft.Validate() == nil {
			t.Fatal("脱敏草稿接收了直接标识", sensitive)
		}
	}
	if (PostmortemInput{Action: "save", Content: &valid}).Validate() != nil ||
		(PostmortemInput{Action: "submit", Revision: 1, Redacted: true}).Validate() != nil ||
		(PostmortemInput{Action: "approve", Revision: 2}).Validate() == nil {
		t.Fatal("复盘审批缺少明确脱敏确认")
	}
}
