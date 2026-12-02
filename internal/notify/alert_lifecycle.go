package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

type AlertPhase struct {
	EpisodeID string `json:"episode_id"`
	Kind      string `json:"kind"`
}

func (x AlertPhase) Title() string {
	switch x.Kind {
	case "escalation_timeout":
		return "告警响应超时升级"
	case "escalation_severity":
		return "告警风险等级上升"
	case "recurrence":
		return "告警复发"
	}
	return ""
}

func validAlertPhase(config Config, m Message) bool {
	if m.AlertPhase == nil {
		return true
	}
	x := *m.AlertPhase
	return contract.ValidID(x.EpisodeID) && x.Title() != "" && config.Accepts("alerts") && !m.Test && len(m.Alerts) == 1 &&
		len(m.Logs)+len(m.Quality) == 0 && !m.HasResponse() && m.Report == nil &&
		(x.Kind == "recurrence" && config.NotifyRecurrence || x.Kind != "recurrence" && config.EscalationSeconds > 0)
}

// AlertCorrelation 仅用于内部通知聚合。出站消息不包含通信地址或此关联键。
func AlertCorrelation(a model.Alert) string {
	if a.Rule.ID == "" || a.RegistrationID == "" || (a.Source.IP == "" && a.Destination.IP == "") {
		return ""
	}
	key, _ := json.Marshal([5]string{a.SensorID, a.RegistrationID, a.Rule.ID, a.Source.IP, a.Destination.IP})
	sha := sha256.Sum256(key)
	return hex.EncodeToString(sha[:])
}

func validAlertCorrelation(s string) bool {
	if s == "" {
		return true
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func SeverityRank(value string) int {
	switch value {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
