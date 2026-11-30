package incident

import (
	"slices"

	"github.com/kkx600/StarBeacon/internal/contract"
)

func validIDs(ids []string, maximum int) bool {
	if len(ids) > maximum {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !contract.ValidID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

type Escalation struct {
	RuleID             string   `json:"rule_id"`
	SettingsRevision   int64    `json:"settings_revision"`
	AssessmentRevision int64    `json:"assessment_revision"`
	AssetIDs           []string `json:"asset_ids"`
}

type EscalationRule struct {
	ID       string   `json:"id"`
	Enabled  bool     `json:"enabled"`
	Severity []string `json:"severity"`
	AssetIDs []string `json:"asset_ids"`
	OwnerID  string   `json:"owner_id"`
}

type Targets struct {
	TriageSeconds int `json:"triage_seconds"`
	CloseSeconds  int `json:"close_seconds"`
}

type Settings struct {
	Revision int64            `json:"revision"`
	Rules    []EscalationRule `json:"rules"`
	Targets  Targets          `json:"targets"`
}

func DefaultSettings() Settings {
	return Settings{Rules: []EscalationRule{}, Targets: Targets{TriageSeconds: 3600, CloseSeconds: 86400}}
}

func (s Settings) Validate() error {
	if s.Revision < 0 || s.Revision >= 1<<53 || s.Rules == nil || len(s.Rules) > 16 ||
		s.Targets.TriageSeconds < 60 || s.Targets.CloseSeconds < 60 ||
		s.Targets.TriageSeconds > 7*86400 || s.Targets.CloseSeconds > 31*86400 {
		return ErrInput
	}
	ids := make([]string, 0, len(s.Rules))
	for _, rule := range s.Rules {
		ids = append(ids, rule.ID)
		if !contract.ValidID(rule.OwnerID) || len(rule.AssetIDs) == 0 || !validIDs(rule.AssetIDs, 16) || len(rule.Severity) == 0 || len(rule.Severity) > 4 {
			return ErrInput
		}
		seen := map[string]bool{}
		for _, level := range rule.Severity {
			if !slices.Contains([]string{"low", "medium", "high", "critical"}, level) || seen[level] {
				return ErrInput
			}
			seen[level] = true
		}
	}
	if !validIDs(ids, 16) {
		return ErrInput
	}
	return nil
}
