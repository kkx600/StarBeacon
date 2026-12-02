package model

import "slices"

const (
	ObserveAccess    = "observations.read"
	EvidenceAccess   = "evidence.read"
	ExportAccess     = "exports.run"
	IncidentAccess   = "incidents.manage"
	DecisionAccess   = "policies.manage"
	ReportReadAccess = "reports.read"
	AuditReadAccess  = "audits.read"
)

type AccessProfile struct {
	Permissions []string `json:"permissions"`
	AssetGroup  string   `json:"asset_group_id,omitempty"`
}

func (u Principal) HasAccess(permission string) bool {
	if u.Role == "admin" {
		return true
	}
	if u.Access != nil {
		has := func(key string) bool { return slices.Contains(u.Access.Permissions, key) }
		return has(permission) || permission == ObserveAccess && (has(IncidentAccess) || has(DecisionAccess))
	}
	switch permission {
	case DecisionAccess:
		return u.CanManageDecisionPolicies()
	case IncidentAccess:
		return u.CanInvestigateIncidents()
	case ObserveAccess, ExportAccess:
		return true
	default:
		return false
	}
}

func (u Principal) AssetScope() string {
	if u.Access == nil {
		return ""
	}
	return u.Access.AssetGroup
}
