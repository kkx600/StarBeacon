package platform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/httpapi"
)

func (a *API) registerDecisionAutomation(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/decision-automation", a.Auth.Require(false, a.decisionAutomation))
	m.HandleFunc("PUT /api/v1/decision-automation", a.Auth.Require(true, a.saveDecisionAutomation))
	m.HandleFunc("POST /api/v1/decision-automation/pause", a.Auth.Require(true, a.pauseDecisionAutomation))
	m.HandleFunc("GET /api/v1/decision-automation/emergency", a.Auth.Require(true, a.responseEmergency))
	m.HandleFunc("POST /api/v1/decision-automation/emergency", a.Auth.Require(true, a.stopDeviceActions))
	m.HandleFunc("POST /api/v1/decision-automation/emergency/{id}/resume", a.Auth.Require(true, a.resumeDeviceActions))
	m.HandleFunc("GET /api/v1/decision-plans", a.Auth.Require(false, a.decisionPlans))
	m.HandleFunc("GET /api/v1/decision-plans/metrics", a.Auth.Require(false, a.decisionPlanMetrics))
	m.HandleFunc("GET /api/v1/decision-plans/activity", a.Auth.Require(false, a.decisionPlanActivity))
	m.HandleFunc("POST /api/v1/decision-evaluations/{id}/response/reject", a.requireDecisionPolicyAccess(a.rejectDecisionPlan))
}

func decodeAutomation(w http.ResponseWriter, r *http.Request, target any, fields ...string) error {
	if r.URL.RawQuery != "" {
		return decision.ErrInput
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var raw json.RawMessage
	var keys map[string]json.RawMessage
	if httpapi.Decode(w, r, &raw) != nil || contract.JSONFields(string(raw), fields, 4096) != nil ||
		json.Unmarshal(raw, &keys) != nil || keys == nil || len(keys) != len(fields) || json.Unmarshal(raw, target) != nil {
		return decision.ErrInput
	}
	for _, value := range keys {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return decision.ErrInput
		}
	}
	return nil
}

func (a *API) decisionAutomation(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		decisionFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	result, err := a.DB.DecisionAutomation(r.Context(), httpapi.Principal(r))
	if err != nil {
		decisionFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) saveDecisionAutomation(w http.ResponseWriter, r *http.Request) {
	var input decision.AutomationChange
	if decodeAutomation(w, r, &input, "expected_revision", "ceiling", "paused") != nil || !input.Valid() {
		decisionFailure(w, r, decision.ErrInput)
		return
	}
	a.changeDecisionAutomation(w, r, &input)
}

func (a *API) pauseDecisionAutomation(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		decisionFailure(w, r, decision.ErrInput)
		return
	}
	a.changeDecisionAutomation(w, r, nil)
}

func (a *API) changeDecisionAutomation(w http.ResponseWriter, r *http.Request, input *decision.AutomationChange) {
	if !a.decisionReady(w, r) {
		return
	}
	result, err := a.DB.ChangeDecisionAutomation(r.Context(), httpapi.Principal(r), input)
	if err != nil {
		decisionFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) decisionPlans(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	view, cursor := query.Get("view"), query.Get("cursor")
	if view == "" {
		view = "pending"
	}
	if !incidentQuery(r, "view", "cursor", "limit") || !slices.Contains([]string{"pending", "history", "feedback"}, view) ||
		cursor != "" && !contract.ValidID(cursor) {
		decisionFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	result, err := a.DB.DecisionPlans(r.Context(), httpapi.Principal(r), view, cursor, limit)
	if err != nil {
		decisionFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) rejectDecisionPlan(w http.ResponseWriter, r *http.Request) {
	var input decision.RejectPlan
	if !contract.ValidID(r.PathValue("id")) || decodeAutomation(w, r, &input, "plan_sha256", "reason") != nil || !input.Valid() {
		decisionResponseFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	result, err := a.DB.RejectDecisionPlan(r.Context(), httpapi.Principal(r), r.PathValue("id"), input)
	if err != nil {
		decisionResponseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) decisionPlanMetrics(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	zone := r.URL.Query().Get("timezone")
	if _, err := decision.PlanMetricsDay(now, zone); err != nil || !incidentQuery(r, "timezone") {
		decisionFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	out, err := a.DB.DecisionPlanMetrics(r.Context(), httpapi.Principal(r), now, zone)
	if err != nil {
		decisionFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) decisionPlanActivity(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	cursor := r.URL.Query().Get("cursor")
	if _, _, err := decision.ActivityCursor(cursor); err != nil || !incidentQuery(r, "cursor", "limit") {
		decisionFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	out, err := a.DB.DecisionPlanActivity(r.Context(), httpapi.Principal(r), cursor, limit)
	if err != nil {
		decisionFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}
