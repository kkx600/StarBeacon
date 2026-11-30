package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

func (a *API) incidentWorkflowReady(w http.ResponseWriter, r *http.Request, valid bool) bool {
	if !valid {
		incidentFailure(w, r, incident.ErrInput)
		return false
	}
	if a.DB == nil {
		incidentFailure(w, r, errors.New("事件存储未配置"))
		return false
	}
	return true
}

func writeIncidentResult(w http.ResponseWriter, r *http.Request, result any, err error) {
	if err != nil {
		incidentFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) incidentTimeline(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	id := r.PathValue("id")
	if !ok || !a.incidentWorkflowReady(w, r, contract.ValidID(id) && incidentQuery(r, "before", "limit")) {
		return
	}
	result, err := a.DB.IncidentTimeline(r.Context(), httpapi.Principal(r), id, r.URL.Query().Get("before"), limit)
	writeIncidentResult(w, r, result, err)
}

func (a *API) incidentPostmortem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.incidentWorkflowReady(w, r, contract.ValidID(id) && incidentQuery(r)) {
		return
	}
	result, err := a.DB.IncidentPostmortem(r.Context(), httpapi.Principal(r), id)
	writeIncidentResult(w, r, result, err)
}

func (a *API) saveIncidentPostmortem(w http.ResponseWriter, r *http.Request) {
	var input incident.PostmortemInput
	id, key := r.PathValue("id"), r.Header.Get("Idempotency-Key")
	if !a.incidentWorkflowReady(w, r, contract.ValidID(id) && contract.ValidID(key) && incidentQuery(r) &&
		httpapi.Decode(w, r, &input) == nil && input.Validate() == nil) {
		return
	}
	result, err := a.DB.SaveIncidentPostmortem(r.Context(), httpapi.Principal(r), id, key, input, httpapi.RequestID(r))
	writeIncidentResult(w, r, result, err)
}

func (a *API) incidentKnowledge(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok || !a.incidentWorkflowReady(w, r, incidentQuery(r, "before", "limit")) {
		return
	}
	result, err := a.DB.IncidentKnowledge(r.Context(), httpapi.Principal(r), r.URL.Query().Get("before"), limit)
	writeIncidentResult(w, r, result, err)
}

func (a *API) incidentSettings(w http.ResponseWriter, r *http.Request) {
	if !a.incidentWorkflowReady(w, r, incidentQuery(r)) {
		return
	}
	result, err := a.DB.IncidentSettings(r.Context(), httpapi.Principal(r))
	writeIncidentResult(w, r, result, err)
}

func (a *API) saveIncidentSettings(w http.ResponseWriter, r *http.Request) {
	var input incident.Settings
	if !a.incidentWorkflowReady(w, r, incidentQuery(r) && httpapi.Decode(w, r, &input) == nil && input.Validate() == nil) {
		return
	}
	result, err := a.DB.SaveIncidentSettings(r.Context(), httpapi.Principal(r), input, httpapi.RequestID(r))
	writeIncidentResult(w, r, result, err)
}

func (a *API) responseMetrics(w http.ResponseWriter, r *http.Request) {
	var input incident.MetricsQuery
	if !a.incidentWorkflowReady(w, r, incidentQuery(r) && httpapi.Decode(w, r, &input) == nil && input.Validate() == nil) {
		return
	}
	if a.ES == nil {
		incidentFailure(w, r, errors.New("告警检索未配置"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	alerts, err := a.ES.Search(ctx, user.TenantID, model.SearchRequest{Start: input.Start, End: input.End, PageSize: 1})
	if err != nil {
		incidentFailure(w, r, err)
		return
	}
	result, err := a.DB.ResponseMetrics(ctx, user, input, alerts.Total)
	writeIncidentResult(w, r, result, err)
}
