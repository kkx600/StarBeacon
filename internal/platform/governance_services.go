package platform

import (
	"errors"
	"net/http"
	"strings"

	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerGovernanceServices(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/governance/services", a.Auth.Require(true, a.governanceServices))
	m.HandleFunc("POST /api/v1/governance/services", a.Auth.Require(true, a.createService))
	m.HandleFunc("POST /api/v1/governance/services/{id}", a.Auth.Require(true, a.changeService))
	m.HandleFunc("POST /api/v1/service/alerts/search", a.serviceAlertSearch)
	m.HandleFunc("POST /api/v1/service/traffic/search", a.serviceTrafficSearch)
	m.HandleFunc("GET /api/v1/service/connector", a.serviceConnector)
}

func (a *API) governanceServices(w http.ResponseWriter, r *http.Request) {
	items, err := a.DB.GovernanceServices(r.Context(), httpapi.Principal(r))
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items})
}

func (a *API) createService(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var input governance.ServiceCreate
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	out, err := a.DB.CreateGovernanceService(r.Context(), httpapi.Principal(r), input)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 201, out)
}

func (a *API) changeService(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var input struct {
		Revision int64  `json:"expected_revision"`
		Action   string `json:"action"`
		Days     int    `json:"days"`
	}
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	out, err := a.DB.ChangeGovernanceService(r.Context(), httpapi.Principal(r), r.PathValue("id"), input.Revision, input.Action, input.Days)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) serviceAccess(w http.ResponseWriter, r *http.Request, permission string) (store.ServiceAccess, bool) {
	w.Header().Set("Cache-Control", "no-store")
	header := r.Header.Values("Authorization")
	if len(header) != 1 || !strings.HasPrefix(header[0], "Bearer ") || len(header[0]) > 240 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpapi.Fail(w, r, 401, "service_credential_required", "请提供独立的服务凭据")
		return store.ServiceAccess{}, false
	}
	if a.DB == nil {
		governanceError(w, r, errors.New("服务身份存储未配置"))
		return store.ServiceAccess{}, false
	}
	access, err := a.DB.AuthorizeService(r.Context(), strings.TrimPrefix(header[0], "Bearer "), permission)
	if err != nil {
		governanceError(w, r, err)
		return store.ServiceAccess{}, false
	}
	return access, true
}

func (a *API) serviceAlertSearch(w http.ResponseWriter, r *http.Request) {
	access, ok := a.serviceAccess(w, r, governance.ServiceAlerts)
	if !ok {
		return
	}
	var q model.SearchRequest
	if httpapi.Decode(w, r, &q) != nil || q.IncludeWorkflow || q.FiltersWorkflow() || store.ValidateSearch(&q) != nil {
		httpapi.Fail(w, r, 400, "invalid_search", "服务告警检索参数无效")
		return
	}
	result, err := a.SearchAlerts(r.Context(), model.Principal{TenantID: access.Tenant, ID: access.Service.ID, Role: "viewer"}, q)
	if err != nil {
		alertSearchFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) serviceTrafficSearch(w http.ResponseWriter, r *http.Request) {
	access, ok := a.serviceAccess(w, r, governance.ServiceTraffic)
	if !ok {
		return
	}
	var q model.TrafficSearchRequest
	if httpapi.Decode(w, r, &q) != nil || store.ValidateTrafficSearch(&q) != nil {
		httpapi.Fail(w, r, 400, "invalid_search", "服务流量检索参数无效")
		return
	}
	result, err := a.SearchTraffic(r.Context(), model.Principal{TenantID: access.Tenant, ID: access.Service.ID, Role: "viewer"}, q)
	if err != nil {
		httpapi.Fail(w, r, 503, "search_unavailable", "流量检索服务异常，请稍后重试")
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) serviceConnector(w http.ResponseWriter, r *http.Request) {
	access, ok := a.serviceAccess(w, r, governance.ServiceConnector)
	if !ok {
		return
	}
	httpapi.JSON(w, 200, map[string]any{"binding": access.Service.Connector, "observation": access.Observation})
}
