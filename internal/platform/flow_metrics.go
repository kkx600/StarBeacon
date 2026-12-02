package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) applicationMetrics(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	start, errStart := time.Parse(time.RFC3339Nano, query.Get("start"))
	end, errEnd := time.Parse(time.RFC3339Nano, query.Get("end"))
	input := store.FlowMetricsQuery{Start: start, End: end, Domain: query.Get("network_domain")}
	if errStart != nil || errEnd != nil || !input.Valid(time.Now().UTC()) {
		httpapi.Fail(w, r, 400, "invalid_search", store.ErrMetricRange.Error())
		return
	}
	if a.ES == nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "应用计量服务暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	result, err := a.ES.FlowMetrics(ctx, httpapi.Principal(r).TenantID, input)
	if err != nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "无法查询应用流量，请稍后重试")
		return
	}
	httpapi.JSON(w, http.StatusOK, result)
}

func (a *API) meteringDomains(w http.ResponseWriter, r *http.Request) {
	items, err := a.DB.MeteringDomains(r.Context(), httpapi.Principal(r))
	if err != nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "无法查询计量域")
		return
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) saveMeteringDomain(w http.ResponseWriter, r *http.Request) {
	var change store.MeteringChange
	if httpapi.Decode(w, r, &change) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "需要提供计量域和主探针配置")
		return
	}
	domain, err := a.DB.SaveMeteringDomain(r.Context(), httpapi.Principal(r), change, httpapi.RequestID(r))
	switch {
	case errors.Is(err, store.ErrMeteringDomain):
		httpapi.Fail(w, r, 400, "invalid_request", err.Error())
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "revision_conflict", "计量域已变化，或该接口已是其他计量域的主观测点")
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "未找到当前租户的启用探针")
	case err != nil:
		sensorManagementFailure(w, r, err)
	default:
		httpapi.JSON(w, http.StatusOK, domain)
	}
}
