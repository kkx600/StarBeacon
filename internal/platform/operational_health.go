package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
)

func (a *API) registerOperationalHealth(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/platform/business-health", a.Auth.Require(true, a.businessHealth))
	m.HandleFunc("GET /api/v1/platform/traces/{id}", a.Auth.Require(true, a.operationalTrace))
}

func (a *API) businessHealth(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		httpapi.Fail(w, r, http.StatusBadRequest, "invalid_health_query", "业务健康不接受查询参数")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if a.DB == nil {
		operationalQueryError(w, r, nil)
		return
	}
	result, err := a.DB.BusinessHealth(ctx, httpapi.Principal(r))
	if err != nil {
		operationalQueryError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, result)
}

func (a *API) operationalTrace(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("id")
	if !contract.ValidID(ref) || r.URL.RawQuery != "" {
		httpapi.Fail(w, r, http.StatusBadRequest, "invalid_trace_query", "请填写有效的请求或业务编号")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if a.DB == nil {
		operationalQueryError(w, r, nil)
		return
	}
	result, err := a.DB.OperationalTrace(ctx, httpapi.Principal(r), ref)
	if err != nil {
		operationalQueryError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, result)
}

func operationalQueryError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, model.ErrUnauthenticated) {
		httpapi.Fail(w, r, http.StatusForbidden, "forbidden", "当前账号无权查看平台运维")
		return
	}
	httpapi.Fail(w, r, http.StatusServiceUnavailable, "operational_data_unavailable", "运维数据读取失败，请稍后重试")
}
