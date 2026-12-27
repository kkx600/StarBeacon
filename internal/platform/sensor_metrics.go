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

func (a *API) sensorMetrics(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	start, startErr := time.Parse(time.RFC3339, query.Get("start"))
	end, endErr := time.Parse(time.RFC3339, query.Get("end"))
	if len(query) != 2 || startErr != nil || endErr != nil {
		httpapi.Fail(w, r, 400, "invalid_metrics_range", store.ErrSensorMetricsRange.Error())
		return
	}
	if !a.sensorManagementReady(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result, err := a.DB.SensorMetrics(ctx, httpapi.Principal(r).TenantID, r.PathValue("id"), start, end)
	switch {
	case errors.Is(err, store.ErrSensorMetricsRange):
		httpapi.Fail(w, r, 400, "invalid_metrics_range", err.Error())
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "探针不存在或不可访问")
	case err != nil:
		httpapi.Fail(w, r, 503, "storage_unavailable", "暂时无法读取探针运行数据")
	default:
		httpapi.JSON(w, 200, result)
	}
}
