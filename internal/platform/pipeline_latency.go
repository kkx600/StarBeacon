package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) pipelineLatency(w http.ResponseWriter, r *http.Request) {
	var input store.PipelineQuery
	if r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil || input.Validate(time.Now()) != nil {
		httpapi.Fail(w, r, 400, "invalid_pipeline_window", store.ErrPipelineQuery.Error())
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "处理性能暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	report, err := a.DB.PipelineLatency(ctx, httpapi.Principal(r), input)
	if errors.Is(err, model.ErrUnauthenticated) {
		httpapi.Fail(w, r, 403, "pipeline_access_denied", "当前账号无权读取处理性能")
		return
	}
	if err != nil {
		operationError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, report)
}
