package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/httpapi"
)

func (a *API) overviewGroupOperations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var period analytics.Window
	source := r.PathValue("source")
	if httpapi.Decode(w, r, &period) != nil || period.Validate() != nil || period.Start.Year() < 2000 || period.End.After(time.Now()) || (source != "" && !contract.ValidID(source)) {
		httpapi.Fail(w, r, 400, "invalid_group_operations", "请选择有效的子公司和已发生的统计期间")
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "group_operations_unavailable", "集团运营汇总暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	period.Start, period.End = period.Start.UTC(), period.End.UTC()
	actor := httpapi.Principal(r)
	var result any
	var err error
	if source == "" {
		items, e := a.DB.GroupOperationsSources(ctx, actor, period.End)
		result, err = map[string]any{"window": period, "items": items}, e
	} else {
		result, err = a.DB.GroupOperations(ctx, a.ES, actor, source, period)
	}
	switch {
	case errors.Is(err, governance.ErrDenied):
		httpapi.Fail(w, r, 403, "group_operations_forbidden", "当前账号无权查看集团运营汇总")
	case errors.Is(err, governance.ErrMissing):
		httpapi.Fail(w, r, 404, "group_operations_not_shared", "该统计时点没有可用的子公司运营授权")
	case err != nil:
		httpapi.Fail(w, r, 503, "group_operations_unavailable", "未能核对集团运营汇总，请重试")
	default:
		httpapi.JSON(w, 200, result)
	}
}
