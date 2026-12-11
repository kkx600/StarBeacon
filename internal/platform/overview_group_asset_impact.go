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
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) overviewGroupAssetImpact(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var period analytics.Window
	source := r.PathValue("source")
	if httpapi.Decode(w, r, &period) != nil || period.Validate() != nil || period.Start.Year() < 2000 || period.End.After(time.Now()) || (source != "" && !contract.ValidID(source)) {
		httpapi.Fail(w, r, 400, "invalid_group_impact", "请选择有效的子公司和已发生的统计期间")
		return
	}
	if a.DB == nil || (source != "" && a.ES == nil) {
		httpapi.Fail(w, r, 503, "group_impact_unavailable", "集团关键资产统计暂不可用")
		return
	}
	period.Start, period.End = period.Start.UTC(), period.End.UTC()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	actor := httpapi.Principal(r)
	var result any
	var err error
	if source == "" {
		items, e := a.DB.GroupAssetImpactSources(ctx, actor, period)
		result, err = map[string]any{"window": period, "items": items}, e
	} else {
		result, err = a.DB.GroupAssetImpact(ctx, a.ES, actor, source, period)
	}
	switch {
	case errors.Is(err, governance.ErrDenied):
		httpapi.Fail(w, r, 403, "group_impact_forbidden", "当前账号无权查看集团关键资产影响")
	case errors.Is(err, governance.ErrMissing):
		httpapi.Fail(w, r, 404, "group_impact_not_shared", "所选期间没有可用的子公司关键资产影响授权")
	case errors.Is(err, store.ErrCoverageHistory):
		httpapi.Fail(w, r, 422, "group_impact_history_incomplete", "该公司在共享期间的资产历史不完整")
	case err != nil:
		httpapi.Fail(w, r, 503, "group_impact_unavailable", "未能核对集团关键资产影响，请重试")
	default:
		httpapi.JSON(w, 200, result)
	}
}
