package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) assetImpact(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q analytics.ImpactQuery
	if httpapi.Decode(w, r, &q) != nil || !q.Normalize(time.Now()) {
		httpapi.Fail(w, r, 400, "invalid_impact_query", "关键资产统计的时间、范围或分页无效")
		return
	}
	u := httpapi.Principal(r)
	if !u.HasAccess(model.ObserveAccess) {
		httpapi.Fail(w, r, 403, "forbidden", "当前账号无权查看关键资产影响")
		return
	}
	if a.DB == nil || a.ES == nil {
		httpapi.Fail(w, r, 503, "impact_unavailable", "关键资产影响统计暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	page, err := a.DB.AssetImpact(ctx, a.ES, u, q)
	switch {
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "permission_changed", "关键资产读取权限已变化")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "impact_changed", "资产范围或证据已变化，请刷新")
	case errors.Is(err, store.ErrCoverageHistory):
		httpapi.Fail(w, r, 422, "impact_history_incomplete", "选定期间的资产登记历史不完整，请选择较近的时间范围")
	case err != nil:
		httpapi.Fail(w, r, 503, "impact_unavailable", "关键资产影响统计未能完整返回，请重试")
	default:
		httpapi.JSON(w, 200, page)
	}
}
