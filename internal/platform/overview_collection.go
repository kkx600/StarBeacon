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

func (a *API) overviewCollection(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q analytics.CollectionQuery
	if httpapi.Decode(w, r, &q) != nil || !q.Normalize(time.Now()) {
		httpapi.Fail(w, r, 400, "invalid_collection_query", "证据采集异常的时间、分类或分页无效")
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "collection_unavailable", "暂时无法核对采集记录")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	page, err := a.DB.CollectionAnomalies(ctx, a.ES, httpapi.Principal(r), q)
	switch {
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "forbidden", "当前账号缺少租户探针观测权限")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "collection_changed", "期末采集异常清单已变化，请刷新")
	case err != nil:
		httpapi.Fail(w, r, 503, "collection_unavailable", "采集记录未能完整返回，请重试")
	default:
		httpapi.JSON(w, 200, page)
	}
}
