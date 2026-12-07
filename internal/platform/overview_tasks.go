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

func (a *API) overviewOverdueTasks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q analytics.OverdueTasksQuery
	if httpapi.Decode(w, r, &q) != nil || !q.Normalize(time.Now()) {
		httpapi.Fail(w, r, 400, "invalid_overdue_query", "逾期任务的时间或分页无效")
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "overdue_unavailable", "逾期任务统计暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	page, err := a.DB.OverdueTasks(ctx, httpapi.Principal(r), q)
	switch {
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "forbidden", "当前账号缺少事件调查权限")
	case errors.Is(err, store.ErrTaskHistoryIncomplete):
		httpapi.Fail(w, r, 422, "task_history_incomplete", "任务修订不完整，无法还原该期末的逾期清单")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "overdue_changed", "期末任务清单已变化，请刷新")
	case err != nil:
		httpapi.Fail(w, r, 503, "overdue_unavailable", "逾期任务统计未能完整返回，请重试")
	default:
		httpapi.JSON(w, 200, page)
	}
}
