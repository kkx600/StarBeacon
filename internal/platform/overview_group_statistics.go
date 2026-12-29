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
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

// groupMetric 是集团按统计期间逐家核对的一类数量。code 是错误码前缀。
type groupMetric struct {
	code, title string
	sources     func(*API, context.Context, model.Principal, time.Time) ([]store.GroupStatisticSource, error)
	read        func(*API, context.Context, model.Principal, string, analytics.Window) (any, error)
}

var groupOperations = groupMetric{"group_operations", "集团运营汇总", func(a *API, ctx context.Context, actor model.Principal, end time.Time) ([]store.GroupStatisticSource, error) {
	return a.DB.GroupOperationsSources(ctx, actor, end)
}, func(a *API, ctx context.Context, actor model.Principal, source string, w analytics.Window) (any, error) {
	return a.DB.GroupOperations(ctx, a.ES, actor, source, w)
}}

var groupAlerts = groupMetric{"group_alerts", "集团告警汇总", func(a *API, ctx context.Context, actor model.Principal, end time.Time) ([]store.GroupStatisticSource, error) {
	return a.DB.GroupAlertSources(ctx, actor, end)
}, func(a *API, ctx context.Context, actor model.Principal, source string, w analytics.Window) (any, error) {
	return a.DB.GroupAlerts(ctx, a.ES, actor, source, w)
}}

// groupStatistic 不带子公司编号时返回已授权的清单，带编号时核对一家。授权每次请求单独核对。
func (a *API) groupStatistic(metric groupMetric) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var period analytics.Window
		source := r.PathValue("source")
		if httpapi.Decode(w, r, &period) != nil || period.Validate() != nil || period.Start.Year() < 2000 || period.End.After(time.Now()) || (source != "" && !contract.ValidID(source)) {
			httpapi.Fail(w, r, 400, "invalid_"+metric.code, "请选择有效的子公司和已发生的统计期间")
			return
		}
		if a.DB == nil {
			httpapi.Fail(w, r, 503, metric.code+"_unavailable", metric.title+"暂不可用")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		period.Start, period.End = period.Start.UTC(), period.End.UTC()
		actor := httpapi.Principal(r)
		var result any
		var err error
		if source == "" {
			items, e := metric.sources(a, ctx, actor, period.End)
			result, err = map[string]any{"window": period, "items": items}, e
		} else {
			result, err = metric.read(a, ctx, actor, source, period)
		}
		switch {
		case errors.Is(err, governance.ErrDenied):
			httpapi.Fail(w, r, 403, metric.code+"_forbidden", "当前账号无权查看"+metric.title)
		case errors.Is(err, governance.ErrMissing):
			httpapi.Fail(w, r, 404, metric.code+"_not_shared", "该统计时点没有可用的子公司授权")
		case err != nil:
			httpapi.Fail(w, r, 503, metric.code+"_unavailable", "未能核对"+metric.title+"，请重试")
		default:
			httpapi.JSON(w, 200, result)
		}
	}
}
