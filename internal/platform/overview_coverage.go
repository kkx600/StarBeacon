package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/redis/go-redis/v9"
)

func (a *API) monitoringCoverage(w http.ResponseWriter, r *http.Request) {
	var q analytics.CoverageQuery
	if httpapi.Decode(w, r, &q) != nil || !q.Normalize(time.Now()) {
		httpapi.Fail(w, r, 400, "invalid_coverage", "覆盖率时间范围、组织、网络域或分页无效")
		return
	}
	u := httpapi.Principal(r)
	if !u.HasAccess(model.ObserveAccess) {
		httpapi.Fail(w, r, 403, "forbidden", "当前账号无权查看监测覆盖率")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result, err := a.assetCoverage(ctx, u, q)
	switch {
	case errors.Is(err, store.ErrCoverageHistory):
		httpapi.Fail(w, r, 422, "coverage_history_incomplete", store.ErrCoverageHistory.Error())
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "coverage_changed", "资产范围或观测已更新，请刷新覆盖率后查看明细")
	case errors.Is(err, errOverviewQuota):
		w.Header().Set("Retry-After", "60")
		httpapi.Fail(w, r, 429, "overview_quota_exceeded", "统计请求过于频繁，请稍后重试")
	case err != nil:
		httpapi.Fail(w, r, 503, "coverage_unavailable", "监测覆盖统计未能完整返回，请重试")
	default:
		httpapi.JSON(w, 200, result)
	}
}

func (a *API) assetCoverage(ctx context.Context, u model.Principal, q analytics.CoverageQuery) (analytics.CoveragePage, error) {
	var result analytics.CoveragePage
	if a.DB == nil || a.ES == nil {
		return result, analytics.ErrIncomplete
	}
	plan, err := a.DB.CoverageInventory(ctx, u, q)
	if err != nil {
		return result, err
	}
	scope := analytics.CoverageScope{Tenant: u.TenantID, Group: u.AssetScope(), Organization: q.OrganizationID, Domain: q.NetworkDomain}
	input, _ := json.Marshal([]any{analytics.CoverageDefinition, scope, q.Window, plan})
	key := "sb:overview:coverage:" + control.Digest(input)
	value, err, _ := a.overviewFlight.Do(key, func() (any, error) {
		var assets []analytics.CoverageAsset
		if a.Redis != nil {
			raw, err := a.Redis.Get(ctx, key).Bytes()
			if err == nil {
				if json.Unmarshal(raw, &assets) != nil || assets == nil || len(assets) != len(plan.Members) {
					return nil, analytics.ErrIncomplete
				}
				return assets, nil
			}
			if !errors.Is(err, redis.Nil) {
				return nil, err
			}
			quota := "sb:overview:coverage-quota:" + u.TenantID + ":" + time.Now().UTC().Format("200601021504")
			count, err := a.Redis.Eval(ctx, `local n=redis.call('INCR',KEYS[1]);if n==1 then redis.call('EXPIRE',KEYS[1],120) end;return n`, []string{quota}).Int64()
			if err != nil {
				return nil, err
			}
			if count > 30 {
				return nil, errOverviewQuota
			}
		}
		if err := a.ES.CoverageObservations(ctx, u.TenantID, plan, q.Window); err != nil {
			return nil, err
		}
		assets = make([]analytics.CoverageAsset, len(plan.Members))
		for i, m := range plan.Members {
			assets[i] = m.Asset
		}
		if a.Redis != nil {
			raw, err := json.Marshal(assets)
			if err != nil {
				return nil, err
			}
			if err := a.Redis.Set(ctx, key, raw, 15*time.Second).Err(); err != nil {
				return nil, err
			}
		}
		return assets, nil
	})
	if err != nil {
		return result, err
	}
	assets := value.([]analytics.CoverageAsset)
	result = analytics.CoveragePage{Definition: analytics.CoverageDefinition, Window: q.Window, Scope: scope, Total: len(assets), Page: q.Page, Limit: q.Limit}
	allWatermarks := true
	for i, item := range assets {
		member := plan.Members[i].Asset
		if item.ID != member.ID || item.Domain != member.Domain || item.OrganizationID != member.OrganizationID || item.Name != member.Name {
			return result, analytics.ErrIncomplete
		}
		switch item.State {
		case "observed":
			result.Observed++
		case "unseen":
			result.Unseen++
		case "unknown":
			result.Unknown++
		default:
			return result, analytics.ErrIncomplete
		}
		if item.Watermark == nil {
			allWatermarks = false
		} else if result.Watermark == nil || result.Watermark.After(*item.Watermark) {
			result.Watermark = item.Watermark
		}
	}
	if !allWatermarks {
		result.Watermark = nil
	}
	raw, _ := json.Marshal([]any{key, assets})
	result.Snapshot = control.Digest(raw)
	if q.Snapshot != "" && q.Snapshot != result.Snapshot {
		return result, store.ErrConflict
	}
	offset := min((q.Page-1)*q.Limit, len(assets))
	result.Items = assets[offset:min(offset+q.Limit, len(assets))]
	return result, nil
}
