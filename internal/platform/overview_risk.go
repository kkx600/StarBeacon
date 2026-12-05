package platform

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) overviewRisk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q analytics.RiskQuery
	if httpapi.Decode(w, r, &q) != nil || !q.Normalize(time.Now()) {
		httpapi.Fail(w, r, 400, "invalid_risk_query", "事件风险统计的时间、范围或分页无效")
		return
	}
	u := httpapi.Principal(r)
	if !u.HasAccess(model.ObserveAccess) {
		httpapi.Fail(w, r, 403, "forbidden", "当前账号无权查看事件风险")
		return
	}
	if a.DB == nil || a.ES == nil {
		httpapi.Fail(w, r, 503, "risk_unavailable", "事件风险统计暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var key ed25519.PublicKey
	if len(a.Signer) == ed25519.PrivateKeySize {
		key = a.Signer.Public().(ed25519.PublicKey)
	}
	p, err := a.DB.IncidentRisk(ctx, a.ES, u, q, key)
	switch {
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "permission_changed", "事件风险的读取权限已变化")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "risk_changed", "范围或证据已变化，请刷新事件风险队列")
	case err != nil:
		httpapi.Fail(w, r, 503, "risk_unavailable", "事件风险统计未能完整返回，请重试")
	default:
		httpapi.JSON(w, 200, p)
	}
}
