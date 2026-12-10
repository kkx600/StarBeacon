package platform

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/httpapi"
)

func (a *API) overviewGroupRisk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var input struct {
		AsOf time.Time `json:"as_of"`
	}
	source := r.PathValue("source")
	if httpapi.Decode(w, r, &input) != nil || input.AsOf.Year() < 2000 || input.AsOf.After(time.Now()) || (source != "" && !contract.ValidID(source)) {
		httpapi.Fail(w, r, 400, "invalid_group_risk", "请选择有效的子公司和已发生的统计时点")
		return
	}
	if a.DB == nil || (source != "" && a.ES == nil) {
		httpapi.Fail(w, r, 503, "group_risk_unavailable", "集团风险统计暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	actor, end := httpapi.Principal(r), input.AsOf.UTC()
	var result any
	var err error
	if source == "" {
		items, e := a.DB.GroupRiskSources(ctx, actor, end)
		result, err = map[string]any{"as_of": end, "items": items}, e
	} else {
		var key ed25519.PublicKey
		if len(a.Signer) == ed25519.PrivateKeySize {
			key = a.Signer.Public().(ed25519.PublicKey)
		}
		result, err = a.DB.GroupRiskAt(ctx, a.ES, actor, source, end, key)
	}
	switch {
	case errors.Is(err, governance.ErrDenied):
		httpapi.Fail(w, r, 403, "group_risk_forbidden", "当前账号无权查看集团风险汇总")
	case errors.Is(err, governance.ErrMissing):
		httpapi.Fail(w, r, 404, "group_risk_not_shared", "该统计时点没有可用的子公司风险授权")
	case err != nil:
		httpapi.Fail(w, r, 503, "group_risk_unavailable", "未能核对集团风险统计，请重试")
	default:
		httpapi.JSON(w, 200, result)
	}
}
