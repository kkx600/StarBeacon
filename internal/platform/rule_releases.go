package platform

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerRuleReleases(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/rule-releases", a.Auth.Require(true, a.ruleReleases))
	m.HandleFunc("POST /api/v1/rule-releases", a.Auth.Require(true, a.createRuleRelease))
	m.HandleFunc("GET /api/v1/rule-releases/{id}/deployments", a.Auth.Require(true, a.ruleReleaseDeployments))
}

func ruleReleaseFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrRuleReleaseTargets):
		httpapi.Fail(w, r, http.StatusConflict, "no_rule_release_targets", err.Error())
	case errors.Is(err, rulepolicy.ErrPolicy):
		httpapi.Fail(w, r, http.StatusBadRequest, "invalid_rule_policy", err.Error())
	default:
		ruleSyncFailure(w, r, err)
	}
}

func (a *API) ruleReleases(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	if !incidentQuery(r, "cursor", "limit") {
		ruleReleaseFailure(w, r, rulesync.ErrInput)
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, http.StatusServiceUnavailable, "rule_release_unavailable", "规则发布暂不可用")
		return
	}
	page, err := a.DB.RuleReleases(r.Context(), httpapi.Principal(r), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		ruleReleaseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, page)
}

func (a *API) ruleReleaseDeployments(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	if !incidentQuery(r, "cursor", "limit") {
		ruleReleaseFailure(w, r, rulesync.ErrInput)
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, http.StatusServiceUnavailable, "rule_release_unavailable", "规则发布暂不可用")
		return
	}
	page, err := a.DB.RuleReleaseDeployments(r.Context(), httpapi.Principal(r), r.PathValue("id"), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		ruleReleaseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, page)
}

func (a *API) createRuleRelease(w http.ResponseWriter, r *http.Request) {
	var input store.RuleReleaseRequest
	var raw bytes.Buffer
	r.Body = io.NopCloser(io.TeeReader(r.Body, &raw))
	if httpapi.Decode(w, r, &input) != nil || r.URL.RawQuery != "" ||
		contract.JSONFields(raw.String(), []string{"package_id", "package_revision", "positive_sample_id", "negative_sample_id", "quality", "drop_bps", "increase_bps", "duration_seconds", "min_packets", "observation_seconds", "triggers", "alert_ratio", "min_alerts"}, 8192) != nil || input.Quality != nil && !input.Quality.Valid() {
		ruleReleaseFailure(w, r, rulesync.ErrInput)
		return
	}
	if a.DB == nil || len(a.Signer) != ed25519.PrivateKeySize || a.Samples == nil {
		httpapi.Fail(w, r, http.StatusServiceUnavailable, "rule_release_unavailable", "规则发布执行服务暂不可用")
		return
	}
	release, err := a.DB.CreateRuleRelease(r.Context(), httpapi.Principal(r), input, r.Header.Get("Idempotency-Key"), httpapi.RequestID(r))
	if err != nil {
		ruleReleaseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusAccepted, release)
}
