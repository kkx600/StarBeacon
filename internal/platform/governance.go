package platform

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerGovernance(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/auth/oidc/status", a.oidcStatus)
	m.HandleFunc("POST /api/v1/auth/oidc/start", a.oidcStart)
	m.HandleFunc("GET /api/v1/auth/oidc/callback", a.oidcCallback)
	m.HandleFunc("GET /api/v1/governance/roles", a.Auth.Require(true, a.governanceRoles))
	m.HandleFunc("POST /api/v1/governance/roles", a.Auth.Require(true, a.saveGovernanceRole))
	m.HandleFunc("POST /api/v1/governance/role-assignments", a.Auth.Require(true, a.assignGovernanceRole))
	m.HandleFunc("GET /api/v1/governance/group-asset-grants", a.Auth.Require(true, a.groupGrants(store.RegisteredAssetGrants)))
	m.HandleFunc("POST /api/v1/governance/group-asset-grants", a.Auth.Require(true, a.changeGroupGrant(store.RegisteredAssetGrants)))
	m.HandleFunc("GET /api/v1/governance/group-risk-grants", a.Auth.Require(true, a.groupGrants(store.IncidentRiskGrants)))
	m.HandleFunc("POST /api/v1/governance/group-risk-grants", a.Auth.Require(true, a.changeGroupGrant(store.IncidentRiskGrants)))
	m.HandleFunc("GET /api/v1/governance/group-asset-impact-grants", a.Auth.Require(true, a.groupGrants(store.CriticalAssetImpactGrants)))
	m.HandleFunc("POST /api/v1/governance/group-asset-impact-grants", a.Auth.Require(true, a.changeGroupGrant(store.CriticalAssetImpactGrants)))
	m.HandleFunc("GET /api/v1/governance/group-operations-grants", a.Auth.Require(true, a.groupGrants(store.GroupOperationsGrants)))
	m.HandleFunc("POST /api/v1/governance/group-operations-grants", a.Auth.Require(true, a.changeGroupGrant(store.GroupOperationsGrants)))
	m.HandleFunc("GET /api/v1/governance/group-alert-grants", a.Auth.Require(true, a.groupGrants(store.GroupAlertGrants)))
	m.HandleFunc("POST /api/v1/governance/group-alert-grants", a.Auth.Require(true, a.changeGroupGrant(store.GroupAlertGrants)))
	m.HandleFunc("GET /api/v1/governance/oidc", a.Auth.Require(true, a.oidcDirectory))
	m.HandleFunc("POST /api/v1/governance/oidc/links", a.Auth.Require(true, a.saveOIDCLink))
	m.HandleFunc("POST /api/v1/governance/oidc/groups", a.Auth.Require(true, a.saveOIDCGroup))
	a.registerGovernanceServices(m)
	a.registerAuditArchives(m)
}

func (a *API) groupGrants(metric store.GroupGrantMetric) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		rows, err := a.DB.GroupGrants(r.Context(), httpapi.Principal(r), metric)
		if err != nil {
			governanceError(w, r, err)
			return
		}
		httpapi.JSON(w, 200, map[string]any{"items": rows})
	}
}

func (a *API) changeGroupGrant(metric store.GroupGrantMetric) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var input store.GroupGrantChange
		if httpapi.Decode(w, r, &input) != nil {
			governanceError(w, r, governance.ErrInput)
			return
		}
		row, err := a.DB.ChangeGroupGrant(r.Context(), httpapi.Principal(r), metric, input)
		if err != nil {
			governanceError(w, r, err)
			return
		}
		httpapi.JSON(w, 200, row)
	}
}

func governanceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, governance.ErrInput), errors.Is(err, accounts.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_governance", httpapi.InputReason(err, governance.ErrInput, "请核对身份、角色和权限配置"))
	case errors.Is(err, governance.ErrMissing), errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "governance_not_found", "身份或授权记录不存在")
	case errors.Is(err, governance.ErrDenied), errors.Is(err, accounts.ErrUnavailable):
		httpapi.Fail(w, r, 403, "governance_forbidden", "当前身份无此授权")
	case errors.Is(err, store.ErrConflict), errors.Is(err, accounts.ErrProtected):
		httpapi.Fail(w, r, 409, "governance_conflict", "记录已变化或必须保留本地管理员，请刷新后核对")
	default:
		httpapi.Fail(w, r, 503, "governance_unavailable", "身份与治理服务异常，请稍后重试")
	}
}

func (a *API) governanceRoles(w http.ResponseWriter, r *http.Request) {
	out, err := a.DB.GovernanceRoles(r.Context(), httpapi.Principal(r))
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) saveGovernanceRole(w http.ResponseWriter, r *http.Request) {
	var input governance.RoleChange
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	out, err := a.DB.SaveGovernanceRole(r.Context(), httpapi.Principal(r), input)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) assignGovernanceRole(w http.ResponseWriter, r *http.Request) {
	var input governance.Assignment
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	if err := a.DB.AssignGovernanceRole(r.Context(), httpapi.Principal(r), input); err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) oidcStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, map[string]bool{"enabled": a.OIDC != nil})
}

func (a *API) oidcStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.Auth.AllowLoginRequest(w, r) {
		return
	}
	var input struct {
		Tenant string `json:"tenant_id"`
		Next   string `json:"return_to"`
	}
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	location, state, err := a.OIDC.Begin(ctx, input.Tenant, input.Next)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	http.SetCookie(w, a.oidcCookie(state, int(governance.ChallengeAge/time.Second)))
	httpapi.JSON(w, 200, map[string]string{"url": location})
}

func (a *API) oidcCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: a.Auth.CookieName + "_oidc", Path: "/api/v1/auth/oidc/", HttpOnly: true, Secure: a.Auth.Secure,
		SameSite: http.SameSiteLaxMode, Value: value, MaxAge: maxAge}
}

func (a *API) oidcCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	failed := func() { http.Redirect(w, r, "/login?oidc=failed", http.StatusSeeOther) }
	flow := a.oidcCookie("", -1)
	cookie, err := r.Cookie(flow.Name)
	http.SetCookie(w, flow)
	if err != nil || a.DB == nil {
		failed()
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["state"]) != 1 || len(query["code"]) > 1 {
		failed()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	claims, err := a.OIDC.Complete(ctx, query.Get("state"), cookie.Value, query.Get("code"))
	if err != nil {
		if claims.Tenant != "" {
			if err = a.DB.AuditFederatedFailure(r.Context(), claims.Tenant); err != nil {
				httpapi.Fail(w, r, 503, "audit_unavailable", "暂时无法记录登录，请稍后重试")
				return
			}
		}
		failed()
		return
	}
	token, until, err := a.DB.FederatedLogin(r.Context(), claims.Tenant, claims.Issuer, claims.Subject, claims.Groups)
	if err != nil {
		failed()
		return
	}
	a.Auth.WriteSessionCookie(w, token, int(time.Until(until).Seconds()))
	http.Redirect(w, r, claims.ReturnPath, http.StatusSeeOther)
}

func (a *API) oidcDirectory(w http.ResponseWriter, r *http.Request) {
	actor := httpapi.Principal(r)
	out, err := a.DB.FederationDirectory(r.Context(), actor)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, struct {
		Issuer string `json:"issuer"`
		store.FederationDirectory
	}{Issuer: a.OIDC.Issuer(actor.TenantID), FederationDirectory: out})
}

func (a *API) saveOIDCLink(w http.ResponseWriter, r *http.Request) {
	var input governance.FederationLink
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	actor := httpapi.Principal(r)
	input.Issuer = a.OIDC.Issuer(actor.TenantID)
	if err := a.DB.SaveFederationLink(r.Context(), actor, input); err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) saveOIDCGroup(w http.ResponseWriter, r *http.Request) {
	var input governance.GroupMapping
	if httpapi.Decode(w, r, &input) != nil || a.OIDC.Issuer(httpapi.Principal(r).TenantID) == "" {
		governanceError(w, r, governance.ErrInput)
		return
	}
	if err := a.DB.SaveFederationGroup(r.Context(), httpapi.Principal(r), input); err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"ok": true})
}
