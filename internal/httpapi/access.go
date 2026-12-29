package httpapi

import (
	"net/http"
	"strings"

	"github.com/kkx600/StarBeacon/internal/model"
)

func hasRoutePrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func allowedPlatformRoute(user model.Principal, r *http.Request) bool {
	if user.Access == nil || user.Role == "admin" {
		return true
	}
	pattern := r.Pattern
	if _, template, ok := strings.Cut(pattern, " "); ok {
		pattern = template
	}
	path := strings.TrimPrefix(pattern, "/api/v1")
	switch path {
	case "/auth/me", "/auth/logout":
		return true
	case "/auth/account", "/auth/password":
		return !user.Federated
	case "/overview/asset-impact", "/overview/incident-risk", "/overview/coverage", "/alerts/search", "/traffic/search", "/search/fields", "/search/validate", "/traffic/fields":
		return user.HasAccess(model.ObserveAccess)
	case "/inventory/{kind}", "/inventory/{kind}/{id}", "/inventory/{kind}/{id}/history":
		return user.HasAccess(model.ObserveAccess) && (user.AssetScope() == "" || r.PathValue("kind") == "assets")
	}
	if user.AssetScope() != "" {
		return false
	}
	switch {
	case path == "/alerts/export" || path == "/traffic/export":
		return user.HasAccess(model.ExportAccess)
	case hasRoutePrefix(path, "/incidents"), path == "/overview/overdue-tasks", path == "/alerts/groups", path == "/alerts/assign",
		path == "/alerts/{id}/assessment", path == "/alerts/{id}/assessment/history":
		return user.HasAccess(model.IncidentAccess)
	case strings.HasPrefix(path, "/decision-"), hasRoutePrefix(path, "/playbooks"),
		hasRoutePrefix(path, "/playbook-runs"), hasRoutePrefix(path, "/alert-triage"), strings.HasSuffix(path, "/triage"):
		return user.HasAccess(model.DecisionAccess)
	case path == "/overview", hasRoutePrefix(path, "/overview/group-risk"), hasRoutePrefix(path, "/overview/group-asset-impact"),
		hasRoutePrefix(path, "/overview/group-operations"), hasRoutePrefix(path, "/overview/group-alerts"), path == "/overview/collection-anomalies", hasRoutePrefix(path, "/sensors"), hasRoutePrefix(path, "/sensor-groups"),
		hasRoutePrefix(path, "/saved-searches"), hasRoutePrefix(path, "/traffic"), hasRoutePrefix(path, "/inventory"),
		hasRoutePrefix(path, "/rule-packages"), hasRoutePrefix(path, "/application-rules"),
		hasRoutePrefix(path, "/correlation-rules"), path == "/alerts/{id}/explanation", path == "/alerts/{id}/watchlist-hits":
		return user.HasAccess(model.ObserveAccess)
	default:
		return false
	}
}
