package platform

import (
	"net/http"
	"path/filepath"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/upgrade"
	"github.com/kkx600/StarBeacon/internal/upgradeapi"
)

// collectorDesk 保存准备分发的采集器升级包，与平台自己的升级包分开。
func (a *API) collectorDesk() upgrade.Desk {
	desk := a.Upgrades
	if desk.Inbox != "" {
		desk.Inbox = filepath.Join(filepath.Dir(desk.Inbox), "collector-upgrade")
	}
	return desk
}

func (a *API) registerUpgrades(m *http.ServeMux) {
	upgradeapi.Handler{Desk: a.Upgrades, Product: upgrade.ProductPlatform, Audit: func(r *http.Request, action, target string) error {
		return a.DB.AuditSensorConsole(r.Context(), httpapi.Principal(r), "platform.upgrade."+action, target, httpapi.RequestID(r))
	}}.Register(m, "/api/v1/upgrade/platform", a.Auth.Require)
	m.HandleFunc("GET /api/v1/upgrade/collectors", a.Auth.Require(true, a.collectorPackage))
	m.HandleFunc("PUT /api/v1/upgrade/collectors/package", a.Auth.Require(true, a.receiveCollectorPackage))
	m.HandleFunc("DELETE /api/v1/upgrade/collectors/package", a.Auth.Require(true, a.discardCollectorPackage))
	m.HandleFunc("GET /api/v1/upgrade-rollouts", a.Auth.Require(true, a.upgradeRollouts))
	m.HandleFunc("GET /api/v1/upgrade-rollouts/{id}", a.Auth.Require(true, a.upgradeRollout))
	m.HandleFunc("POST /api/v1/upgrade-rollouts", a.Auth.Require(true, a.createUpgradeRollout))
	m.HandleFunc("POST /api/v1/upgrade-rollouts/{id}/stop", a.Auth.Require(true, a.stopUpgradeRollout))
}

func (a *API) collectorPackage(w http.ResponseWriter, r *http.Request) {
	reason, key := upgradeapi.Available(a.collectorDesk())
	out := map[string]any{"enabled": reason == "", "reason": reason, "key_id": key, "package": nil}
	if reason == "" {
		if summary, err := a.collectorDesk().Uploaded(); err == nil {
			out["package"] = summary
		}
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) auditCollectorPackage(w http.ResponseWriter, r *http.Request, action, target string) bool {
	if reason, _ := upgradeapi.Available(a.collectorDesk()); reason != "" {
		httpapi.Fail(w, r, 409, "upgrade_unavailable", reason)
		return false
	}
	if err := a.DB.AuditSensorConsole(r.Context(), httpapi.Principal(r), "sensor.upgrade."+action, target, httpapi.RequestID(r)); err != nil {
		operationError(w, r, err)
		return false
	}
	return true
}

func (a *API) receiveCollectorPackage(w http.ResponseWriter, r *http.Request) {
	if a.auditCollectorPackage(w, r, "upload", upgrade.ProductCollector) {
		upgradeapi.Receive(w, r, a.collectorDesk(), upgrade.ProductCollector)
	}
}

func (a *API) discardCollectorPackage(w http.ResponseWriter, r *http.Request) {
	if !a.auditCollectorPackage(w, r, "discard", upgrade.ProductCollector) {
		return
	}
	if err := a.collectorDesk().Discard(); err != nil {
		upgradeapi.Reject(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
