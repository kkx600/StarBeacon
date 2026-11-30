package platform

import (
	"net/http"

	"github.com/kkx600/StarBeacon/internal/httpapi"
)

func (a *API) requireIncidentAccess(next http.HandlerFunc) http.HandlerFunc {
	return a.Auth.Require(false, func(w http.ResponseWriter, r *http.Request) {
		if !httpapi.Principal(r).CanInvestigateIncidents() {
			httpapi.Fail(w, r, 403, "forbidden", "当前账号缺少事件调查权限")
			return
		}
		next(w, r)
	})
}
