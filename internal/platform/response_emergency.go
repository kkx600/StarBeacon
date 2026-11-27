package platform

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
)

func emergencyFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, response.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_emergency_request", "请核对操作编号、请求键和撤销选项")
	case errors.Is(err, response.ErrPermission):
		httpapi.Fail(w, r, 403, "permission_denied", "当前账号没有应急控制权限")
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "应急操作不存在或不可查询")
	case errors.Is(err, response.ErrEmergencyStopped):
		httpapi.Fail(w, r, 409, "emergency_stopped", err.Error())
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "emergency_request_conflict", "原请求的撤销选项已变化，请核对记录")
	default:
		httpapi.Fail(w, r, 503, "emergency_unavailable", "应急控制服务异常，请刷新核对当前状态")
	}
}

func (a *API) responseEmergency(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	id, cursor := r.URL.Query().Get("id"), r.URL.Query().Get("cursor")
	if !incidentQuery(r, "id", "cursor", "limit") || id != "" && !contract.ValidID(id) ||
		cursor != "" && (id == "" || !contract.ValidID(cursor)) {
		emergencyFailure(w, r, response.ErrInput)
		return
	}
	if a.DB == nil {
		emergencyFailure(w, r, response.ErrUnavailable)
		return
	}
	out, err := a.DB.ResponseEmergency(r.Context(), httpapi.Principal(r), id, cursor, limit)
	if err != nil {
		emergencyFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) stopDeviceActions(w http.ResponseWriter, r *http.Request) {
	keys := r.Header.Values("Idempotency-Key")
	var input response.EmergencyStop
	if len(keys) != 1 || !contract.ValidID(keys[0]) || len(keys[0]) < 8 ||
		decodeAutomation(w, r, &input, "revoke_active") != nil || input.RevokeActive == nil {
		emergencyFailure(w, r, response.ErrInput)
		return
	}
	if a.DB == nil {
		emergencyFailure(w, r, response.ErrUnavailable)
		return
	}
	u := httpapi.Principal(r)
	out, err := a.DB.StopDeviceActions(r.Context(), u, keys[0], *input.RevokeActive)
	if err != nil {
		emergencyFailure(w, r, err)
		return
	}
	if out.RevokeActive && out.ResumedAt == nil {
		a.Wakeup.NotifyTenant(u.TenantID)
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) resumeDeviceActions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !contract.ValidID(id) || r.URL.RawQuery != "" || r.ContentLength != 0 {
		emergencyFailure(w, r, response.ErrInput)
		return
	}
	if a.DB == nil {
		emergencyFailure(w, r, response.ErrUnavailable)
		return
	}
	out, err := a.DB.ResumeDeviceActions(r.Context(), httpapi.Principal(r), id)
	if err != nil {
		emergencyFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}
