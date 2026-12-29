package platform

import (
	"errors"
	"io"
	"net/http"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func (a *API) createResponseTask(w http.ResponseWriter, r *http.Request) {
	if len(a.Signer) == 0 {
		httpapi.Fail(w, r, 503, "signer_unavailable", "平台任务签名密钥未配置")
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !contract.ValidID(keys[0]) || len(keys[0]) < 8 {
		httpapi.Fail(w, r, 400, "idempotency_key_required", "需要唯一的 8–64 字符规范请求键")
		return
	}
	if r.URL.RawQuery != "" || !contract.ValidID(r.PathValue("id")) {
		httpapi.Fail(w, r, 400, "invalid_request", "联动任务不接受查询参数，探针标识须为规范格式")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	input, inputErr := response.ReadRequest(raw)
	if err != nil || inputErr != nil {
		httpapi.Fail(w, r, 400, "invalid_response_request", "请选择联动设备、目标、期限和操作依据。回读或解除须引用原任务")
		return
	}
	u := httpapi.Principal(r)
	id, err := a.DB.CreateResponseTask(r.Context(), u, r.PathValue("id"), keys[0], input, a.Signer)
	if err != nil {
		responseFailure(w, r, err)
		return
	}
	if a.Wakeup != nil {
		a.Wakeup.Notify(u.TenantID, r.PathValue("id"))
	}
	httpapi.JSON(w, 202, map[string]string{"id": id})
}

func responseFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case writeProblem(w, r, err):
	case errors.Is(err, response.ErrEmergencyStopped):
		httpapi.Fail(w, r, 409, "emergency_stopped", err.Error())
	case errors.Is(err, watchlist.ErrProtected):
		httpapi.Fail(w, r, 409, "response_target_protected", "目标在当前保护范围内，请核对名单和资产绑定")
	case errors.Is(err, response.ErrDeviceScope):
		httpapi.Fail(w, r, 409, "response_device_scope_changed", err.Error())
	case errors.Is(err, response.ErrHostBinding):
		httpapi.Fail(w, r, 409, "response_host_binding_changed", err.Error())
	case errors.Is(err, response.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_response_request", err.Error())
	case errors.Is(err, decision.ErrApprovers):
		httpapi.Fail(w, r, 409, "approver_unavailable", "没有其他人可以审批，请在“系统设置 > 自动处置”中核对审批人")
	case errors.Is(err, decision.ErrNotTurn):
		httpapi.Fail(w, r, 403, "approval_not_assigned", err.Error())
	case errors.Is(err, store.ErrOwnRequest):
		httpapi.Fail(w, r, 403, "own_request", err.Error())
	case errors.Is(err, store.ErrRequestClosed):
		httpapi.Fail(w, r, 409, "response_request_closed", err.Error())
	case errors.Is(err, store.ErrRequester):
		httpapi.Fail(w, r, 409, "response_requester_changed", err.Error())
	case errors.Is(err, response.ErrPermission), errors.Is(err, decision.ErrPermission):
		httpapi.Fail(w, r, 403, "permission_denied", response.ErrPermission.Error())
	case errors.Is(err, response.ErrQuota):
		httpapi.Fail(w, r, 429, "response_quota_exhausted", err.Error())
	case errors.Is(err, response.ErrUnavailable):
		httpapi.Fail(w, r, 409, "response_device_unavailable", "探针或联动设备尚未就绪，或授权已变化，请刷新后核对")
	default:
		operationError(w, r, err)
	}
}

func (a *API) registerResponseRequests(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/response-requests", a.requireDecisionPolicyAccess(a.responseRequests))
	m.HandleFunc("POST /api/v1/response-requests/{id}/decision", a.requireDecisionPolicyAccess(a.decideResponseRequest))
}

func (a *API) responseRequests(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		httpapi.Fail(w, r, 400, "invalid_request", "处置申请列表不接受查询参数")
		return
	}
	items, err := a.DB.ResponseRequests(r.Context(), httpapi.Principal(r))
	if err != nil {
		responseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items})
}

func (a *API) decideResponseRequest(w http.ResponseWriter, r *http.Request) {
	if len(a.Signer) == 0 {
		httpapi.Fail(w, r, 503, "signer_unavailable", "平台任务签名密钥未配置")
		return
	}
	var input store.ResponseRequestDecision
	if !contract.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil || !input.Valid() {
		httpapi.Fail(w, r, 400, "invalid_response_request", "请选择同意、驳回或撤回。驳回须填写原因")
		return
	}
	u := httpapi.Principal(r)
	result, err := a.DB.DecideResponseRequest(r.Context(), u, r.PathValue("id"), input, a.Signer)
	if err != nil {
		responseFailure(w, r, err)
		return
	}
	if result.State == "issued" && a.Wakeup != nil {
		a.Wakeup.Notify(u.TenantID, result.SensorID)
	}
	httpapi.JSON(w, 200, result)
}
