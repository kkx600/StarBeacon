package platform

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func decisionResponseFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, response.ErrEmergencyStopped):
		httpapi.Fail(w, r, 409, "emergency_stopped", err.Error())
	case errors.Is(err, decision.ErrApprovals):
		httpapi.Fail(w, r, 409, "decision_approval_conflict", err.Error())
	case errors.Is(err, decision.ErrNotTurn):
		httpapi.Fail(w, r, 403, "approval_not_assigned", err.Error())
	case errors.Is(err, decision.ErrPlanClosed):
		httpapi.Fail(w, r, 409, "decision_plan_closed", err.Error())
	case errors.Is(err, watchlist.ErrProtected):
		httpapi.Fail(w, r, 409, "response_target_protected", "目标在当前保护范围内，请核对名单和资产绑定")
	case errors.Is(err, response.ErrDeviceScope):
		httpapi.Fail(w, r, 409, "response_device_scope_changed", err.Error())
	case errors.Is(err, response.ErrHostBinding):
		httpapi.Fail(w, r, 409, "response_host_binding_changed", err.Error())
	case errors.Is(err, decision.ErrInput), errors.Is(err, response.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_decision_response", "请确认原评估、探针、联动设备、期限及处置依据")
	case errors.Is(err, decision.ErrSource), errors.Is(err, store.ErrAlertIdentity):
		httpapi.Fail(w, r, 409, "decision_response_source_changed", "评估、当前策略或告警材料已变化，未授权处置，请刷新后重新评估")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "decision_response_conflict", "原评估已有处置记录，或请求输入、探针注册及在途任务已变化，请核对原记录")
	case errors.Is(err, response.ErrUnavailable):
		httpapi.Fail(w, r, 409, "response_device_unavailable", "探针或联动设备尚未就绪，请刷新后核对")
	case errors.Is(err, gatewayblock.ErrIneligible):
		httpapi.Fail(w, r, 409, "gateway_block_ineligible", "请核对网关策略、原告警的确认结果与观测时限")
	case errors.Is(err, response.ErrQuota), errors.Is(err, decision.ErrQuota), errors.Is(err, gatewayblock.ErrLimit):
		httpapi.Fail(w, r, 429, "response_quota_exhausted", err.Error())
	case errors.Is(err, response.ErrPermission), errors.Is(err, decision.ErrPermission):
		httpapi.Fail(w, r, 403, "decision_response_forbidden", "当前账号或策略不满足人工处置确认条件，请核对账号状态和运行模式")
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "本人评估、研判或探针不存在、已到期或不可访问")
	default:
		httpapi.Fail(w, r, 503, "decision_response_unavailable", "处置确认服务异常。提交结果未知时，请保留原请求键并核对原提交")
	}
}

func (a *API) decisionResponse(w http.ResponseWriter, r *http.Request) {
	if !contract.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
		decisionResponseFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	record, err := a.DB.DecisionResponse(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		decisionResponseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"item": record})
}

func (a *API) decisionResponseApprovals(w http.ResponseWriter, r *http.Request) {
	if !contract.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
		decisionResponseFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	progress, err := a.DB.DecisionResponseApprovals(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		decisionResponseFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, progress)
}

func (a *API) createDecisionResponse(w http.ResponseWriter, r *http.Request) {
	keys := r.Header.Values("Idempotency-Key")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	var input decision.ResponseRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	fields := []string{"evaluation_sha256", "sensor_id", "registration_id", "connector_id", "config_sha256", "ttl_seconds", "reason", "confirmed", "asset", "asset_id", "asset_revision", "channel"}
	if err != nil || r.URL.RawQuery != "" || !contract.ValidID(r.PathValue("id")) || len(keys) != 1 || !contract.ValidID(keys[0]) || len(keys[0]) < 8 || contract.JSONFields(string(raw), fields, 8192) != nil || decoder.Decode(&input) != nil || input.Validate() != nil {
		decisionResponseFailure(w, r, decision.ErrInput)
		return
	}
	if !a.decisionReady(w, r) {
		return
	}
	u := httpapi.Principal(r)
	prior, err := a.DB.ExistingDecisionResponse(r.Context(), u, r.PathValue("id"), keys[0], input)
	if err == nil {
		httpapi.JSON(w, 200, prior)
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		decisionResponseFailure(w, r, err)
		return
	}
	if a.ES == nil || input.Channel != decision.NotifyResponse && len(a.Signer) != ed25519.PrivateKeySize {
		decisionResponseFailure(w, r, errors.New("告警材料或签名服务未就绪"))
		return
	}
	evaluation, err := a.DB.DecisionEvaluation(r.Context(), u, r.PathValue("id"))
	if err != nil {
		decisionResponseFailure(w, r, err)
		return
	}
	work, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	alert, err := a.decisionAlert(work, u.TenantID, evaluation.Result)
	if err != nil {
		decisionResponseFailure(w, r, err)
		return
	}
	evidence, err := triage.Freeze(alert)
	if err != nil {
		decisionResponseFailure(w, r, decision.ErrSource)
		return
	}
	record, pending, err := a.DB.SubmitDecisionResponse(r.Context(), u, r.PathValue("id"), keys[0], input, evidence, a.Signer, &alert)
	if err != nil {
		decisionResponseFailure(w, r, err)
		return
	}
	if pending != nil {
		httpapi.JSON(w, 200, map[string]any{"approval": pending})
		return
	}
	if a.Wakeup != nil {
		if record.TaskID != "" {
			a.Wakeup.Notify(u.TenantID, input.SensorID)
		} else if record.Channel != nil && record.Channel.Action == decision.BlockConnection {
			a.Wakeup.Notify(u.TenantID, alert.SensorID)
		}
	}
	httpapi.JSON(w, 202, record)
}
