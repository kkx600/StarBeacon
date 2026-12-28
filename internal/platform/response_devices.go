package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerResponseDevices(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/response-devices", a.Auth.Require(true, a.responseDevices))
	m.HandleFunc("POST /api/v1/response-devices", a.Auth.Require(true, a.saveResponseDevice))
	m.HandleFunc("DELETE /api/v1/response-devices/{id}", a.Auth.Require(true, a.removeResponseDevice))
	m.HandleFunc("POST /api/v1/response-devices/{id}/switch", a.Auth.Require(true, a.switchResponseExecutor))
}

func responseDeviceFailure(w http.ResponseWriter, r *http.Request, err error) {
	var problem store.ResponseDeviceProblem
	switch {
	case errors.As(err, &problem):
		httpapi.Fail(w, r, 400, "invalid_response_device", problem.Error())
	case errors.Is(err, store.ErrDeviceBusy), errors.Is(err, store.ErrExecutorBusy):
		httpapi.Fail(w, r, 409, "response_device_busy", err.Error())
	case errors.Is(err, secrets.ErrUnavailable):
		httpapi.Fail(w, r, 503, "credential_key_unavailable", "平台没有配置凭据密钥，或已保存的凭据无法解密")
	case errors.Is(err, response.ErrPermission):
		httpapi.Fail(w, r, 403, "response_devices_forbidden", "当前账号无权管理联动设备")
	default:
		operationError(w, r, err)
	}
}

func (a *API) responseDeviceStore(w http.ResponseWriter, r *http.Request) bool {
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "response_devices_unavailable", "联动设备配置暂时无法读取，请稍后重试")
	}
	return a.DB != nil
}

func (a *API) responseDevices(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		responseDeviceFailure(w, r, store.ResponseDeviceProblem("查询参数无效"))
		return
	}
	if !a.responseDeviceStore(w, r) {
		return
	}
	items, err := a.DB.ResponseDevices(r.Context(), httpapi.Principal(r))
	if err != nil {
		responseDeviceFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items})
}

func (a *API) saveResponseDevice(w http.ResponseWriter, r *http.Request) {
	var change store.ResponseDeviceChange
	if httpapi.Decode(w, r, &change) != nil || r.URL.RawQuery != "" {
		responseDeviceFailure(w, r, store.ResponseDeviceProblem("设备配置格式不正确"))
		return
	}
	if !a.responseDeviceStore(w, r) {
		return
	}
	out, err := a.DB.SaveResponseDevice(r.Context(), httpapi.Principal(r), a.Vault, change, httpapi.RequestID(r))
	if err != nil {
		responseDeviceFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) removeResponseDevice(w http.ResponseWriter, r *http.Request) {
	revision, err := strconv.ParseInt(r.URL.Query().Get("revision"), 10, 64)
	if err != nil || len(r.URL.Query()) != 1 || !contract.ValidID(r.PathValue("id")) {
		responseDeviceFailure(w, r, store.ResponseDeviceProblem("设备编号或修订无效"))
		return
	}
	if !a.responseDeviceStore(w, r) {
		return
	}
	if err := a.DB.RemoveResponseDevice(r.Context(), httpapi.Principal(r), r.PathValue("id"), revision, httpapi.RequestID(r)); err != nil {
		responseDeviceFailure(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) switchResponseExecutor(w http.ResponseWriter, r *http.Request) {
	var input struct {
		SensorID string `json:"sensor_id"`
	}
	if httpapi.Decode(w, r, &input) != nil || r.URL.RawQuery != "" || !contract.ValidID(r.PathValue("id")) || !contract.ValidID(input.SensorID) {
		responseDeviceFailure(w, r, store.ResponseDeviceProblem("设备或采集器编号无效"))
		return
	}
	if !a.responseDeviceStore(w, r) {
		return
	}
	out, err := a.DB.SwitchResponseExecutor(r.Context(), httpapi.Principal(r), r.PathValue("id"), input.SensorID, httpapi.RequestID(r))
	if err != nil {
		responseDeviceFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

// RunResponseDevices 把设备配置同步给执行采集器，并在执行采集器故障时换台，直到平台停止。
func (a *API) RunResponseDevices(ctx context.Context, interval time.Duration) {
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := a.sweepResponseDevices(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("联动设备没有全部同步", "error", err)
		}
	}
}

func (a *API) sweepResponseDevices(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var failures error
	for after := ""; ; {
		tenants, err := a.DB.NotificationTenants(ctx, after)
		if err != nil || len(tenants) == 0 {
			return errors.Join(failures, err)
		}
		for _, tenant := range tenants {
			after = tenant
			failures = errors.Join(failures, a.DB.SweepResponseExecutors(ctx, tenant))
			syncs, err := a.DB.ResponseDeviceSyncs(ctx, tenant, a.Vault)
			failures = errors.Join(failures, err)
			for _, item := range syncs {
				failures = errors.Join(failures, a.syncResponseDevices(ctx, item))
			}
		}
	}
}

func (a *API) syncResponseDevices(ctx context.Context, item store.DeviceSync) error {
	tunnel := a.Consoles.Tunnel(item.Tenant, item.SensorID)
	// 通道可能由另一个平台进程持有，由它同步。
	if tunnel == nil || tunnel.RegistrationID != item.RegistrationID {
		return nil
	}
	body, err := json.Marshal(item.Bundle)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	call := collectorCall{api: a, tunnel: tunnel, grant: console.Grant{TenantID: item.Tenant, SensorID: item.SensorID, RegistrationID: item.RegistrationID, Username: "设备同步"}}
	message := ""
	if problem := call.do(ctx, "PUT", "response-devices", "application/json", bytes.NewReader(body), int64(len(body)), nil); problem != nil {
		message = problem.message
	}
	return a.DB.SaveResponseDeviceSync(ctx, item.Tenant, item.SensorID, message)
}
