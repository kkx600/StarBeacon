package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerResponseDeviceScopes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/response-device-scopes/{sensor}/{connector}", a.Auth.Require(true, a.responseDeviceScope))
	m.HandleFunc("PUT /api/v1/response-device-scopes/{sensor}/{connector}", a.Auth.Require(true, a.changeResponseDeviceScope))
}

func responseDeviceScopeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, response.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_response_device_scope", "请核对网络域、探针注册代次和范围修订")
	case errors.Is(err, response.ErrPermission):
		httpapi.Fail(w, r, 403, "response_device_scope_forbidden", "当前账号没有联动设备范围管理权限")
	case errors.Is(err, response.ErrDeviceScope), errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "response_device_scope_changed", "设备、网络域或范围修订已变更，请刷新后核对")
	default:
		operationError(w, r, err)
	}
}

func (a *API) responseDeviceScope(w http.ResponseWriter, r *http.Request) {
	if a.DB == nil || r.URL.RawQuery != "" {
		responseDeviceScopeError(w, r, response.ErrInput)
		return
	}
	result, err := a.DB.ResponseDeviceScope(r.Context(), httpapi.Principal(r), r.PathValue("sensor"), r.PathValue("connector"))
	if err != nil {
		responseDeviceScopeError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) changeResponseDeviceScope(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	fields := []string{"sensor_id", "registration_id", "connector_id", "device_id", "config_sha256", "network_domain", "observer_sensor_id", "observer_registration_id", "expected_revision"}
	if a.DB == nil || r.URL.RawQuery != "" || httpapi.Decode(w, r, &raw) != nil || contract.JSONFields(string(raw), fields, 8192) != nil {
		responseDeviceScopeError(w, r, response.ErrInput)
		return
	}
	var input response.DeviceScopeChange
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || input.SensorID != r.PathValue("sensor") || input.ConnectorID != r.PathValue("connector") {
		responseDeviceScopeError(w, r, response.ErrInput)
		return
	}
	result, err := a.DB.ChangeResponseDeviceScope(r.Context(), httpapi.Principal(r), input)
	if err != nil {
		responseDeviceScopeError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}
