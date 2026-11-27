package platform

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestEmergencyEndpointsRejectInvalidInputAndUnavailableStorage(t *testing.T) {
	a := &API{}
	for _, tc := range []struct {
		handler            http.HandlerFunc
		url, body, key, id string
		status             int
	}{
		{a.responseEmergency, "/emergency?limit=20", "", "", "", 503},
		{a.responseEmergency, "/emergency?limit=1", "", "", "", 400},
		{a.responseEmergency, "/emergency?cursor=task_previous", "", "", "", 400},
		{a.responseEmergency, "/emergency?id=invalid/id", "", "", "", 400},
		{a.responseEmergency, "/emergency?id=emergency_valid&cursor=task_previous", "", "", "", 503},
		{a.stopDeviceActions, "/emergency", `{"revoke_active":false}`, "emergency_valid", "", 503},
		{a.stopDeviceActions, "/emergency", `{"revoke_active":true}`, "short", "", 400},
		{a.stopDeviceActions, "/emergency", `{"revoke_active":null}`, "emergency_valid", "", 400},
		{a.stopDeviceActions, "/emergency", `{"revoke_active":true,"revoke_active":false}`, "emergency_valid", "", 400},
		{a.stopDeviceActions, "/emergency?extra=1", `{"revoke_active":true}`, "emergency_valid", "", 400},
		{a.resumeDeviceActions, "/emergency/emergency_valid/resume", "", "", "emergency_valid", 503},
		{a.resumeDeviceActions, "/emergency/emergency_valid/resume", "{}", "", "emergency_valid", 400},
		{a.resumeDeviceActions, "/emergency/invalid/resume", "", "", "invalid/id", 400},
	} {
		request := httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body))
		request.SetPathValue("id", tc.id)
		if tc.body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if tc.key != "" {
			request.Header.Set("Idempotency-Key", tc.key)
		}
		rec := httptest.NewRecorder()
		tc.handler(rec, request)
		if rec.Code != tc.status {
			t.Errorf("%s %s 状态 %d，期望 %d：%s", tc.url, tc.body, rec.Code, tc.status, rec.Body.String())
		}
	}
}

func TestEmergencyFailureDistinguishesPermissionConflictAndStorage(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{response.ErrPermission, 403, "permission_denied"},
		{pgx.ErrNoRows, 404, "not_found"},
		{response.ErrEmergencyStopped, 409, "emergency_stopped"},
		{store.ErrConflict, 409, "emergency_request_conflict"},
		{errors.New("存储错误"), 503, "emergency_unavailable"},
	} {
		rec := httptest.NewRecorder()
		emergencyFailure(rec, httptest.NewRequest(http.MethodPost, "/emergency", nil), tc.err)
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.code) {
			t.Fatal("错误映射不符", rec.Code, rec.Body.String())
		}
	}
}
