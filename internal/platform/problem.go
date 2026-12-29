package platform

import (
	"errors"
	"net/http"

	"github.com/kkx600/StarBeacon/internal/httpapi"
)

// problem 是可以直接说明给调用方的失败原因，页面接口和 MCP 共用。
type problem struct {
	status        int
	code, message string
	retryAfter    string
}

func (p problem) Error() string { return p.message }

func writeProblem(w http.ResponseWriter, r *http.Request, err error) bool {
	var p problem
	if !errors.As(err, &p) {
		return false
	}
	if p.retryAfter != "" {
		w.Header().Set("Retry-After", p.retryAfter)
	}
	httpapi.Fail(w, r, p.status, p.code, p.message)
	return true
}

func (a *API) modelsReady() bool {
	return a.Jobs != nil && a.Vault != nil && (a.JobsReady == nil || a.JobsReady())
}
