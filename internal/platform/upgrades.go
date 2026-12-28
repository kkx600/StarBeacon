package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"time"

	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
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
	m.HandleFunc("POST /api/v1/upgrade/collectors/{id}", a.Auth.Require(true, a.upgradeCollector))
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

// upgradeCollector 把升级包经加密管理通道交给一台采集器并提交升级。采集器用自己保存的公钥再次核对，平台被控制也不能换包。
func (a *API) upgradeCollector(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version string `json:"version"`
	}
	if err := httpapi.Decode(w, r, &input); err != nil {
		httpapi.Fail(w, r, 400, "invalid_request", err.Error())
		return
	}
	file, summary, err := a.collectorDesk().OpenUploaded()
	if err != nil || summary.Version != input.Version {
		if err == nil {
			file.Close()
		}
		httpapi.Fail(w, r, 409, "upgrade_target_changed", "升级包已经变化，请刷新后重新确认")
		return
	}
	defer file.Close()
	tunnel, sensor, ok := a.consoleTarget(w, r)
	if !ok || !a.auditCollectorPackage(w, r, "apply", sensor.ID+"/"+summary.Version) {
		return
	}
	control, deadline := http.NewResponseController(w), time.Now().Add(sensorConsoleTimeout)
	_ = control.SetWriteDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	body, err := json.Marshal(map[string]string{"version": summary.Version})
	if err != nil {
		httpapi.Fail(w, r, 500, "internal_error", "服务异常，请稍后重试")
		return
	}
	for _, step := range []struct {
		method, path, media string
		body                io.Reader
		size                int64
	}{{"PUT", "upgrade/package", "application/octet-stream", file, summary.Size}, {"POST", "upgrade/apply", "application/json", bytes.NewReader(body), int64(len(body))}} {
		if code, message := a.callCollector(ctx, tunnel, sensor, r, step.method, step.path, step.media, step.body, step.size); code != "" {
			httpapi.Fail(w, r, 502, code, message)
			return
		}
	}
	httpapi.JSON(w, 202, map[string]string{"sensor_id": sensor.ID, "version": summary.Version})
}

// callCollector 返回失败的编号和说明，成功时为空。
func (a *API) callCollector(ctx context.Context, tunnel *console.Tunnel, sensor model.Sensor, r *http.Request, method, path, media string, body io.Reader, size int64) (string, string) {
	const unreachable = "与采集器的管理通道中断，请重试"
	out, err := a.signedConsoleRequest(ctx, sensor, r, method, path, body)
	if err != nil {
		return "console_unreachable", unreachable
	}
	out.ContentLength = size
	out.Header.Set("Content-Type", media)
	response, err := tunnel.RoundTrip(out)
	if err != nil {
		return "console_unreachable", unreachable
	}
	defer response.Body.Close()
	if response.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return "", ""
	}
	if response.StatusCode == http.StatusNotFound {
		return "upgrade_unsupported", "采集器的版本较旧，不支持远程升级，请在采集器主机上使用部署脚本"
	}
	var problem struct {
		Message string `json:"message"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&problem) != nil || problem.Message == "" || len(problem.Message) > 512 {
		problem.Message = "采集器没有接受升级包"
	}
	return "collector_rejected", problem.Message
}
