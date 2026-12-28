package platform

import (
	"context"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 原包下载和样本上传可能较大，其余请求远小于这个时限。
const sensorConsoleTimeout = 15 * time.Minute

var (
	consoleRequestHeaders  = []string{"Accept", "Content-Type", "Idempotency-Key", "If-Match", "If-None-Match", "Range"}
	consoleResponseHeaders = []string{"Content-Length", "Content-Range", "Content-Disposition", "ETag", "Retry-After"}
	consoleContentTypes    = []string{"application/json", "application/octet-stream", "application/vnd.tcpdump.pcap", "application/x-pcapng", "application/zip", "text/csv"}
)

func (a *API) registerSensorConsole(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/sensors/{id}/console/auth/me", a.Auth.Require(true, a.openSensorConsole))
	m.HandleFunc("GET /api/v1/sensors/{id}/console/{path...}", a.Auth.Require(true, a.sensorConsole))
	m.HandleFunc("POST /api/v1/sensors/{id}/console/{path...}", a.Auth.Require(true, a.sensorConsole))
	m.HandleFunc("PUT /api/v1/sensors/{id}/console/{path...}", a.Auth.Require(true, a.sensorConsole))
	m.HandleFunc("DELETE /api/v1/sensors/{id}/console/{path...}", a.Auth.Require(true, a.sensorConsole))
}

// consoleTarget 核对探针仍然启用、注册编号未变，并取得它的管理通道。
func (a *API) consoleTarget(w http.ResponseWriter, r *http.Request) (*console.Tunnel, model.Sensor, bool) {
	u, id := httpapi.Principal(r), r.PathValue("id")
	if a.DB == nil || len(a.Signer) == 0 {
		httpapi.Fail(w, r, 503, "console_unavailable", "平台没有配置签名密钥，不能远程管理采集器")
		return nil, model.Sensor{}, false
	}
	sensor, err := a.DB.Sensor(r.Context(), u.TenantID, id)
	if err != nil {
		operationError(w, r, err)
		return nil, sensor, false
	}
	tunnel := a.Consoles.Tunnel(u.TenantID, id)
	switch {
	case !sensor.Active:
		httpapi.Fail(w, r, 409, "sensor_inactive", "采集器已停用")
	case tunnel == nil || tunnel.RegistrationID != sensor.RegistrationID:
		httpapi.Fail(w, r, 503, "console_disconnected", "采集器没有建立管理通道。请确认它在线、版本支持远程管理，并且没有在本机关闭")
	default:
		return tunnel, sensor, true
	}
	return nil, sensor, false
}

// openSensorConsole 返回本次管理的身份。页面沿用平台登录，不需要采集器的本机密码。
func (a *API) openSensorConsole(w http.ResponseWriter, r *http.Request) {
	tunnel, sensor, ok := a.consoleTarget(w, r)
	if !ok {
		return
	}
	u := httpapi.Principal(r)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	response, err := a.consoleRequest(ctx, tunnel, sensor, r, "GET", "auth/me", nil)
	if err != nil {
		httpapi.Fail(w, r, 502, "console_unreachable", "采集器没有响应，请稍后重试")
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		httpapi.Fail(w, r, 502, "console_rejected", "采集器没有接受平台授权，请核对两端时间和签名公钥")
		return
	}
	if err := a.DB.AuditSensorConsole(r.Context(), u, "sensor.console.open", sensor.ID, httpapi.RequestID(r)); err != nil {
		operationError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"id": u.ID, "tenant_id": u.TenantID, "username": u.Username, "role": "admin", "csrf_token": u.CSRF, "sensor": map[string]string{"id": sensor.ID, "name": sensor.Name}})
}

func (a *API) sensorConsole(w http.ResponseWriter, r *http.Request) {
	path := r.PathValue("path")
	if path == "" || strings.HasPrefix(path, "auth/") || strings.Contains(path, "..") {
		httpapi.Fail(w, r, 404, "not_found", "接口不存在")
		return
	}
	tunnel, sensor, ok := a.consoleTarget(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		if err := a.DB.AuditSensorConsole(r.Context(), httpapi.Principal(r), "sensor.console.change", sensor.ID+"/"+r.Method+" "+path, httpapi.RequestID(r)); err != nil {
			operationError(w, r, err)
			return
		}
	}
	control := http.NewResponseController(w)
	deadline := time.Now().Add(sensorConsoleTimeout)
	_ = control.SetReadDeadline(deadline)
	_ = control.SetWriteDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	response, err := a.consoleRequest(ctx, tunnel, sensor, r, r.Method, path, r.Body)
	if err != nil {
		if r.Context().Err() == nil {
			httpapi.Fail(w, r, 502, "console_unreachable", "与采集器的管理通道中断，请重试。修改类操作请先确认是否已经生效")
		}
		return
	}
	defer response.Body.Close()
	for name, values := range response.Header {
		if slices.Contains(consoleResponseHeaders, name) || strings.HasPrefix(name, "X-") && name != "X-Request-Id" {
			w.Header()[name] = values
		}
	}
	// 采集器返回的内容只作为数据处理，不能在平台域名下作为页面执行。
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !slices.Contains(consoleContentTypes, kind) {
		kind = "application/octet-stream"
	}
	if kind != "application/json" && w.Header().Get("Content-Disposition") == "" {
		w.Header().Set("Content-Disposition", "attachment")
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(response.StatusCode)
	if _, err := io.Copy(w, response.Body); err != nil && r.Context().Err() == nil {
		slog.Warn("采集器响应没有传输完成", "sensor_id", sensor.ID, "request_id", httpapi.RequestID(r))
	}
}

func (a *API) consoleRequest(ctx context.Context, tunnel *console.Tunnel, sensor model.Sensor, r *http.Request, method, path string, body io.Reader) (*http.Response, error) {
	out, err := a.signedConsoleRequest(ctx, sensor, r, method, path, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		out.ContentLength = r.ContentLength
		out.URL.RawQuery = r.URL.RawQuery
		for _, name := range consoleRequestHeaders {
			if values := r.Header.Values(name); len(values) > 0 {
				out.Header[name] = values
			}
		}
	}
	return tunnel.RoundTrip(out)
}

// signedConsoleRequest 生成带有平台授权的请求。授权只对这台采集器的当前注册编号有效，并记录实际操作人和来源。
func (a *API) signedConsoleRequest(ctx context.Context, sensor model.Sensor, r *http.Request, method, path string, body io.Reader) (*http.Request, error) {
	u, meta := httpapi.Principal(r), model.RequestMetadataFrom(r.Context())
	out, err := a.grantedRequest(ctx, console.Grant{TenantID: u.TenantID, SensorID: sensor.ID, RegistrationID: sensor.RegistrationID, Username: u.Username, SourceIP: meta.SourceIP, RequestID: httpapi.RequestID(r)}, method, path, body)
	if err == nil {
		out.Header.Set("User-Agent", meta.UserAgent)
	}
	return out, err
}

func (a *API) grantedRequest(ctx context.Context, grant console.Grant, method, path string, body io.Reader) (*http.Request, error) {
	if !contract.ValidID(grant.RequestID) {
		return nil, console.ErrGrant
	}
	grant.ExpiresAt = time.Now().UTC().Add(console.GrantLifetime)
	token, err := grant.Sign(a.Signer)
	if err != nil {
		return nil, err
	}
	out, err := http.NewRequestWithContext(ctx, method, "http://collector/api/local/v1/"+path, body)
	if err == nil {
		out.Header.Set(console.GrantHeader, token)
	}
	return out, err
}
