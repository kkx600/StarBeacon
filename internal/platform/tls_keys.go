package platform

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerTLSKeys(m *http.ServeMux) {
	guard := func(handler http.HandlerFunc) http.HandlerFunc {
		return a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
			if a.DB == nil || a.Vault == nil {
				httpapi.Fail(w, r, 503, "tls_keys_unavailable", "平台没有配置凭据密钥，不能保存会话密钥")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			handler(w, r)
		})
	}
	m.HandleFunc("GET /api/v1/tls-keys", guard(a.tlsKeys))
	m.HandleFunc("POST /api/v1/tls-keys", guard(a.saveTLSKeys))
	m.HandleFunc("DELETE /api/v1/tls-keys/{id}", guard(a.deleteTLSKeys))
}

func (a *API) tlsKeys(w http.ResponseWriter, r *http.Request) {
	items, err := a.DB.TLSKeyBatches(r.Context(), httpapi.Principal(r))
	if err != nil {
		operationError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items})
}

func (a *API) saveTLSKeys(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name    string `json:"name"`
		Content string `json:"content"`
		Days    int    `json:"days"`
	}
	if err := httpapi.Decode(w, r, &input); err != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "请求内容无效，单次最多导入 1.5 MB")
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if size := utf8.RuneCountInString(input.Name); size < 1 || size > 80 || strings.ContainsAny(input.Name, "\x00\r\n") || input.Days < 1 || input.Days > 180 {
		httpapi.Fail(w, r, 400, "invalid_request", "请填写 80 字以内的名称，保存时间为 1–180 天")
		return
	}
	content := []byte(input.Content)
	defer clear(content)
	if strings.Contains(input.Content, "PRIVATE KEY") {
		httpapi.Fail(w, r, 400, "invalid_key_log", "平台不接收证书私钥，请导入会话密钥日志")
		return
	}
	keys, count, skipped, err := packetanalysis.ReadKeyLog(content)
	if err != nil {
		httpapi.Fail(w, r, 400, "invalid_key_log", err.Error())
		return
	}
	defer clear(keys)
	batch, err := a.DB.SaveTLSKeys(r.Context(), httpapi.Principal(r), a.Vault, input.Name, keys, count, input.Days, httpapi.RequestID(r))
	switch {
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "tls_keys_exist", "这批会话密钥已经导入过")
	case errors.Is(err, store.ErrTLSKeyLimit):
		httpapi.Fail(w, r, 409, "tls_keys_limit", err.Error())
	case errors.Is(err, secrets.ErrUnavailable):
		httpapi.Fail(w, r, 503, "tls_keys_unavailable", "会话密钥无法加密保存")
	case err != nil:
		operationError(w, r, err)
	default:
		httpapi.JSON(w, 201, struct {
			store.TLSKeyBatch
			Skipped int `json:"skipped"`
		}{batch, skipped})
	}
}

func (a *API) deleteTLSKeys(w http.ResponseWriter, r *http.Request) {
	if err := a.DB.DeleteTLSKeys(r.Context(), httpapi.Principal(r), r.PathValue("id"), httpapi.RequestID(r)); err != nil {
		operationError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"ok": true})
}
