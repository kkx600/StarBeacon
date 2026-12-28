package platform

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/rulepack"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

func builtinRulesHidden(w http.ResponseWriter, r *http.Request) {
	httpapi.Fail(w, r, 403, "builtin_rules", store.ErrBuiltinRules.Error())
}

func (a *API) registerBuiltinRules(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/builtin-rules", a.Auth.Require(true, a.builtinRules))
	m.HandleFunc("POST /api/v1/builtin-rules", a.Auth.Require(true, a.installBuiltinRules))
}

type builtinRulesView struct {
	Installed *store.BuiltinRules `json:"installed"`
	// Reason 说明不能上传内置规则的原因，可用时为空。
	Reason string `json:"reason,omitempty"`
}

func (a *API) builtinRulesReason() string {
	if a.Vault == nil {
		return "平台没有配置凭据密钥，不能保存内置规则"
	}
	if a.Upgrades.PublicKey == "" {
		return "本机没有保存发布公钥，不能核对内置规则的来源"
	}
	if _, err := upgrade.LoadPublicKey(a.Upgrades.PublicKey); err != nil {
		return "本机的发布公钥无法读取，不能核对内置规则的来源"
	}
	return ""
}

func (a *API) builtinRules(w http.ResponseWriter, r *http.Request) {
	installed, err := a.DB.BuiltinRules(r.Context(), httpapi.Principal(r).TenantID)
	if err != nil {
		operationError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, builtinRulesView{installed, a.builtinRulesReason()})
}

func (a *API) installBuiltinRules(w http.ResponseWriter, r *http.Request) {
	if reason := a.builtinRulesReason(); reason != "" {
		httpapi.Fail(w, r, 503, "builtin_rules_unavailable", reason)
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/octet-stream" {
		httpapi.Fail(w, r, 400, "invalid_request", "内置规则上传要求 application/octet-stream")
		return
	}
	connection := http.NewResponseController(w)
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Minute))
	_ = connection.SetWriteDeadline(time.Now().Add(6 * time.Minute))
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rulepack.MaxBytes+64<<10))
	if err != nil {
		httpapi.Fail(w, r, 400, "invalid_rule_file", rulepack.ErrFormat.Error())
		return
	}
	header, text, err := a.openRulePack(data)
	if err != nil {
		httpapi.Fail(w, r, 400, "invalid_rule_file", err.Error())
		return
	}
	installed, err := a.DB.InstallBuiltinRules(r.Context(), httpapi.Principal(r), header, text, httpapi.RequestID(r))
	switch {
	case errors.Is(err, store.ErrBuiltinOlder):
		httpapi.Fail(w, r, 409, "builtin_rules_older", err.Error())
	case err != nil:
		operationError(w, r, err)
	default:
		httpapi.JSON(w, 201, builtinRulesView{Installed: installed})
	}
}

func (a *API) openRulePack(data []byte) (rulepack.Header, string, error) {
	public, err := upgrade.LoadPublicKey(a.Upgrades.PublicKey)
	if err != nil {
		return rulepack.Header{}, "", errors.New("本机的发布公钥无法读取")
	}
	return rulepack.Open(data, public)
}

// MaintainBuiltinRules 把随平台安装包提供的内置规则装入每个组织。只保存新修订，不自动下发到采集器。
func (a *API) MaintainBuiltinRules(ctx context.Context, path string) {
	delay := 5 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		// 新建的组织在下一轮取得内置规则。
		delay = 10 * time.Minute
		if err := a.installBundledRules(ctx, path); err != nil && ctx.Err() == nil {
			slog.Warn("随附的内置规则没有全部装入", "error", err)
		}
	}
}

func (a *API) installBundledRules(ctx context.Context, path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || a.builtinRulesReason() != "" {
		return nil
	}
	if err != nil {
		return err
	}
	public, err := upgrade.LoadPublicKey(a.Upgrades.PublicKey)
	if err != nil {
		return err
	}
	header, _, err := rulepack.Read(data, public)
	if err != nil {
		return err
	}
	text := ""
	for after := ""; ; {
		tenants, err := a.DB.NotificationTenants(ctx, after)
		if err != nil || len(tenants) == 0 {
			return err
		}
		for _, tenant := range tenants {
			after = tenant
			installed, err := a.DB.BuiltinRules(ctx, tenant)
			if err != nil {
				return err
			}
			if installed != nil && (installed.Version == header.Version || header.ReleasedAt.Before(installed.ReleasedAt)) {
				continue
			}
			actor, err := a.DB.BuiltinRulesActor(ctx, tenant)
			if err != nil {
				return err
			}
			if actor == nil {
				continue
			}
			if text == "" {
				if _, text, err = rulepack.Open(data, public); err != nil {
					return err
				}
			}
			if _, err := a.DB.InstallBuiltinRules(ctx, *actor, header, text, "bundled_rules"); err != nil {
				return err
			}
			slog.Info("已装入随附的内置规则", "tenant", tenant, "version", header.Version, "rules", header.Rules)
		}
	}
}
