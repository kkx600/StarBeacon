package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesource"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerRuleSources(m *http.ServeMux) {
	guard := func(action http.HandlerFunc) http.HandlerFunc {
		return a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
			if a.DB == nil {
				httpapi.Fail(w, r, 503, "rule_source_unavailable", "规则来源数据服务暂不可用")
				return
			}
			if r.URL.RawQuery != "" ||
				(r.PathValue("source") != "" && !contract.ValidID(r.PathValue("source"))) ||
				(r.PathValue("snapshot") != "" && !contract.ValidID(r.PathValue("snapshot"))) {
				failRuleSource(w, r, rulesource.ErrInput)
				return
			}
			action(w, r)
		})
	}
	m.HandleFunc("GET /api/v1/rule-sources", guard(a.ruleSources))
	m.HandleFunc("POST /api/v1/rule-sources", guard(a.createRuleSource))
	m.HandleFunc("PATCH /api/v1/rule-sources/{source}", guard(a.setRuleSource))
	m.HandleFunc("POST /api/v1/rule-sources/{source}/sync", guard(a.syncRuleSource))
	m.HandleFunc("POST /api/v1/rule-sources/{source}/import", guard(a.importRuleSource))
	m.HandleFunc("GET /api/v1/rule-sources/{source}/snapshots", guard(a.ruleSourceSnapshots))
	m.HandleFunc("GET /api/v1/rule-sources/{source}/snapshots/{snapshot}", guard(a.ruleSourceSnapshot))
	m.HandleFunc("POST /api/v1/rule-sources/{source}/snapshots/{snapshot}/adopt", guard(a.adoptRuleSourceSnapshot))
}

func failRuleSource(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, rulesource.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_rule_source", err.Error())
	case errors.Is(err, rulesource.ErrTrust):
		httpapi.Fail(w, r, 422, "rule_source_untrusted", err.Error())
	case errors.Is(err, rulesource.ErrPayload):
		httpapi.Fail(w, r, 422, "rule_source_payload_invalid", err.Error())
	case errors.Is(err, rulesource.ErrTransport):
		httpapi.Fail(w, r, 502, "rule_source_fetch_failed", err.Error())
	case errors.Is(err, store.ErrRuleSourceQuota):
		httpapi.Fail(w, r, 429, "rule_source_quota", err.Error())
	case errors.Is(err, store.ErrRuleSourceRevision):
		httpapi.Fail(w, r, 409, "rule_source_revision_conflict", err.Error())
	case errors.Is(err, rulepolicy.ErrPolicy):
		httpapi.Fail(w, r, 409, "rule_source_exception_conflict", "签名快照与目标规则包的现有例外冲突")
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "rule_source_permission_denied", "当前账号无权管理规则来源")
	default:
		operationError(w, r, err)
	}
}

func (a *API) ruleSources(w http.ResponseWriter, r *http.Request) {
	items, err := a.DB.RuleSources(r.Context(), httpapi.Principal(r))
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items})
}

func (a *API) createRuleSource(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Channel rulesource.Channel `json:"channel"`
		Root    json.RawMessage    `json:"root_metadata"`
	}
	if httpapi.Decode(w, r, &input) != nil {
		failRuleSource(w, r, rulesource.ErrInput)
		return
	}
	result, err := a.DB.CreateRuleSource(r.Context(), httpapi.Principal(r), r.Header.Get("Idempotency-Key"),
		input.Channel, input.Root, a.Outbound, httpapi.RequestID(r))
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 201, result)
}

func (a *API) setRuleSource(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ExpectedRevision int64 `json:"expected_revision"`
		Enabled          *bool `json:"enabled"`
	}
	if httpapi.Decode(w, r, &input) != nil || input.Enabled == nil {
		failRuleSource(w, r, rulesource.ErrInput)
		return
	}
	result, err := a.DB.SetRuleSourceEnabled(r.Context(), httpapi.Principal(r), r.PathValue("source"), input.ExpectedRevision, *input.Enabled, httpapi.RequestID(r))
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) syncRuleSource(w http.ResponseWriter, r *http.Request) {
	if body, err := io.ReadAll(io.LimitReader(r.Body, 1)); err != nil || len(body) != 0 {
		failRuleSource(w, r, rulesource.ErrInput)
		return
	}
	a.verifyRuleSource(w, r, "online", nil)
}

func (a *API) importRuleSource(w http.ResponseWriter, r *http.Request) {
	format, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (format != "application/zip" && format != "application/octet-stream") {
		failRuleSource(w, r, rulesource.ErrInput)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rulesource.MaxArchiveBytes))
	var exceeded *http.MaxBytesError
	if errors.As(err, &exceeded) {
		httpapi.Fail(w, r, 413, "rule_source_archive_limit", "离线签名包超过 16 MiB")
		return
	}
	if err != nil || len(body) == 0 {
		failRuleSource(w, r, rulesource.ErrPayload)
		return
	}
	a.verifyRuleSource(w, r, "offline", body)
}

func (a *API) verifyRuleSource(w http.ResponseWriter, r *http.Request, mode string, body []byte) {
	result, err := a.runRuleSource(r.Context(), httpapi.Principal(r), r.PathValue("source"), mode, httpapi.RequestID(r), body, false)
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) runRuleSource(ctx context.Context, actor model.Principal, id, mode, request string, body []byte, scheduled bool) (*rulesource.Snapshot, error) {
	verify, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	lease, err := a.DB.BeginRuleSourceSync(verify, actor, id, mode, scheduled)
	if err != nil {
		return nil, err
	}
	proof, text, validation := rulesource.Verify(verify, lease.Channel, lease.Root, a.DB.RuleSourceMetadata(lease), a.Outbound, body)
	// 外部读取结束后使用受限提交时间，停用与权限变更仍会撤回租约。
	finish, done := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
	defer done()
	snapshot, err := a.DB.CompleteRuleSourceSync(finish, lease, proof, text, ruleSourceFailureCode(validation), request)
	if errors.Is(err, rulesource.ErrPayload) || errors.Is(err, rulesource.ErrTrust) ||
		errors.Is(err, store.ErrRuleSourceQuota) || errors.Is(err, store.ErrRuleSourceRevision) {
		_, finishErr := a.DB.CompleteRuleSourceSync(finish, lease, rulesource.Proof{}, "", ruleSourceFailureCode(err), request)
		return nil, errors.Join(err, finishErr)
	}
	if err != nil {
		return nil, err
	}
	return snapshot, validation
}

func ruleSourceFailureCode(err error) string {
	switch {
	case errors.Is(err, rulesource.ErrTransport):
		return "fetch_failed"
	case errors.Is(err, rulesource.ErrPayload):
		return "invalid_artifact"
	case errors.Is(err, store.ErrRuleSourceQuota):
		return "quota_exceeded"
	case errors.Is(err, store.ErrRuleSourceRevision):
		return "revision_conflict"
	case err != nil:
		return "verification_failed"
	default:
		return ""
	}
}

func (a *API) ruleSourceSnapshots(w http.ResponseWriter, r *http.Request) {
	items, err := a.DB.RuleSourceSnapshots(r.Context(), httpapi.Principal(r), r.PathValue("source"))
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items})
}

func (a *API) ruleSourceSnapshot(w http.ResponseWriter, r *http.Request) {
	item, err := a.DB.RuleSourceSnapshot(r.Context(), httpapi.Principal(r), r.PathValue("source"), r.PathValue("snapshot"))
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 200, item)
}

func (a *API) adoptRuleSourceSnapshot(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PackageID        string `json:"package_id"`
		Name             string `json:"name"`
		ExpectedRevision int64  `json:"expected_revision"`
	}
	if httpapi.Decode(w, r, &input) != nil {
		failRuleSource(w, r, rulesource.ErrInput)
		return
	}
	item, err := a.DB.AdoptRuleSourceSnapshot(r.Context(), httpapi.Principal(r), r.PathValue("source"), r.PathValue("snapshot"),
		input.PackageID, input.Name, input.ExpectedRevision, httpapi.RequestID(r))
	if err != nil {
		failRuleSource(w, r, err)
		return
	}
	httpapi.JSON(w, 201, item)
}

func (a *API) SweepRuleSources(ctx context.Context, after string) (string, error) {
	if a.DB == nil {
		return after, nil
	}
	tenants, err := a.DB.NotificationTenants(ctx, after)
	if err != nil {
		return after, err
	}
	if len(tenants) == 0 {
		return "", nil
	}
	for _, tenant := range tenants[:min(8, len(tenants))] {
		after = tenant
		actor, id, err := a.DB.NextRuleSource(ctx, tenant)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return after, err
		}
		_, err = a.runRuleSource(ctx, actor, id, "online", store.RandomID("rule_source_sync_"), nil, true)
		// 多实例可以同时查到同一候选，实际领取由租约串行化。
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, rulesource.ErrTrust) ||
			errors.Is(err, rulesource.ErrTransport) || errors.Is(err, rulesource.ErrPayload) ||
			errors.Is(err, store.ErrRuleSourceQuota) || errors.Is(err, store.ErrRuleSourceRevision) {
			return after, nil
		}
		return after, err
	}
	return after, nil
}
