package platform

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerAuditArchives(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/governance/audit-archives", a.Auth.RequireCapability(model.AuditReadAccess, a.auditArchives))
	m.HandleFunc("POST /api/v1/governance/audit-archives", a.Auth.Require(true, a.createAuditArchive))
	m.HandleFunc("GET /api/v1/governance/audit-archives/{id}/download", a.Auth.RequireCapability(model.AuditReadAccess, a.downloadAuditArchive))
	m.HandleFunc("POST /api/v1/governance/audit-archives/{id}/hold", a.Auth.Require(true, a.holdAuditArchive))
}

func (a *API) auditArchives(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	rows, next, err := a.DB.GovernanceAuditArchives(r.Context(), httpapi.Principal(r), r.URL.Query().Get("before"), limit)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": rows, "next_cursor": next, "available": a.AuditArchive != nil})
}

func (a *API) createAuditArchive(w http.ResponseWriter, r *http.Request) {
	if !a.archiveReady(w, r) {
		return
	}
	var input store.AuditArchiveInput
	if httpapi.Decode(w, r, &input) != nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	item, err := a.DB.CreateAuditArchive(ctx, httpapi.Principal(r), input, a.AuditArchive, a.Signer)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 201, item)
}

func (a *API) downloadAuditArchive(w http.ResponseWriter, r *http.Request) {
	if !a.archiveReady(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	id := r.PathValue("id")
	data, err := a.DB.ReadGovernanceArchive(ctx, httpapi.Principal(r), id, a.AuditArchive)
	if err != nil {
		governanceError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Content-SHA256", packetarchive.Digest(data))
	w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".json\"")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (a *API) holdAuditArchive(w http.ResponseWriter, r *http.Request) {
	if !a.archiveReady(w, r) {
		return
	}
	var input struct {
		Expected int64 `json:"expected_revision"`
		Held     *bool `json:"held"`
	}
	if httpapi.Decode(w, r, &input) != nil || input.Held == nil {
		governanceError(w, r, governance.ErrInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := a.DB.ChangeAuditHold(ctx, httpapi.Principal(r), r.PathValue("id"), input.Expected, *input.Held, a.AuditArchive); err != nil {
		governanceError(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) archiveReady(w http.ResponseWriter, r *http.Request) bool {
	if a.AuditArchive == nil || a.DB == nil {
		httpapi.Fail(w, r, 503, "audit_archive_unavailable", "审计归档存储未配置")
		return false
	}
	return true
}

func (a *API) auditRead(w http.ResponseWriter, r *http.Request, action, object string, cause error) bool {
	if a.DB == nil {
		return true
	}
	result := "成功"
	if cause != nil {
		result = "失败"
	}
	if err := a.DB.RecordAccessAudit(r.Context(), httpapi.Principal(r), action, object, result); err != nil {
		httpapi.Fail(w, r, 503, "audit_unavailable", "暂时无法记录访问，请稍后重试")
		return false
	}
	return true
}
