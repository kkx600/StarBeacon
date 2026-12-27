package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerIntelligence(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/intelligence/sources", a.Auth.Require(true, a.listIntelSources))
	m.HandleFunc("POST /api/v1/intelligence/sources", a.Auth.Require(true, a.createIntelSource))
	m.HandleFunc("PATCH /api/v1/intelligence/sources/{id}", a.Auth.Require(true, a.changeIntelSource))
	m.HandleFunc("POST /api/v1/intelligence/sources/{id}/preview", a.Auth.Require(true, a.previewIntel))
	m.HandleFunc("POST /api/v1/intelligence/sources/{id}/sync", a.Auth.Require(true, a.syncIntel))
	m.HandleFunc("GET /api/v1/intelligence/syncs", a.Auth.Require(true, a.listIntelSyncs))
	m.HandleFunc("GET /api/v1/intelligence/indicators", a.Auth.Require(true, a.listIntelIndicators))
	m.HandleFunc("GET /api/v1/intelligence/hits", a.Auth.Require(true, a.listIntelHits))
	m.HandleFunc("GET /api/v1/intelligence/history", a.Auth.Require(true, a.listIntelHistory))
	m.HandleFunc("POST /api/v1/intelligence/history", a.Auth.Require(true, a.createIntelHistory))
}

func intelError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, intelligence.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_intelligence", httpapi.InputReason(err, intelligence.ErrInput, "请核对来源、文档、当前指标和回溯条件"))
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 401, "session_expired", "会话或权限已变化")
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "情报来源不存在或不可访问")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "intelligence_conflict", "来源修订、上游版本或原提交输入冲突，请刷新并核对")
	case errors.Is(err, intelligence.ErrLimit):
		httpapi.Fail(w, r, 429, "intelligence_limit", "已达情报文档、指标、同租户同步或任务上限")
	default:
		httpapi.Fail(w, r, 503, "intelligence_unavailable", "情报存储、同步或回溯服务暂不可用")
	}
}

func intelResult(w http.ResponseWriter, r *http.Request, status int, result any, err error) {
	if err != nil {
		intelError(w, r, err)
		return
	}
	httpapi.JSON(w, status, result)
}

func (a *API) intelReady(w http.ResponseWriter, r *http.Request) bool {
	if a.DB == nil {
		intelError(w, r, intelligence.ErrUpstream)
		return false
	}
	return true
}

func intelQuery(raw string, withJob bool) (intelligence.Query, error) {
	q := intelligence.Query{Limit: contract.DefaultListLimit}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, intelligence.ErrInput
	}
	page := 1
	for key, value := range values {
		if len(value) != 1 || value[0] == "" {
			return q, intelligence.ErrInput
		}
		switch key {
		case "source_id":
			q.SourceID = value[0]
		case "job_id":
			if !withJob {
				return q, intelligence.ErrInput
			}
			q.JobID = value[0]
		case "page":
			page, err = strconv.Atoi(value[0])
		case "page_size":
			q.Limit, err = strconv.Atoi(value[0])
		default:
			return q, intelligence.ErrInput
		}
		if err != nil {
			return q, intelligence.ErrInput
		}
	}
	if page < 1 || page > 100001 || q.Limit < 1 || q.Limit > 100 {
		return q, intelligence.ErrInput
	}
	q.Offset = (page - 1) * q.Limit
	if !q.Valid() {
		return q, intelligence.ErrInput
	}
	return q, nil
}

func intelList[T any](a *API, w http.ResponseWriter, r *http.Request, load func(context.Context, model.Principal, intelligence.Query) (intelligence.Page[T], error)) {
	q, err := intelQuery(r.URL.RawQuery, false)
	if err != nil {
		intelError(w, r, err)
		return
	}
	if !a.intelReady(w, r) {
		return
	}
	value, err := load(r.Context(), httpapi.Principal(r), q)
	intelResult(w, r, 200, value, err)
}

func (a *API) listIntelSources(w http.ResponseWriter, r *http.Request) {
	intelList(a, w, r, a.DB.IntelSources)
}

func (a *API) listIntelSyncs(w http.ResponseWriter, r *http.Request) {
	intelList(a, w, r, a.DB.IntelSyncs)
}

func (a *API) listIntelIndicators(w http.ResponseWriter, r *http.Request) {
	intelList(a, w, r, a.DB.IntelIndicators)
}

func (a *API) listIntelHistory(w http.ResponseWriter, r *http.Request) {
	intelList(a, w, r, a.DB.IntelHistoryJobs)
}

func (a *API) listIntelHits(w http.ResponseWriter, r *http.Request) {
	q, err := intelQuery(r.URL.RawQuery, true)
	if err != nil {
		intelError(w, r, err)
		return
	}
	if !a.intelReady(w, r) {
		return
	}
	u := httpapi.Principal(r)
	value, err := a.DB.IntelHits(r.Context(), u, q)
	var gap *time.Time
	if err == nil && q.JobID == "" {
		gap, err = a.DB.IntelGap(r.Context(), u)
	}
	intelResult(w, r, 200, struct {
		intelligence.Page[intelligence.Hit]
		LatestGap *time.Time `json:"latest_gap_at,omitempty"`
	}{value, gap}, err)
}

func (a *API) createIntelSource(w http.ResponseWriter, r *http.Request) {
	var input intelligence.NewSource
	if r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil {
		intelError(w, r, intelligence.ErrInput)
		return
	}
	if a.intelReady(w, r) {
		value, err := a.DB.CreateIntelSource(r.Context(), httpapi.Principal(r), r.Header.Get("Idempotency-Key"), input, a.Outbound, a.Vault)
		intelResult(w, r, 200, value, err)
	}
}

func (a *API) changeIntelSource(w http.ResponseWriter, r *http.Request) {
	var input intelligence.StateChange
	if r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil {
		intelError(w, r, intelligence.ErrInput)
		return
	}
	if a.intelReady(w, r) {
		value, err := a.DB.ChangeIntelSource(r.Context(), httpapi.Principal(r), r.PathValue("id"), input)
		intelResult(w, r, 200, value, err)
	}
}

func (a *API) previewIntel(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Document json.RawMessage `json:"document"`
	}
	if r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil || len(input.Document) == 0 {
		intelError(w, r, intelligence.ErrInput)
		return
	}
	if !a.intelReady(w, r) {
		return
	}
	source, err := a.DB.IntelSource(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		intelError(w, r, err)
		return
	}
	raw, err := intelligence.DocumentBytes(input.Document)
	if err != nil {
		intelError(w, r, err)
		return
	}
	feed, err := intelligence.Parse(source.Format, raw)
	intelResult(w, r, 200, feed.Preview(), err)
}

func (a *API) syncIntel(w http.ResponseWriter, r *http.Request) {
	var input intelligence.Import
	if r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil {
		intelError(w, r, intelligence.ErrInput)
		return
	}
	if err := input.Validate(); err != nil {
		intelError(w, r, err)
		return
	}
	if !a.intelReady(w, r) {
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 26*time.Second)
	defer stop()
	user, id, key := httpapi.Principal(r), r.PathValue("id"), r.Header.Get("Idempotency-Key")
	target, err := a.DB.IntelSyncTarget(ctx, user, id, key, input, a.Vault)
	if err != nil || target.Receipt != nil {
		intelResult(w, r, 200, target.Receipt, err)
		return
	}
	if len(input.Document) != 0 {
		raw, _ := intelligence.DocumentBytes(input.Document)
		feed, err := intelligence.Parse(target.Source.Format, raw)
		if err != nil {
			intelError(w, r, err)
			return
		}
		value, err := a.DB.ApplyIntelFeed(ctx, user, id, key, input, feed, a.ES)
		intelResult(w, r, 200, value, err)
		return
	}
	feed, err := intelligence.Fetch(ctx, a.Outbound, target.Source.SourceSpec, target.Secret, input.Mode, target.Cursor)
	if err == nil {
		value, err := a.DB.ApplyIntelFeed(ctx, user, id, key, input, feed, a.ES)
		intelResult(w, r, 200, value, err)
		return
	}
	code := "source_unavailable"
	if errors.Is(err, intelligence.ErrLimit) {
		code = "document_limit"
	} else if errors.Is(err, intelligence.ErrInput) {
		code = "invalid_document"
	}
	value, err := a.DB.FailIntelSync(ctx, user, id, key, input, code)
	intelResult(w, r, 200, value, err)
}

func (a *API) createIntelHistory(w http.ResponseWriter, r *http.Request) {
	var input intelligence.HistoryInput
	if r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil || !input.Valid(time.Now()) {
		intelError(w, r, intelligence.ErrInput)
		return
	}
	if !a.intelReady(w, r) {
		return
	}
	if a.Jobs == nil || a.JobsReady == nil || !a.JobsReady() {
		intelError(w, r, intelligence.ErrUpstream)
		return
	}
	value, err := a.DB.CreateIntelHistory(r.Context(), httpapi.Principal(r), r.Header.Get("Idempotency-Key"), input, a.Jobs)
	intelResult(w, r, 202, value, err)
}
