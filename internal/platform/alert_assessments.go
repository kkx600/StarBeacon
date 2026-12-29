package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
	"golang.org/x/sync/errgroup"
)

func (a *API) registerAlertAssessments(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/alerts/groups", a.requireIncidentAccess(a.alertGroups))
	m.HandleFunc("POST /api/v1/alerts/assign", a.requireIncidentAccess(a.assignAlerts))
	m.HandleFunc("GET /api/v1/alerts/{id}/assessment", a.requireIncidentAccess(a.alertAssessment))
	m.HandleFunc("POST /api/v1/alerts/{id}/assessment", a.requireIncidentAccess(a.saveAlertAssessment))
	m.HandleFunc("GET /api/v1/alerts/{id}/assessment/history", a.requireIncidentAccess(a.alertAssessmentHistory))
}

func assessmentFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case writeProblem(w, r, err):
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 401, "session_expired", "会话已变化，请重新登录")
	case errors.Is(err, assessment.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_assessment", "研判输入无效，请核对状态、结论、依据、原始摘要和修订")
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "告警不存在、已到保留期限或不可访问")
	case errors.Is(err, store.ErrAlertIdentity):
		httpapi.Fail(w, r, 409, "alert_identity_conflict", "告警来源不唯一或原始摘要已变化，未提交研判，请刷新后核对")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "assessment_conflict", "研判修订或原请求已变化，请刷新后核对；相同请求键不能改变输入")
	case errors.Is(err, store.ErrAssessmentClosed), errors.Is(err, store.ErrIncidentOwner):
		httpapi.Fail(w, r, 409, "assignment_unavailable", err.Error())
	case errors.Is(err, store.ErrAssessmentExpired):
		httpapi.Fail(w, r, 410, "assessment_expired", "研判记录已到保留期限，正在等待回收，请稍后刷新；原始告警不受影响")
	case errors.Is(err, store.ErrAssessmentQuota), errors.Is(err, store.ErrIncidentQuota):
		w.Header().Set("Retry-After", "60")
		httpapi.Fail(w, r, 429, "assessment_quota_exceeded", "研判变更额度已用尽，请稍后重试或核对该告警的操作记录")
	default:
		httpapi.Fail(w, r, 503, "assessment_unavailable", "研判服务异常。请核对保存结果")
	}
}

func (a *API) checkAssessmentSource(w http.ResponseWriter, r *http.Request) bool {
	if a.DB == nil || a.ES == nil {
		assessmentFailure(w, r, errors.New("研判依赖不可用"))
		return false
	}
	user := httpapi.Principal(r)
	if err := a.ES.VerifyAlertIdentity(r.Context(), user.TenantID, r.PathValue("id"), r.URL.Query().Get("sha256")); err != nil {
		assessmentFailure(w, r, err)
		return false
	}
	return true
}

func (a *API) alertAssessment(w http.ResponseWriter, r *http.Request) {
	if !a.checkAssessmentSource(w, r) {
		return
	}
	result, err := a.DB.AlertAssessment(r.Context(), httpapi.Principal(r), r.PathValue("id"), r.URL.Query().Get("sha256"))
	if err != nil {
		assessmentFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) saveAlertAssessment(w http.ResponseWriter, r *http.Request) {
	var change assessment.Change
	if httpapi.Decode(w, r, &change) != nil || change.Validate() != nil {
		assessmentFailure(w, r, assessment.ErrInput)
		return
	}
	if a.DB == nil || a.ES == nil {
		assessmentFailure(w, r, errors.New("研判依赖不可用"))
		return
	}
	user := httpapi.Principal(r)
	source, err := a.ES.ReadAlertEvidence(r.Context(), user.TenantID, r.PathValue("id"), r.URL.Query().Get("sha256"))
	if err != nil {
		assessmentFailure(w, r, err)
		return
	}
	result, err := a.DB.SaveVerifiedAlertAssessment(r.Context(), user, source, r.Header.Get("Idempotency-Key"), change, httpapi.RequestID(r))
	if err != nil {
		assessmentFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

func (a *API) assignAlerts(w http.ResponseWriter, r *http.Request) {
	var input assessment.BatchAssignment
	key := r.Header.Get("Idempotency-Key")
	if httpapi.Decode(w, r, &input) != nil || input.Validate() != nil || !contract.ValidID(key) {
		assessmentFailure(w, r, assessment.ErrInput)
		return
	}
	if a.DB == nil || a.ES == nil {
		assessmentFailure(w, r, errors.New("研判依赖不可用"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	prior, err := a.DB.AlertAssignmentReceipt(ctx, user, key, input)
	if err == nil {
		httpapi.JSON(w, 200, map[string]any{"items": prior})
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		assessmentFailure(w, r, err)
		return
	}
	sources := make([]model.Alert, len(input.Items))
	group, readCtx := errgroup.WithContext(ctx)
	group.SetLimit(5)
	for i, item := range input.Items {
		group.Go(func() error {
			var err error
			sources[i], err = a.ES.ReadAlertWorkflowSource(readCtx, user.TenantID, item.EventID, item.SHA256)
			return err
		})
	}
	if err := group.Wait(); err != nil {
		assessmentFailure(w, r, err)
		return
	}
	result, err := a.DB.AssignAlerts(ctx, user, key, input, sources, httpapi.RequestID(r))
	if err != nil {
		assessmentFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": result})
}

func (a *API) alertAssessmentHistory(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	if !a.checkAssessmentSource(w, r) {
		return
	}
	result, err := a.DB.AlertAssessmentHistory(r.Context(), httpapi.Principal(r), r.PathValue("id"), r.URL.Query().Get("sha256"), r.URL.Query().Get("before"), limit)
	if err != nil {
		assessmentFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}
