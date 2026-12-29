package platform

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

var errIncidentAccess = errors.New("缺少事件调查权限")

func (a *API) prepareAlertWorkflow(ctx context.Context, user model.Principal, q *model.SearchRequest) error {
	if !q.IncludeWorkflow && !q.FiltersWorkflow() {
		return nil
	}
	if !user.CanInvestigateIncidents() {
		return errIncidentAccess
	}
	if a.DB == nil {
		return errors.New("研判投影存储未配置")
	}
	if q.FiltersWorkflow() {
		var err error
		q.WorkflowSelection, err = a.DB.SelectAlertWorkflow(ctx, user, *q)
		return err
	}
	return nil
}

func alertSearchFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errIncidentAccess):
		httpapi.Fail(w, r, 403, "forbidden", err.Error())
	case errors.Is(err, model.ErrUnauthenticated), errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 401, "session_expired", "会话已变化，请重新登录")
	case errors.Is(err, store.ErrWorkflowWindow), errors.Is(err, store.ErrAlertGroupCursor):
		httpapi.Fail(w, r, 400, "invalid_search", err.Error())
	case errors.Is(err, store.ErrWorkflowChanged):
		httpapi.Fail(w, r, 409, "workflow_changed", err.Error())
	case errors.Is(err, store.ErrSearchSlow):
		httpapi.Fail(w, r, 503, "search_timeout", err.Error())
	default:
		httpapi.Fail(w, r, 503, "search_unavailable", "检索服务异常，请稍后重试")
	}
}

func (a *API) alertGroups(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Search model.SearchRequest `json:"search"`
		Before string              `json:"before"`
	}
	if httpapi.Decode(w, r, &input) != nil || store.ValidateSearch(&input.Search) != nil {
		httpapi.Fail(w, r, 400, "invalid_search", "聚合检索或时间范围无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	if a.ES == nil {
		alertSearchFailure(w, r, errors.New("告警检索未配置"))
		return
	}
	if err := a.prepareAlertWorkflow(ctx, user, &input.Search); err != nil {
		alertSearchFailure(w, r, err)
		return
	}
	page, err := a.ES.AlertGroups(ctx, user.TenantID, input.Search, input.Before)
	if err != nil {
		alertSearchFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, page)
}
