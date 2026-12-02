package platform

import (
	"errors"
	"net/http"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) ruleExceptions(w http.ResponseWriter, r *http.Request) {
	if a.DB == nil {
		operationError(w, r, rulepolicy.ErrPolicy)
		return
	}
	id := r.PathValue("id")
	if !incidentQuery(r) || !contract.ValidID(id) {
		httpapi.Fail(w, r, 400, "invalid_rule_exception", rulepolicy.ErrPolicy.Error())
		return
	}
	u := httpapi.Principal(r)
	var result store.RuleExceptionDraft
	var err error
	status := 200
	if r.Method == http.MethodGet {
		result, err = a.DB.RuleExceptions(r.Context(), u, id)
	} else {
		var input struct {
			ExpectedRevision int64              `json:"expected_revision"`
			Entries          []rulepolicy.Entry `json:"entries"`
		}
		if httpapi.Decode(w, r, &input) != nil {
			httpapi.Fail(w, r, 400, "invalid_rule_exception", rulepolicy.ErrPolicy.Error())
			return
		}
		result, err = a.DB.SaveRuleExceptions(r.Context(), u, id, input.ExpectedRevision, input.Entries, httpapi.RequestID(r))
		status = 201
	}
	switch {
	case errors.Is(err, rulepolicy.ErrPolicy):
		httpapi.Fail(w, r, 400, "invalid_rule_exception", err.Error())
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "rule_policy_access_denied", "当前账号无权管理规则例外")
	case err != nil:
		operationError(w, r, err)
	default:
		httpapi.JSON(w, status, result)
	}
}
