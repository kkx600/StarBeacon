package platform

import (
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/datasource"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
)

func (a *API) registerDataSources(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/data-sources", a.Auth.Require(true, a.dataSourceList))
	m.HandleFunc("POST /api/v1/data-sources", a.Auth.Require(true, a.dataSourceCreate))
	m.HandleFunc("POST /api/v1/data-sources/{id}/change", a.Auth.Require(true, a.dataSourceChange))
}

func (a *API) dataSourceList(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	day := time.Now().UTC()
	params := r.URL.Query()
	if raw := params.Get("day"); raw != "" {
		var err error
		day, err = time.Parse(time.DateOnly, raw)
		if err != nil || day.Format(time.DateOnly) != raw || day.After(time.Now()) {
			dataSourceFailure(w, r, datasource.ErrInput)
			return
		}
	}
	page, err := a.DB.DataSources(r.Context(), httpapi.Principal(r), params.Get("cursor"), limit, day)
	if err != nil {
		dataSourceFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, page)
}

func (a *API) dataSourceCreate(w http.ResponseWriter, r *http.Request) {
	var spec datasource.Spec
	if httpapi.Decode(w, r, &spec) != nil || !spec.Valid() {
		dataSourceFailure(w, r, datasource.ErrInput)
		return
	}
	value, err := a.DB.CreateDataSource(r.Context(), httpapi.Principal(r), spec, httpapi.RequestID(r))
	if err != nil {
		dataSourceFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusCreated, value)
}

func (a *API) dataSourceChange(w http.ResponseWriter, r *http.Request) {
	var change datasource.Change
	if httpapi.Decode(w, r, &change) != nil || !change.Valid() {
		dataSourceFailure(w, r, datasource.ErrInput)
		return
	}
	value, err := a.DB.ChangeDataSource(r.Context(), httpapi.Principal(r), r.PathValue("id"), change, httpapi.RequestID(r))
	if err != nil {
		dataSourceFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, value)
}

func dataSourceFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, datasource.ErrInput):
		httpapi.Fail(w, r, http.StatusBadRequest, "invalid_data_source", err.Error())
	case errors.Is(err, datasource.ErrProof):
		httpapi.Fail(w, r, http.StatusConflict, "data_source_unverified", err.Error())
	case errors.Is(err, response.ErrPermission):
		httpapi.Fail(w, r, http.StatusForbidden, "data_source_forbidden", "当前账号没有数据源管理权限")
	default:
		operationError(w, r, err)
	}
}
