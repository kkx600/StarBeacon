package platform

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) protocolQualifications(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	if !contract.ValidID(id) || parseErr != nil || !incidentQuery(r, "engine_sha256", "config_sha256", "profile_sha256") {
		protocolQualificationError(w, r, protocolcap.ErrQualification)
		return
	}
	var selected *protocolcap.Revision
	if len(query) != 0 {
		selected = &protocolcap.Revision{EngineSHA256: query.Get("engine_sha256"), ConfigSHA256: query.Get("config_sha256"), ProfileSHA256: query.Get("profile_sha256")}
		if !selected.Valid() {
			protocolQualificationError(w, r, protocolcap.ErrQualification)
			return
		}
	}
	if a.DB == nil {
		operationError(w, r, errors.New("协议资格存储未配置"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	page, err := a.DB.ProtocolQualifications(ctx, httpapi.Principal(r), id, selected)
	if err != nil {
		protocolQualificationError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, page)
}

// protocolCoverage 按分组、站点和引擎版本汇总协议能力。指定协议时附带每台探针的状态。
func (a *API) protocolCoverage(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !incidentQuery(r, "group_id", "site", "engine_version", "protocol") {
		protocolQualificationError(w, r, protocolcap.ErrQualification)
		return
	}
	if a.DB == nil {
		operationError(w, r, errors.New("协议资格存储未配置"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	page, err := a.DB.ProtocolCoverage(ctx, httpapi.Principal(r), store.ProtocolCoverageQuery{Group: query.Get("group_id"), Site: query.Get("site"), EngineVersion: query.Get("engine_version"), Protocol: query.Get("protocol")})
	if err != nil {
		protocolQualificationError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, page)
}

func (a *API) recordProtocolQualification(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var input protocolcap.Check
	if !contract.ValidID(id) || r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil || input.Validate() != nil {
		protocolQualificationError(w, r, protocolcap.ErrQualification)
		return
	}
	if a.DB == nil || len(a.Signer) != ed25519.PrivateKeySize {
		operationError(w, r, errors.New("协议资格存储或任务签名未配置"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	record, err := a.DB.SaveProtocolQualification(ctx, httpapi.Principal(r), id, input, a.Signer.Public().(ed25519.PublicKey), httpapi.RequestID(r))
	if err != nil {
		protocolQualificationError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, record)
}

func protocolQualificationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, protocolcap.ErrQualification):
		httpapi.Fail(w, r, 400, "invalid_protocol_qualification", err.Error())
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "protocol_qualification_access_denied", "当前账号无权操作协议资格")
	default:
		operationError(w, r, err)
	}
}
