package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

func (a *API) registerPacketAnalysis(m *http.ServeMux) {
	guard := func(handler http.HandlerFunc) http.HandlerFunc {
		return a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
			if a.DB == nil {
				httpapi.Fail(w, r, 503, "packet_analysis_unavailable", "数据包分析目录不可用")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			handler(w, r)
		})
	}
	m.HandleFunc("GET /api/v1/packet-analysis/jobs", guard(a.packetAnalysisJobs))
	m.HandleFunc("POST /api/v1/packet-analysis/jobs", guard(a.createPacketAnalysis))
	m.HandleFunc("GET /api/v1/packet-analysis/jobs/{id}", guard(a.packetAnalysisJob))
	m.HandleFunc("POST /api/v1/packet-analysis/jobs/{id}/cancel", guard(a.cancelPacketAnalysis))
	m.HandleFunc("GET /api/v1/packet-analysis/jobs/{id}/packets", guard(a.packetAnalysisFrames))
	m.HandleFunc("GET /api/v1/packet-analysis/jobs/{id}/packets/{number}", guard(a.packetAnalysisFrame))
	m.HandleFunc("POST /api/v1/packet-analysis/jobs/{id}/packets/{number}/derive", guard(a.derivePacketAnalysisFrame))
	m.HandleFunc("POST /api/v1/packet-analysis/jobs/{id}/exports", guard(a.authorizePacketAnalysisDownload))
	m.HandleFunc("POST /api/v1/packet-analysis/jobs/{id}/download", guard(a.downloadPacketAnalysis))
	m.HandleFunc("POST /api/v1/packet-analysis/jobs/{id}/hold", guard(a.holdPacketAnalysis))
	m.HandleFunc("POST /api/v1/packet-analysis/observations/compare", guard(a.comparePacketAnalysisObservations))
	m.HandleFunc("POST /api/v1/packet-analysis/decryption/verify", guard(a.verifyPacketDecryption))
	m.HandleFunc("POST /api/v1/packet-analysis/mirror/compare", guard(a.compareMirrorArchives))
	m.HandleFunc("GET /api/v1/packet-analysis/protocols", a.Auth.Require(false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		httpapi.JSON(w, 200, a.PacketParser.Catalog())
	}))
}

func (a *API) packetAnalysisReady() bool {
	return a.PacketAnalysisEnabled && a.Jobs != nil && a.JobsReady != nil && a.JobsReady()
}

func (a *API) packetAnalysisJobs(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	if !incidentQuery(r, "cursor", "limit") {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	rows, next, err := a.DB.PacketAnalyses(r.Context(), httpapi.Principal(r), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": rows, "next": next, "available": a.packetAnalysisReady(), "profile": packetanalysis.Profile,
		"decryption_available": a.PacketParser != nil && a.PacketKeyReferences != nil})
}

func (a *API) createPacketAnalysis(w http.ResponseWriter, r *http.Request) {
	if !a.packetAnalysisReady() {
		httpapi.Fail(w, r, 503, "packet_analysis_unavailable", "TShark 4.6.9 离线解析服务未就绪")
		return
	}
	var input packetanalysis.Input
	if err := httpapi.Decode(w, r, &input); err != nil {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	out, err := a.DB.CreatePacketAnalysis(r.Context(), httpapi.Principal(r), input, r.Header.Get("Idempotency-Key"), httpapi.RequestID(r), a.Jobs)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 202, out)
}

func (a *API) packetAnalysisJob(w http.ResponseWriter, r *http.Request) {
	out, err := a.DB.PacketAnalysis(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) cancelPacketAnalysis(w http.ResponseWriter, r *http.Request) {
	out, err := a.DB.CancelPacketAnalysis(r.Context(), httpapi.Principal(r), r.PathValue("id"), httpapi.RequestID(r), a.Jobs)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func packetOrdinal(value string) (uint32, bool) {
	ordinal, err := strconv.ParseUint(value, 10, 32)
	return uint32(ordinal), err == nil && ordinal > 0 && ordinal <= packetanalysis.MaxInputPackets && strconv.FormatUint(ordinal, 10) == value
}

func (a *API) packetAnalysisFrames(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	var after uint32
	if afterToken := r.URL.Query().Get("after"); afterToken != "" {
		after, ok = packetOrdinal(afterToken)
	}
	if !ok || !incidentQuery(r, "after", "limit") {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	out, err := a.DB.PacketAnalysisFrames(r.Context(), httpapi.Principal(r), r.PathValue("id"), after, limit)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) packetAnalysisFrame(w http.ResponseWriter, r *http.Request) {
	ordinal, ok := packetOrdinal(r.PathValue("number"))
	if !ok {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	out, err := a.DB.PacketAnalysisFrame(r.Context(), httpapi.Principal(r), r.PathValue("id"), ordinal, httpapi.RequestID(r))
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) authorizePacketAnalysisDownload(w http.ResponseWriter, r *http.Request) {
	out, err := a.DB.AuthorizePacketAnalysisDownload(r.Context(), httpapi.Principal(r), r.PathValue("id"), httpapi.RequestID(r))
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 201, out)
}

func (a *API) downloadPacketAnalysis(w http.ResponseWriter, r *http.Request) {
	if a.Packets == nil || a.PacketStaging == "" {
		httpapi.Fail(w, r, 503, "packet_storage_unavailable", "取证制品存储未配置")
		return
	}
	var input struct {
		Token string `json:"token"`
	}
	if err := httpapi.Decode(w, r, &input); err != nil {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	select {
	case packetDownloads <- struct{}{}:
		defer func() { <-packetDownloads }()
	default:
		packetAnalysisFailure(w, r, packetanalysis.ErrJobLimit)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	u, id := httpapi.Principal(r), r.PathValue("id")
	artifact, err := a.DB.ConsumePacketAnalysisDownload(ctx, u, id, input.Token, httpapi.RequestID(r))
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	release, err := packetarchive.ReserveStaging(a.PacketStaging, artifact.Bytes)
	if err != nil {
		httpapi.Fail(w, r, 503, "packet_staging_unavailable", "取证制品暂存空间不足")
		return
	}
	defer release()
	file, err := a.stagePacketAnalysisDownload(ctx, u.TenantID, id, artifact)
	if err != nil {
		httpapi.Fail(w, r, 503, "packet_object_unconfirmed", "取证制品版本或摘要当前无法核验")
		return
	}
	defer file.Close()
	defer os.Remove(file.Name())
	a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		current := httpapi.Principal(r)
		if current.ID != u.ID || current.TenantID != u.TenantID {
			httpapi.Fail(w, r, 403, "permission_changed", "取证制品的下载授权已变化")
			return
		}
		if err := a.DB.RecheckPacketAnalysisDownload(ctx, current, id, artifact, httpapi.RequestID(r)); err != nil {
			packetAnalysisFailure(w, r, err)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Minute))
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.zip"`)
		w.Header().Set("Content-Length", strconv.FormatInt(artifact.Bytes, 10))
		w.Header().Set("X-Content-SHA256", artifact.SHA256)
		if _, err := io.Copy(w, file); err != nil {
			panic(http.ErrAbortHandler)
		}
	})(w, r.WithContext(ctx))
}

func (a *API) stagePacketAnalysisDownload(ctx context.Context, tenant, id string, artifact packetanalysis.Artifact) (_ *os.File, err error) {
	if artifact.Bytes < 1 || artifact.Bytes > packetanalysis.MaxArtifactBytes {
		return nil, packetanalysis.ErrCapture
	}
	object, err := a.Packets.Range(ctx, packetarchive.AnalysisObjectKey(tenant, id, artifact.SHA256), artifact.Version, 0, artifact.Bytes)
	if err != nil {
		return nil, err
	}
	defer object.Close()
	file, err := os.CreateTemp(a.PacketStaging, ".packet-analysis-download-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = file.Close()
			_ = os.Remove(file.Name())
		}
	}()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, hash), &io.LimitedReader{R: object, N: artifact.Bytes + 1})
	if err != nil || size != artifact.Bytes || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		return nil, packetanalysis.ErrCapture
	}
	_, err = file.Seek(0, io.SeekStart)
	return file, err
}

func (a *API) holdPacketAnalysis(w http.ResponseWriter, r *http.Request) {
	var hold struct {
		Days   int    `json:"days"`
		Reason string `json:"reason"`
	}
	if err := httpapi.Decode(w, r, &hold); err != nil {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	out, err := a.DB.HoldPacketAnalysis(r.Context(), httpapi.Principal(r), r.PathValue("id"), hold.Reason, httpapi.RequestID(r), hold.Days)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func packetAnalysisFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, packetanalysis.ErrDisplayFilter) || errors.Is(err, packetanalysis.ErrJobInput) || errors.Is(err, packetanalysis.ErrDerivation):
		httpapi.Fail(w, r, 400, "invalid_request", err.Error())
	case errors.Is(err, packetanalysis.ErrJobLimit):
		httpapi.Fail(w, r, 429, "packet_analysis_limit", err.Error())
	case errors.Is(err, packetanalysis.ErrOutputLimit):
		httpapi.Fail(w, r, 413, "packet_analysis_output_limit", err.Error())
	case errors.Is(err, packetanalysis.ErrCapture):
		httpapi.Fail(w, r, 503, "packet_object_unconfirmed", err.Error())
	default:
		operationError(w, r, err)
	}
}
