package platform

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

func (a *API) pipelineTrace(w http.ResponseWriter, r *http.Request) {
	event := r.PathValue("id")
	if !contract.ValidID(event) || r.URL.RawQuery != "" {
		httpapi.Fail(w, r, 400, "invalid_pipeline_trace", "请选择有效的告警样本编号")
		return
	}
	if a.DB == nil {
		operationError(w, r, packetanalysis.ErrIsolation)
		return
	}
	trace, err := a.DB.PipelineTrace(r.Context(), httpapi.Principal(r), event)
	if err != nil {
		operationError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, trace)
}

func (a *API) annotatePipelineTrace(w http.ResponseWriter, r *http.Request) {
	event := r.PathValue("id")
	var input packetanalysis.LatencyAnnotation
	if !contract.ValidID(event) || r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil || !input.Valid() {
		httpapi.Fail(w, r, 400, "invalid_pipeline_annotation", "请选择原包归档、首包与证据齐备的帧编号")
		return
	}
	if a.DB == nil || a.Packets == nil || a.PacketStaging == "" {
		operationError(w, r, packetanalysis.ErrIsolation)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	actor, request := httpapi.Principal(r), httpapi.RequestID(r)
	trace, source, err := a.DB.PipelinePacketEvidence(ctx, actor, event, input)
	if err != nil {
		pipelineAnnotationError(w, r, err)
		return
	}
	if trace.Evidence != nil {
		httpapi.JSON(w, http.StatusOK, trace)
		return
	}
	release, err := packetarchive.ReserveStaging(a.PacketStaging, source.Evidence.RawBytes)
	if err != nil {
		pipelineAnnotationError(w, r, err)
		return
	}
	defer release()
	file, err := os.CreateTemp(a.PacketStaging, ".pipeline-evidence-")
	if err != nil {
		pipelineAnnotationError(w, r, err)
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := a.stagePacketEvidence(ctx, actor.TenantID, source, file); err != nil {
		pipelineAnnotationError(w, r, err)
		return
	}
	mark, err := packetanalysis.ResolveLatencyEvidence(ctx, file, input, source.Evidence.RawSHA256, trace.Flow, trace.SourceObserved)
	if err != nil {
		pipelineAnnotationError(w, r, err)
		return
	}
	trace, err = a.DB.AttachPipelinePacketEvidence(ctx, actor, event, mark, request)
	if err != nil {
		pipelineAnnotationError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, trace)
}

func pipelineAnnotationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, packetanalysis.ErrLatencyEvidence), errors.Is(err, packetanalysis.ErrCapture):
		httpapi.Fail(w, r, 422, "invalid_pipeline_evidence", packetanalysis.ErrLatencyEvidence.Error())
	default:
		packetAnalysisFailure(w, r, err)
	}
}
