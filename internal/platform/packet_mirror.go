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

func (a *API) compareMirrorArchives(w http.ResponseWriter, r *http.Request) {
	if a.Packets == nil || a.PacketStaging == "" {
		operationError(w, r, packetanalysis.ErrIsolation)
		return
	}
	var input struct {
		Reference string                             `json:"reference_archive_id"`
		Observed  string                             `json:"observed_archive_id"`
		Upstream  *packetanalysis.MirrorPortCounters `json:"upstream,omitempty"`
	}
	if !incidentQuery(r) || httpapi.Decode(w, r, &input) != nil || !contract.ValidID(input.Reference) || !contract.ValidID(input.Observed) || input.Reference == input.Observed {
		httpapi.Fail(w, r, 400, "invalid_mirror_pair", "请选择独立参照归档和待核对的原包归档")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	u := httpapi.Principal(r)
	rows, err := a.DB.MirrorEvidence(ctx, u, input.Reference, input.Observed, httpapi.RequestID(r))
	if errors.Is(err, packetanalysis.ErrJobInput) {
		httpapi.Fail(w, r, 400, "invalid_mirror_pair", "参照归档需来自独立探针")
		return
	}
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	begin, end := *rows[0].Evidence.CaptureStart, *rows[0].Evidence.CaptureEnd
	if value := *rows[1].Evidence.CaptureStart; value.After(begin) {
		begin = value
	}
	if value := *rows[1].Evidence.CaptureEnd; value.Before(end) {
		end = value
	}
	if !end.After(begin) {
		httpapi.Fail(w, r, 400, "mirror_window_disjoint", "两份归档的观测时间没有重叠")
		return
	}
	release, err := packetarchive.ReserveStaging(a.PacketStaging, rows[0].Evidence.RawBytes+rows[1].Evidence.RawBytes)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	defer release()
	var files [2]*os.File
	for i, row := range rows {
		file, err := os.CreateTemp(a.PacketStaging, ".mirror-archive-evidence-")
		if err != nil {
			packetAnalysisFailure(w, r, err)
			return
		}
		defer os.Remove(file.Name())
		defer file.Close()
		if err := a.stagePacketEvidence(ctx, u.TenantID, row, file); err != nil {
			packetAnalysisFailure(w, r, err)
			return
		}
		files[i] = file
	}
	result, err := packetanalysis.CompareMirrorArchives(ctx, files[0], files[1], begin, end)
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	if input.Upstream != nil && result.AttachUpstream(*input.Upstream) != nil {
		httpapi.Fail(w, r, 422, "invalid_mirror_upstream", "请提供同一对比窗口的上游镜像端口计数及目标速率")
		return
	}
	httpapi.JSON(w, 200, map[string]any{"reference": rows[0].Evidence, "observed": rows[1].Evidence, "comparison": result})
}
