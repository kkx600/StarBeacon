package platform

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) derivePacketAnalysisFrame(w http.ResponseWriter, r *http.Request) {
	ordinal, valid := packetOrdinal(r.PathValue("number"))
	var input packetanalysis.DerivationRequest
	if !valid || httpapi.Decode(w, r, &input) != nil {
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
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	id := r.PathValue("id")
	var output []byte
	var record packetanalysis.DerivationRecord
	err := a.DB.ReadPacketAnalysisFrameSource(ctx, user, id, ordinal, func(frame packetanalysis.Frame, row store.PacketArchive, sample replay.Sample) error {
		raw, err := a.readPacketAnalysisBytes(ctx, user.TenantID, frame, row, sample)
		if err != nil {
			return err
		}
		output, record, err = packetanalysis.Derive(raw, input)
		return err
	})
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		current := httpapi.Principal(r)
		if current.ID != user.ID || current.TenantID != user.TenantID {
			httpapi.Fail(w, r, 403, "permission_changed", "派生制品的读取授权已变化")
			return
		}
		derived, err := a.DB.RecordPacketAnalysisDerivation(ctx, current, id, ordinal, record, httpapi.RequestID(r))
		if err != nil {
			packetAnalysisFailure(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+derived+`.bin"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(output)))
		w.Header().Set("X-Content-SHA256", record.OutputSHA256)
		w.Header().Set("X-Packet-Derivation", derived)
		if _, err := w.Write(output); err != nil {
			panic(http.ErrAbortHandler)
		}
	})(w, r.WithContext(ctx))
}

func (a *API) readPacketAnalysisBytes(ctx context.Context, tenant string, f packetanalysis.Frame, row store.PacketArchive, sample replay.Sample) ([]byte, error) {
	offset, err := strconv.ParseInt(f.DataOffset, 10, 64)
	length := int64(f.Captured)
	if err != nil || offset < 24 || length < 1 || length > 1<<20 {
		return nil, packetanalysis.ErrCapture
	}
	var data bytes.Buffer
	switch {
	case row.ID != "" && a.Packets != nil:
		object := row.ReadObject()
		err = packetarchive.ReadRange(ctx, &data, object.Source(a.Packets, a.ColdPackets), object.Encoding, offset, length)
	case sample.ID != "" && a.Samples != nil && offset <= sample.Size-length:
		input, openErr := a.Samples.Open(ctx, replay.Key(tenant, sample.ID))
		if openErr != nil {
			return nil, packetanalysis.ErrCapture
		}
		defer input.Close()
		if _, err = io.CopyN(io.Discard, input, offset); err == nil {
			_, err = io.CopyN(&data, input, length)
		}
	default:
		return nil, packetanalysis.ErrCapture
	}
	if err != nil || int64(data.Len()) != length || packetarchive.Digest(data.Bytes()) != f.SHA256 {
		return nil, packetanalysis.ErrCapture
	}
	return data.Bytes(), nil
}

func (a *API) comparePacketAnalysisObservations(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Observations []store.PacketAnalysisObservation `json:"observations"`
	}
	if httpapi.Decode(w, r, &input) != nil || len(input.Observations) != 2 {
		packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
		return
	}
	for _, v := range input.Observations {
		if v.Ordinal < 1 || v.Ordinal > packetanalysis.MaxInputPackets {
			packetAnalysisFailure(w, r, packetanalysis.ErrJobInput)
			return
		}
	}
	value, err := a.DB.ComparePacketAnalysis(r.Context(), httpapi.Principal(r), [2]store.PacketAnalysisObservation(input.Observations), httpapi.RequestID(r))
	if err != nil {
		packetAnalysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, value)
}
