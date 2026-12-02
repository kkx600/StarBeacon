package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
)

type analysisUpdate struct {
	ID              string `json:"id"`
	State           string `json:"state"`
	CancelRequested bool   `json:"cancel_requested"`
}

func (a *API) analysisJobEvents(w http.ResponseWriter, r *http.Request) {
	user, id := httpapi.Principal(r), r.PathValue("id")
	ctx, stop := context.WithTimeout(r.Context(), 150*time.Second)
	defer stop()
	read := func() (analysisUpdate, error) {
		job, err := a.DB.AnalysisJob(ctx, user, id)
		return analysisUpdate{job.ID, job.State, job.CancelRequested}, err
	}
	latest, err := read()
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	last := analysisUpdate{}
	var lastWrite time.Time
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if latest != last {
			data, _ := json.Marshal(latest)
			if _, err := fmt.Fprintf(w, "event: job\ndata: %s\n\n", data); err != nil || controller.Flush() != nil {
				return
			}
			last = latest
			lastWrite = time.Now()
		} else if time.Since(lastWrite) >= 15*time.Second {
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil || controller.Flush() != nil {
				return
			}
			lastWrite = time.Now()
		}
		if latest.State != "queued" && latest.State != "running" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		latest, err = read()
		if err != nil {
			return
		}
	}
}
