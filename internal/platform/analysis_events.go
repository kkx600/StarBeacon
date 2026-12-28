package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/llm"
)

type analysisUpdate struct {
	ID              string `json:"id"`
	State           string `json:"state"`
	CancelRequested bool   `json:"cancel_requested"`
}

func (a *API) analysisJobEvents(w http.ResponseWriter, r *http.Request) {
	user, id := httpapi.Principal(r), r.PathValue("id")
	ctx, stop := context.WithTimeout(r.Context(), llm.MaxTimeout+time.Minute)
	defer stop()
	// 状态恢复需要写库，只在开头和之后每隔一段时间执行；其余时间只读取进度。
	var recovered time.Time
	read := func() (analysisUpdate, string, error) {
		if time.Since(recovered) >= 15*time.Second {
			recovered = time.Now()
			job, err := a.DB.AnalysisJob(ctx, user, id)
			if err != nil || job.State != "running" {
				return analysisUpdate{job.ID, job.State, job.CancelRequested}, "", err
			}
		}
		value, err := a.DB.AnalysisProgress(ctx, user, id)
		return analysisUpdate{value.ID, value.State, value.CancelRequested}, value.Text, err
	}
	latest, text, err := read()
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	last, sent := analysisUpdate{}, ""
	var lastWrite time.Time
	ticker := time.NewTicker(400 * time.Millisecond)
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
		}
		if text != sent && text != "" {
			data, _ := json.Marshal(map[string]string{"id": latest.ID, "text": text})
			if _, err := fmt.Fprintf(w, "event: text\ndata: %s\n\n", data); err != nil || controller.Flush() != nil {
				return
			}
			sent, lastWrite = text, time.Now()
		}
		if time.Since(lastWrite) >= 15*time.Second {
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
		latest, text, err = read()
		if err != nil {
			return
		}
	}
}
