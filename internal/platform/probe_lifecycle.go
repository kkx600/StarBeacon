package platform

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerProbeLifecycle(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/sensors/{id}/lifecycle", a.Auth.Require(true, a.probeLifecycle))
	m.HandleFunc("POST /api/v1/sensors/{id}/lifecycle", a.Auth.Require(true, a.beginProbeLifecycle))
	m.HandleFunc("POST /api/v1/sensors/{id}/lifecycle/{operation}/finish", a.Auth.Require(true, a.finishProbeLifecycle))
}

func (a *API) probeLifecycle(w http.ResponseWriter, r *http.Request) {
	if !contract.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
		probeFailure(w, r, probepki.ErrInput)
		return
	}
	if a.DB == nil {
		probeLifecycleUnavailable(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := a.DB.ProbeLifecycle(ctx, httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		probeLifecycleError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"operation": result})
}

func (a *API) beginProbeLifecycle(w http.ResponseWriter, r *http.Request) {
	var input store.ProbeLifecycleInput
	if !probeDecode(w, r, &input, []string{"kind", "target_tenant_id"}) {
		return
	}
	if a.DB == nil || len(a.Signer) != ed25519.PrivateKeySize {
		probeLifecycleUnavailable(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	actor := httpapi.Principal(r)
	out, err := a.DB.BeginProbeLifecycle(ctx, actor, r.PathValue("id"), input, a.Signer)
	if err != nil {
		probeLifecycleError(w, r, err)
		return
	}
	a.wakeProbeLifecycle(actor.TenantID, out.SensorID)
	httpapi.JSON(w, http.StatusAccepted, out)
}

func (a *API) finishProbeLifecycle(w http.ResponseWriter, r *http.Request) {
	var input struct{}
	if !probeDecode(w, r, &input, []string{}) {
		return
	}
	if a.DB == nil || len(a.Signer) != ed25519.PrivateKeySize {
		probeLifecycleUnavailable(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	actor := httpapi.Principal(r)
	out, err := a.DB.FinishProbeLifecycle(ctx, actor, r.PathValue("id"), r.PathValue("operation"), a.Signer)
	if err != nil {
		probeLifecycleError(w, r, err)
		return
	}
	if a.Authority != nil && out.CertsPending > 0 {
		if items, err := a.DB.PendingProbeLifecycleCertificates(ctx, actor, out.SensorID, out.Registration); err == nil {
			var group sync.WaitGroup
			for _, cert := range items {
				group.Go(func() { a.revokeProbeAtCA(ctx, actor.TenantID, cert) })
			}
			group.Wait()
			if current, err := a.DB.ProbeLifecycle(ctx, actor, out.SensorID); err == nil && current != nil {
				out.CertsPending = current.CertsPending
			}
		}
	}
	a.wakeProbeLifecycle(actor.TenantID, out.SensorID)
	httpapi.JSON(w, http.StatusOK, out)
}

func (a *API) wakeProbeLifecycle(tenant, sensor string) {
	if a.Wakeup != nil {
		a.Wakeup.Notify(tenant, sensor)
	}
}

func probeLifecycleUnavailable(w http.ResponseWriter, r *http.Request) {
	httpapi.Fail(w, r, http.StatusServiceUnavailable, "probe_lifecycle_unavailable", "探针迁移与退役服务异常，请稍后重试")
}

func probeLifecycleError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrProbeTarget):
		httpapi.Fail(w, r, http.StatusConflict, "probe_target_unavailable", err.Error())
	case errors.Is(err, store.ErrProbeDrainPending):
		httpapi.Fail(w, r, http.StatusConflict, "probe_drain_pending", err.Error())
	default:
		probeFailure(w, r, err)
	}
}
