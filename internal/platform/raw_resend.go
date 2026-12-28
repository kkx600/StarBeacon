package platform

import (
	"errors"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func rawArchiveFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, model.ErrUnauthenticated):
		httpapi.Fail(w, r, 403, "forbidden", "当前账号无权管理原文转发")
	case errors.Is(err, store.ErrResendWindow):
		httpapi.Fail(w, r, 400, "invalid_resend_window", err.Error())
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "resend_conflict", "该渠道已有补发在进行，或补发已经结束，请刷新后查看")
	default:
		notificationFailure(w, r, err)
	}
}

// rawArchiveHours 对照每小时平台保存的原始记录与已发送的数量。
func (a *API) rawArchiveHours(w http.ResponseWriter, r *http.Request) {
	channel, hours := r.PathValue("channel"), 24
	if !browseQuery(r.URL.Query(), "hours") || !browseNumber(r.URL.Query(), "hours", 1, 31*24, &hours) || !contract.ValidID(channel) {
		notificationFailure(w, r, store.ErrNotificationQuery)
		return
	}
	if a.DB == nil || a.ES == nil {
		notificationFailure(w, r, nil)
		return
	}
	user := httpapi.Principal(r)
	end := time.Now().UTC().Truncate(time.Hour).Add(time.Hour)
	start := end.Add(-time.Duration(hours) * time.Hour)
	sent, resends, err := a.DB.RawArchiveHours(r.Context(), user, channel, start, end)
	if err != nil {
		rawArchiveFailure(w, r, err)
		return
	}
	stored, err := a.ES.RawEventCounts(r.Context(), user.TenantID, start, end)
	if err != nil {
		httpapi.Fail(w, r, 503, "search_unavailable", "平台保存数量统计未完成，请稍后重试")
		return
	}
	known := map[time.Time]store.RawArchiveHour{}
	for _, item := range sent {
		known[item.Hour.UTC()] = item
	}
	items := make([]store.RawArchiveHour, 0, hours)
	for hour := end.Add(-time.Hour); !hour.Before(start); hour = hour.Add(-time.Hour) {
		item := known[hour]
		item.Hour, item.Stored = hour, stored[hour]
		items = append(items, item)
	}
	httpapi.JSON(w, 200, map[string]any{"items": items, "resends": resends})
}

func (a *API) createRawResend(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	}
	if !contract.ValidID(r.PathValue("channel")) || r.URL.RawQuery != "" || httpapi.Decode(w, r, &input) != nil {
		rawArchiveFailure(w, r, store.ErrResendWindow)
		return
	}
	item, err := a.DB.CreateRawResend(r.Context(), httpapi.Principal(r), r.PathValue("channel"), input.Start, input.End, httpapi.RequestID(r))
	if err != nil {
		rawArchiveFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 201, item)
}

func (a *API) cancelRawResend(w http.ResponseWriter, r *http.Request) {
	if !contract.ValidID(r.PathValue("channel")) || !contract.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
		notificationFailure(w, r, store.ErrNotificationQuery)
		return
	}
	if err := a.DB.CancelRawResend(r.Context(), httpapi.Principal(r), r.PathValue("channel"), r.PathValue("id"), httpapi.RequestID(r)); err != nil {
		rawArchiveFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"cancelled": true})
}
