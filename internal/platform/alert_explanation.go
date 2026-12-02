package platform

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/store"
)

type alertExplanationFact struct {
	Domain string `json:"domain"`
	Label  string `json:"label"`
	Value  string `json:"value"`
}

type alertExplanation struct {
	EventID     string                 `json:"event_id"`
	RawSHA256   string                 `json:"raw_sha256"`
	ObservedAt  time.Time              `json:"observed_at"`
	Facts       []alertExplanationFact `json:"facts"`
	Unavailable []string               `json:"unavailable"`
}

func (a *API) alertExplanation(w http.ResponseWriter, r *http.Request) {
	id, digest := r.PathValue("id"), r.URL.Query().Get("sha256")
	if !contract.ValidID(id) || !assessment.ValidDigest(digest) || len(r.URL.Query()) != 1 || len(r.URL.Query()["sha256"]) != 1 {
		httpapi.Fail(w, r, 400, "invalid_alert_evidence", "请选择有效的告警编号和原始摘要")
		return
	}
	if a.ES == nil || a.DB == nil {
		httpapi.Fail(w, r, 503, "alert_evidence_unavailable", "告警证据服务暂不可用")
		return
	}
	user := httpapi.Principal(r)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	alert, err := a.ES.ReadAlertEvidence(ctx, user.TenantID, id, digest)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, store.ErrAlertIdentity) {
		// 告警证据读取统一隐藏非本租户及摘要不匹配的材料。
		httpapi.Fail(w, r, 404, "not_found", "当前告警证据不可读取")
		return
	}
	if err != nil {
		httpapi.Fail(w, r, 503, "alert_evidence_unavailable", "告警证据服务暂不可用")
		return
	}
	out := alertExplanation{EventID: id, RawSHA256: digest, ObservedAt: alert.ObservedAt,
		Facts: []alertExplanationFact{}, Unavailable: []string{}}
	add := func(domain, label, value string) {
		if strings.TrimSpace(value) != "" {
			out.Facts = append(out.Facts, alertExplanationFact{domain, label, value})
		}
	}
	add("rule", "检测规则", alert.Rule.Name)
	add("rule", "规则编号", alert.Rule.ID)
	add("rule", "规则修订", alert.Rule.Revision)
	add("traffic", "源地址", alert.Source.IP)
	add("traffic", "目的地址", alert.Destination.IP)
	add("traffic", "传输协议", alert.Network.Transport)
	add("traffic", "应用协议", alert.Network.Protocol)
	if hits, err := a.DB.AlertWatchlistHits(ctx, user, id, digest); err == nil {
		add("intel", "登记名单命中", strconv.Itoa(len(hits.Items)))
		for n, hit := range hits.Items {
			if n == 5 {
				break
			}
			add("intel", "名单与修订", hit.ListID+" / "+strconv.FormatInt(hit.ListRevision, 10))
		}
	} else {
		out.Unavailable = append(out.Unavailable, "intel")
	}
	if user.Role == "admin" {
		trace, err := a.DB.PipelineTrace(ctx, user, id)
		if err == nil && trace.SensorID == alert.SensorID && trace.Registration == alert.RegistrationID && trace.Evidence != nil {
			add("packet", "原包归档编号", trace.Evidence.ArchiveID)
			add("packet", "证据齐备时间", trace.Evidence.Ready.CapturedAt.UTC().Format(time.RFC3339Nano))
		} else if !errors.Is(err, pgx.ErrNoRows) && (err != nil || trace.Registration != alert.RegistrationID) {
			out.Unavailable = append(out.Unavailable, "packet")
		}
	}
	httpapi.JSON(w, 200, out)
}
