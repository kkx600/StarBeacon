package platform

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/rulematch"
)

// alertRuleView 说明告警为什么命中。内置规则不提供原文和条件内容，只给出需要标出的位置。
type alertRuleView struct {
	PackageName     string                `json:"package_name"`
	PackageRevision int64                 `json:"package_revision"`
	Builtin         bool                  `json:"builtin,omitempty"`
	Text            string                `json:"text,omitempty"`
	Confidence      string                `json:"confidence,omitempty"`
	UpdatedAt       string                `json:"updated_at,omitempty"`
	Limits          []rulematch.Limit     `json:"limits"`
	Conditions      []rulematch.Condition `json:"conditions"`
}

func alertRule(found matchedRule, rule rulematch.Rule, conditions []rulematch.Condition) alertRuleView {
	out := alertRuleView{PackageName: found.PackageName, PackageRevision: found.PackageRevision, Builtin: found.Builtin, Limits: []rulematch.Limit{}, Conditions: conditions}
	if !found.Builtin {
		out.Text, out.Confidence, out.UpdatedAt, out.Limits = found.Rule.Text, rule.Confidence, rule.UpdatedAt, rule.Limits
		return out
	}
	out.Conditions = make([]rulematch.Condition, len(conditions))
	for i, item := range conditions {
		out.Conditions[i] = rulematch.Condition{Place: item.Place, Ranges: item.Ranges}
	}
	return out
}

func (a *API) alertRuleMatch(w http.ResponseWriter, r *http.Request) {
	id, digest := r.PathValue("id"), r.URL.Query().Get("sha256")
	if !browseQuery(r.URL.Query(), "sha256") || !contract.ValidID(id) || !assessment.ValidDigest(digest) {
		httpapi.Fail(w, r, 400, "invalid_alert_evidence", "请选择有效的告警编号和原始摘要")
		return
	}
	if a.ES == nil || a.DB == nil {
		httpapi.Fail(w, r, 503, "alert_evidence_unavailable", "告警证据服务暂不可用")
		return
	}
	// 首次解析大规则包需要数秒，不受浏览器取消影响，后续请求直接复用。
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	tenant := httpapi.Principal(r).TenantID
	event, err := a.ES.ReadEventSource(ctx, tenant, "alerts", id, digest)
	if err != nil {
		operationError(w, r, err)
		return
	}
	packets, err := readEventPackets(event)
	if err != nil {
		httpapi.Fail(w, r, 422, "invalid_alert_evidence", "告警携带的内容无法读取")
		return
	}
	found, err := a.eventRule(ctx, tenant, packets)
	if err != nil {
		operationError(w, r, err)
		return
	}
	if found == nil {
		httpapi.Fail(w, r, 404, "rule_not_found", "现有规则包中没有这条规则")
		return
	}
	rule, _ := rulematch.Parse(found.Rule.Text)
	httpapi.JSON(w, 200, alertRule(*found, rule, rule.Locate(packets.evidence())))
}

func (a *API) eventRule(ctx context.Context, tenant string, event eventPackets) (*matchedRule, error) {
	sid, err := strconv.ParseUint(event.Rule, 10, 32)
	if err != nil || sid == 0 {
		return nil, nil
	}
	revision, _ := strconv.ParseUint(event.RuleRevision, 10, 32)
	return a.findRule(ctx, tenant, sid, revision)
}

func (e eventPackets) evidence() rulematch.Evidence {
	out := rulematch.Evidence{Payload: e.Payload, Packet: e.Packet}
	if e.Source.IsValid() && e.Destination.IsValid() {
		out.Source, out.Destination = e.Source.Addr().String(), e.Destination.Addr().String()
	}
	return out
}

// sessionHit 是会话中与规则最吻合的一段。Ranges 与告警规则的条件逐一对应。
type sessionHit struct {
	Segment int                 `json:"segment"`
	Ranges  [][]rulematch.Range `json:"ranges"`
}

type alertConversation struct {
	packetanalysis.Conversation
	Hit *sessionHit `json:"hit,omitempty"`
}

// locateSession 取满足条件最多的一段；数量相同时先取告警所指路径的报文，再取离告警时刻最近的一段。
func locateSession(rule rulematch.Rule, talk packetanalysis.Conversation, event eventPackets) *sessionHit {
	evidence := event.evidence()
	evidence.Packet = nil
	seconds := 0.0
	if talk.StartedAt != nil {
		seconds = event.At.Sub(*talk.StartedAt).Seconds()
	}
	var best *sessionHit
	score, same, distance := 0, false, math.Inf(1)
	for index, segment := range talk.Segments {
		evidence.Payload = segment.Bytes
		if len(segment.Bytes) == 0 {
			continue
		}
		conditions := rule.Locate(evidence)
		count := rulematch.Hits(conditions)
		if count == 0 || count < score {
			continue
		}
		at, _ := strconv.ParseFloat(segment.Time, 64)
		own, gap := event.Path != "" && requestPath(segment) == event.Path, math.Abs(at-seconds)
		if count == score && (same && !own || same == own && gap >= distance) {
			continue
		}
		score, same, distance = count, own, gap
		best = &sessionHit{Segment: index, Ranges: make([][]rulematch.Range, len(conditions))}
		for i, item := range conditions {
			best.Ranges[i] = []rulematch.Range{}
			if item.Place == rulematch.PlacePayload {
				best.Ranges[i] = item.Ranges
			}
		}
	}
	return best
}

func requestPath(segment packetanalysis.BrowseSegment) string {
	if segment.HTTP == nil {
		return ""
	}
	line := segment.HTTP.Request
	if line == "" {
		line, _, _ = strings.Cut(string(segment.Bytes[:min(segment.HTTP.Head, len(segment.Bytes))]), "\n")
	}
	if fields := strings.Fields(line); len(fields) > 1 {
		return fields[1]
	}
	return ""
}
