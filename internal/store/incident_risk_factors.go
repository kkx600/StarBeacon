package store

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

type riskFact struct {
	doc         model.Alert
	association riskAssociation
	intel       riskIntel
	review      assessment.Record
	responses   []riskResponse
}

func (f *riskFact) ref() string { return "alert/" + f.doc.EventID + "/" + f.doc.RawSHA256 }

type riskMeasure struct {
	value      int
	known, gap bool
	refs       []string
}

func (m *riskMeasure) add(v int, refs ...string) {
	m.value = max(m.value, v)
	m.known = true
	m.refs = append(m.refs, refs...)
}
func (m riskMeasure) input(reason, missing string) analytics.RiskInput {
	high := m.value
	if !m.known || m.gap && m.value < 100 {
		high = 100
		reason = missing
	}
	return analytics.RiskInput{Lower: m.value, Upper: high, Reason: reason, References: m.refs}
}

var riskLevels = map[string]int{"low": 0, "medium": 50, "normal": 50, "high": 75, "critical": 100}

func (f *riskFact) packetProof() string {
	if f.doc.Event.Dataset != "suricata.eve" {
		return ""
	}
	var eve struct {
		Packet string `json:"packet"`
		Info   struct {
			Link int `json:"linktype"`
		} `json:"packet_info"`
		VLANs []uint16 `json:"vlan"`
	}
	if json.Unmarshal([]byte(f.doc.Event.Original), &eve) != nil || eve.Packet == "" || eve.Info.Link != 1 {
		return ""
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(eve.Packet)
	src, e1 := netip.ParseAddr(f.doc.Source.IP)
	dst, e2 := netip.ParseAddr(f.doc.Destination.IP)
	if err != nil || e1 != nil || e2 != nil || !packetarchive.MatchesCapturedFlow(raw, nil, netip.AddrPortFrom(src, f.doc.Source.Port), netip.AddrPortFrom(dst, f.doc.Destination.Port), f.doc.Network.Transport, eve.VLANs) {
		return ""
	}
	return "packet/" + control.Digest(raw)
}

// 端点进程启动必须来自已绑定主机的原始事实。告警标题和人工成功标签均不能单独证明实际影响。
func (f *riskFact) endpointResult() bool {
	if !f.association.endpoint || f.doc.DeviceEndpoint == nil {
		return false
	}
	r, err := contract.ReadDeviceAlertRecord([]byte(f.doc.Event.Original))
	if err != nil {
		return false
	}
	var e struct {
		At    time.Time           `json:"@timestamp"`
		Host  struct{ ID string } `json:"host"`
		Event struct {
			Kind, Outcome  string
			Category, Type []string
		} `json:"event"`
		Process struct {
			Entity     string `json:"entity_id"`
			Executable string `json:"executable"`
		} `json:"process"`
	}
	return json.Unmarshal(r.Alert.Raw, &e) == nil && e.At.Equal(f.doc.Timestamp) && e.Host.ID == f.doc.DeviceEndpoint.HostID &&
		e.Event.Kind == "event" && e.Event.Outcome == "success" && slices.Contains(e.Event.Category, "process") && slices.Contains(e.Event.Type, "start") &&
		e.Process.Entity != "" && e.Process.Executable != ""
}

func shareRiskAsset(a, b *riskFact) bool {
	for id := range a.association.assets {
		if b.association.assets[id] != nil {
			return true
		}
	}
	return false
}

// 人工研判必须明确引用另一条独立端点记录，且两条原文都能归到同一台授权资产。
func reviewedEndpoint(f, other *riskFact) bool {
	a, b, r := f.doc, other.doc, f.review
	return other.association.endpoint && a.EventID != b.EventID && a.RawSHA256 != b.RawSHA256 &&
		(a.DeviceEndpoint == nil || a.DeviceEndpoint.DeviceID != b.DeviceEndpoint.DeviceID) &&
		r.Basis == "human" && r.Spec.Verdict == "confirmed" && shareRiskAsset(f, other) &&
		(slices.Contains(r.Spec.Evidence, b.EventID) || slices.Contains(r.Spec.Evidence, b.RawSHA256) || slices.Contains(r.Spec.Evidence, other.ref()))
}

func riskEvidence(facts []*riskFact, gap bool, start time.Time) (riskMeasure, bool) {
	m := riskMeasure{gap: gap}
	impact := false
	for _, f := range facts {
		m.add(0, f.ref())
		if r := f.packetProof(); r != "" {
			m.add(50, r)
		}
		for _, other := range facts {
			if other == f || !shareRiskAsset(f, other) {
				continue
			}
			a, b := f.doc, other.doc
			sameWire := a.Event.Dataset == "suricata.eve" && b.Event.Dataset == a.Event.Dataset && a.SensorID != b.SensorID &&
				a.Source.IP != "" && a.Destination.IP != "" && a.Network.Transport != "" && a.Rule.ID != "" &&
				a.Timestamp.Equal(b.Timestamp) && a.Source == b.Source && a.Destination == b.Destination && a.Network.Transport == b.Network.Transport && a.Rule.ID == b.Rule.ID
			if sameWire {
				m.add(75, f.ref(), other.ref())
			}
			if !reviewedEndpoint(f, other) {
				continue
			}
			m.add(50, f.ref(), other.ref())
			if a.Event.Dataset == "suricata.eve" || a.SensorID != b.SensorID {
				m.add(75, f.ref(), other.ref())
			}
			if f.review.Spec.Outcome == "success" && other.endpointResult() {
				m.add(100, "assessment/"+a.EventID+"/"+strconv.FormatInt(f.review.Revision, 10))
				impact = impact || !b.Timestamp.Before(start)
			}
		}
	}
	return m, impact
}

func riskFactors(facts []*riskFact, assets map[string]*riskAsset, rawGap, assetGap, verifiedQuiet bool, cutoff time.Time) [6]analytics.RiskInput {
	start := cutoff.Add(-24 * time.Hour)
	detection := riskMeasure{gap: rawGap}
	importance := riskMeasure{gap: assetGap}
	intel := riskMeasure{gap: rawGap}
	responseState := riskMeasure{gap: rawGap}
	behavior := riskMeasure{gap: !verifiedQuiet || rawGap}
	evidence, impact := riskEvidence(facts, rawGap, start)
	digests := map[string]bool{}
	recentAssets := map[string]bool{}
	covered := map[string]bool{}
	for _, a := range assets {
		if n, ok := riskLevels[a.Criticality]; ok && a.Criticality != "medium" {
			importance.add(n, a.ref())
		} else {
			importance.gap = true
		}
	}
	for _, f := range facts {
		if n, ok := riskLevels[f.doc.Severity]; ok && f.doc.Severity != "normal" {
			detection.add(n, f.ref())
		} else {
			detection.gap = true
		}
		if !f.doc.Timestamp.Before(start) {
			digests[f.doc.RawSHA256] = true
			behavior.refs = append(behavior.refs, f.ref())
			for id := range f.association.assets {
				recentAssets[id] = true
			}
		}
		if !f.intel.complete {
			intel.gap = true
		} else {
			intel.add(0, f.intel.revisions...)
		}
		for i, o := range f.intel.origins {
			intel.add(50, o.ref)
			for _, other := range f.intel.origins[:i] {
				if o.author != "" && other.author != "" && o.author != other.author && o.observation == other.observation && o.format == other.format && o.object != other.object && o.digest != other.digest &&
					o.ref != other.ref {
					intel.add(100, o.ref, other.ref)
				}
			}
		}
		if len(f.responses) == 0 {
			responseState.gap = true
		}
		for _, r := range f.responses {
			if r.value < 0 {
				responseState.gap = true
				continue
			}
			responseState.add(r.value, r.ref)
			for _, id := range r.assets {
				covered[id] = true
			}
		}
	}
	for id := range assets {
		if !covered[id] {
			responseState.gap = true
		}
	}
	if verifiedQuiet && len(digests) > 0 {
		// 已回读的同期活动与完整计量内未观测相冲突，只保留已证实的行为下界。
		behavior.gap = true
	}
	switch {
	case impact:
		behavior.add(100, evidence.refs...)
	case len(digests) > 1 && len(recentAssets) > 1:
		behavior.add(75)
	case len(digests) > 1 && len(recentAssets) == 1:
		behavior.add(50)
	case len(digests) > 0:
		behavior.add(25)
	case verifiedQuiet:
		behavior.add(0)
	}
	return [6]analytics.RiskInput{
		detection.input("原始告警最高严重度", "可见告警的严重度尚未全部核实"),
		importance.input("登记资产最高重要性", "资产身份或登记修订不足"),
		behavior.input("近 24 小时原始事实及覆盖已核对", "近 24 小时观测覆盖未核全，保留已证实下界"),
		intel.input("按有效来源修订完成匹配", "情报来源、历史修订或匹配依据不足"),
		evidence.input("已核对可回读的原始证据", "原始证据缺失或无法回读"),
		responseState.input("已核对相关对象的任务状态与回执", "部分对象缺少可核实的处置状态"),
	}
}
