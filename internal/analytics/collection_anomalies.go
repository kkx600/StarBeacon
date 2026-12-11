package analytics

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
)

const CollectionDefinition = "collection-anomalies.v1"

type CollectionQuery struct {
	Window
	Queue    string `json:"queue,omitempty"`
	Page     int    `json:"page,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Snapshot string `json:"snapshot,omitempty"`
}

func (q *CollectionQuery) Normalize(now time.Time) bool {
	if q.Queue == "" {
		q.Queue = "open"
	}
	return slices.Contains([]string{"open", "recovered", "unverified"}, q.Queue) && q.Window.normalizePage(now, &q.Page, &q.Limit, q.Snapshot)
}

type CollectionOrigin struct {
	Sensor       string `json:"sensor_id"`
	Registration string `json:"registration_id"`
	Interface    string `json:"interface,omitempty"`
	Port         string `json:"port_id,omitempty"`
	Engine       string `json:"engine_run_id,omitempty"`
	Config       string `json:"config_sha256,omitempty"`
	Reason       string `json:"reason"`
}

type CollectionAnomaly struct {
	CollectionOrigin
	ID            string     `json:"id"`
	Site          string     `json:"site,omitempty"`
	State         string     `json:"state"`
	Started       time.Time  `json:"first_recorded_at"`
	Updated       time.Time  `json:"last_recorded_at"`
	Confirmed     *time.Time `json:"confirmed_open_at,omitempty"`
	FirstEvidence string     `json:"first_evidence_id"`
	LastEvidence  string     `json:"last_evidence_id"`
}

type CollectionPage struct {
	Definition string              `json:"definition"`
	Tenant     string              `json:"tenant_id"`
	Window     Window              `json:"window"`
	Queue      string              `json:"queue"`
	Snapshot   string              `json:"snapshot"`
	Observed   bool                `json:"observed"`
	Open       int                 `json:"open"`
	Recovered  int                 `json:"recovered"`
	Unverified int                 `json:"unverified"`
	Page       int                 `json:"page"`
	Limit      int                 `json:"limit"`
	Items      []CollectionAnomaly `json:"items"`
}

type collectionEpisode struct {
	item     CollectionAnomaly
	affected uint8
}
type collectionHistory struct {
	active    map[CollectionOrigin]*collectionEpisode
	recovered []CollectionAnomaly
	window    Window
	observed  bool
}

// 以采样和平台记录两者中较晚的时间为生效边界，迟到或稍有时钟偏移的心跳不能改写此前的结论。
func collectionTime(e qualityevent.Event) time.Time {
	at := e.CreatedAt
	if e.Site != nil && e.Site.ObservedAt.After(at) {
		at = e.Site.ObservedAt
	}
	if e.Report.SampledAt != nil && e.Report.SampledAt.After(at) {
		at = *e.Report.SampledAt
	}
	return at.UTC()
}

func (h *collectionHistory) observe(key CollectionOrigin, site, id string, at time.Time, measured, affected uint8) {
	current := h.active[key]
	if measured != 0 {
		h.observed = h.observed || !at.Before(h.window.Start)
		// 老事件只保留网卡名称。首次可比采样可以确认此后的状态，旧期末仍然待核实。
		if current == nil && key.Port != "" {
			old := key
			old.Port = ""
			if legacy := h.active[old]; legacy != nil && legacy.item.State == "unverified" {
				if key.Reason == "driver_drops" && affected == 0 && measured != 3 {
					return
				}
				delete(h.active, old)
				current = legacy
				current.item.CollectionOrigin = key
				h.active[key] = current
			}
		}
	}
	if current == nil {
		if measured != 0 && affected == 0 {
			return
		}
		identity, _ := json.Marshal([]any{id, key})
		current = &collectionEpisode{item: CollectionAnomaly{CollectionOrigin: key, ID: control.Digest(identity), Site: site, State: "unverified", Started: at, FirstEvidence: id}}
		h.active[key] = current
	}
	current.item.Updated, current.item.LastEvidence = at, id
	if measured == 0 {
		return
	}
	current.affected = (current.affected &^ measured) | affected
	if current.affected != 0 {
		current.item.State = "open"
		if current.item.Confirmed == nil {
			current.item.Confirmed = &at
		}
		return
	}
	current.item.State = "recovered"
	if !at.Before(h.window.Start) {
		h.recovered = append(h.recovered, current.item)
	}
	delete(h.active, key)
}

// 仅采用原生捕获、报文截断、解码错误和重组缺口计数，各自保留引擎的原因名称。
func evidenceCounter(key string) bool {
	switch key {
	case "capture.kernel_drops", "capture.errors", "decoder.event.afpacket.trunc_pkt",
		"tcp.reassembly_gap", "decoder.invalid", "decoder.event.ipv4.trunc_pkt", "decoder.event.ipv6.trunc_pkt":
		return true
	}
	return false
}

type collectionReading struct {
	origin             CollectionOrigin
	site, id           string
	at                 time.Time
	measured, affected uint8
}

// CollectionReadings 只保留回算所需的身份、时间和异常状态，不在内存中堆积整份引擎报告。
type CollectionReadings struct {
	readings []collectionReading
}

func (r *CollectionReadings) Add(e qualityevent.Event, tenant string, cutoff time.Time) {
	at := collectionTime(e)
	if e.TenantID != tenant || !at.Before(cutoff) {
		return
	}
	record := func(k CollectionOrigin, site string, measured, affected uint8) {
		r.readings = append(r.readings, collectionReading{k, site, e.ID, at, measured, affected})
	}
	key := CollectionOrigin{Sensor: e.SensorID, Registration: e.RegistrationID}
	if e.Site != nil {
		if !e.Site.Tracked {
			for _, i := range e.Site.Issues {
				key.Interface, key.Reason = i.Interface, i.Reason
				record(key, e.Site.Site, 0, 0)
			}
			return
		}
		for _, c := range e.Site.Samples {
			key.Interface, key.Port, key.Reason = c.Interface, c.PortID, c.Reason
			record(key, e.Site.Site, c.Measured, c.Affected)
		}
		return
	}
	if e.Report.State != "observed" {
		return
	}
	key.Engine, key.Config = e.Report.EngineRunID, e.Report.ConfigSHA256
	for _, c := range e.Report.Counters {
		if !evidenceCounter(c.Key) || c.Kind != "counter" || c.Delta == nil {
			continue
		}
		key.Reason = c.Key
		var affected uint8
		if *c.Delta != "0" {
			affected = 1
		}
		record(key, "", 1, affected)
	}
}

// 按来源、注册代次、网卡或引擎运行身份和异常原因跟踪。重复提醒不会增加期末条数。
func (r *CollectionReadings) history(window Window) collectionHistory {
	h := collectionHistory{active: make(map[CollectionOrigin]*collectionEpisode), window: window}
	slices.SortStableFunc(r.readings, func(a, b collectionReading) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) })
	for _, v := range r.readings {
		h.observe(v.origin, v.site, v.id, v.at, v.measured, v.affected)
	}
	return h
}

func (h collectionHistory) counts() (observed bool, open, unverified int) {
	for _, episode := range h.active {
		switch episode.item.State {
		case "open":
			open++
		case "unverified":
			unverified++
		}
	}
	return h.observed || open > 0, open, unverified
}

// 集团只读取期末计数，无须构造明细分页或序列化证据快照。
func (r *CollectionReadings) Counts(window Window) (observed bool, open, unverified int) {
	return r.history(window).counts()
}

func (r *CollectionReadings) Page(q CollectionQuery, tenant string) CollectionPage {
	h := r.history(q.Window)
	all := h.recovered
	for _, episode := range h.active {
		all = append(all, episode.item)
	}
	slices.SortFunc(all, func(a, b CollectionAnomaly) int { return cmp.Or(b.Updated.Compare(a.Updated), cmp.Compare(a.ID, b.ID)) })
	p := CollectionPage{Definition: CollectionDefinition, Tenant: tenant, Window: q.Window, Queue: q.Queue, Recovered: len(h.recovered), Page: q.Page, Limit: q.Limit, Items: []CollectionAnomaly{}}
	p.Observed, p.Open, p.Unverified = h.counts()
	items := make([]CollectionAnomaly, 0)
	for _, row := range all {
		if row.State == q.Queue {
			items = append(items, row)
		}
	}
	start := min((q.Page-1)*q.Limit, len(items))
	p.Items = append(p.Items, items[start:min(start+q.Limit, len(items))]...)
	raw, _ := json.Marshal([]any{p.Definition, tenant, q.Window, p.Observed, all})
	p.Snapshot = control.Digest(raw)
	return p
}
