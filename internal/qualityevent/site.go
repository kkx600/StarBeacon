package qualityevent

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

const SiteInput = "site_input"

type SiteObservation struct {
	Site       string      `json:"site,omitempty"`
	ObservedAt time.Time   `json:"observed_at"`
	Issues     []SiteIssue `json:"issues"`
	Tracked    bool        `json:"collection_tracked,omitempty"`
	Samples    []SiteCheck `json:"samples,omitempty"`
}

type SiteIssue struct {
	Interface string `json:"interface"`
	Reason    string `json:"reason"`
}

type SiteState struct {
	Registration string                    `json:"registration,omitempty"`
	ObservedAt   time.Time                 `json:"observed_at,omitzero"`
	Ports        map[string]SitePort       `json:"ports,omitempty"`
	Fingerprint  string                    `json:"fingerprint,omitempty"`
	EmittedAt    time.Time                 `json:"emitted_at,omitzero"`
	QuietSince   time.Time                 `json:"quiet_since,omitzero"`
	Checks       map[string]siteCheckState `json:"collection_checks,omitempty"`
}

type SitePort struct {
	Index     int       `json:"index"`
	MAC       string    `json:"mac"`
	Packets   *string   `json:"packets,omitempty"`
	Dropped   *string   `json:"dropped,omitempty"`
	Missed    *string   `json:"missed,omitempty"`
	IdleSince time.Time `json:"idle_since,omitzero"`
}

func ValidSite(value string) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= 128 && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validInterface(name string) bool {
	return len(name) > 0 && len(name) <= 64 && !strings.ContainsAny(name, "/\\ \t\r\n\x00")
}

// ObserveSite 仅从托管配置、已取得的网卡清单和原生驱动统计判断站点观测。空闲表示镜像网卡无收包增量。
func ObserveSite(registration, site string, health model.HostHealth, previous SiteState, now time.Time) (SiteState, SiteObservation, Signal, bool) {
	var capture struct {
		Managed    bool     `json:"managed"`
		Interfaces []string `json:"interfaces"`
	}
	if health.ProbeDrain != nil || !health.ObservedAt.After(previous.ObservedAt) && previous.Registration == registration ||
		health.ObservedAt.Before(now.Add(-time.Minute)) || health.ObservedAt.After(now.Add(5*time.Second)) ||
		!ValidSite(site) || json.Unmarshal(health.Capture, &capture) != nil || !capture.Managed || len(capture.Interfaces) > 16 {
		return previous, SiteObservation{}, Signal{}, false
	}
	if previous.Registration != registration {
		previous = SiteState{Registration: registration}
	}
	next := previous
	next.ObservedAt = health.ObservedAt
	next.Ports = make(map[string]SitePort)
	next.Checks = make(map[string]siteCheckState)
	observation := SiteObservation{Site: site, ObservedAt: health.ObservedAt, Tracked: true}
	interfaces := make(map[string]model.NetworkInterface, len(health.NetworkInterfaces))
	for _, row := range health.NetworkInterfaces {
		interfaces[row.Name] = row
	}
	comparable := health.ObservedAt.Sub(previous.ObservedAt) <= 45*time.Second
	known := 0
	seen := make(map[string]bool)
	for _, name := range capture.Interfaces {
		if !validInterface(name) || seen[name] {
			return previous, SiteObservation{}, Signal{}, false
		}
		seen[name] = true
		// 缺测可以跨多个心跳。保留仍在配置的网卡上一次可证实的结论。
		for _, reason := range siteReasons {
			key := name + "/" + reason
			if state, ok := previous.Checks[key]; ok {
				next.Checks[key] = state
			}
		}
		iface, present := interfaces[name]
		if len(interfaces) > 0 && (!present || !iface.Up || iface.Carrier != nil && !*iface.Carrier) {
			observation.Issues = append(observation.Issues, SiteIssue{name, "mirror_source_missing"})
			next.confirm(&observation, SiteCheck{Interface: name, Reason: "mirror_source_missing", Measured: 1, Affected: 1})
			known++
			continue
		}
		if !present {
			continue
		}
		current := SitePort{Index: iface.Index, MAC: iface.MAC, Packets: iface.RXPackets, Dropped: iface.RXDropped, Missed: iface.RXMissed}
		linkUp := iface.Carrier != nil && *iface.Carrier
		before, ok := previous.Ports[name]
		if comparable && ok && current.Index > 0 && before.Index == current.Index && before.MAC == current.MAC {
			packets, sampled := counterChange(before.Packets, current.Packets)
			dropped, dropSampled := counterChange(before.Dropped, current.Dropped)
			missed, missSampled := counterChange(before.Missed, current.Missed)
			linkUp = linkUp || sampled && packets > 0
			portID := hash(strconv.Itoa(current.Index) + "/" + current.MAC)
			drops := SiteCheck{Interface: name, Reason: "driver_drops", PortID: portID}
			if dropSampled {
				drops.Measured |= 1
				if dropped > 0 {
					drops.Affected |= 1
				}
			}
			if missSampled {
				drops.Measured |= 2
				if missed > 0 {
					drops.Affected |= 2
				}
			}
			next.confirm(&observation, drops)
			idle := SiteCheck{Interface: name, Reason: "mirror_input_idle", PortID: portID, Measured: 1}
			if sampled && packets > 0 {
				next.confirm(&observation, idle)
			}
			if sampled && (dropSampled || missSampled) {
				known++
			}
			if dropped > 0 || missed > 0 {
				observation.Issues = append(observation.Issues, SiteIssue{name, "driver_drops"})
			}
			if sampled && packets == 0 {
				current.IdleSince = before.IdleSince
				if current.IdleSince.IsZero() {
					current.IdleSince = previous.ObservedAt
				}
				if health.ObservedAt.Sub(current.IdleSince) >= time.Minute {
					observation.Issues = append(observation.Issues, SiteIssue{name, "mirror_input_idle"})
					idle.Affected = 1
					next.confirm(&observation, idle)
				}
			}
		}
		if linkUp {
			next.confirm(&observation, SiteCheck{Interface: name, Reason: "mirror_source_missing", Measured: 1})
		}
		next.Ports[name] = current
	}
	if len(observation.Issues) == 0 {
		// 间歇丢包合并为一次，持续无异常后才重新记录。
		if known == len(capture.Interfaces) {
			if next.QuietSince.IsZero() {
				next.QuietSince = next.ObservedAt
			}
			if next.ObservedAt.Sub(next.QuietSince) >= ClearAfter {
				next.Fingerprint = ""
			}
		}
		return next, observation, Signal{}, false
	}
	next.QuietSince = time.Time{}
	slices.SortFunc(observation.Issues, compareSiteIssue)
	signal := observation.signal()
	if next.Fingerprint == signal.Fingerprint && now.Sub(next.EmittedAt) < 15*time.Minute {
		return next, observation, signal, false
	}
	signal.Reminder = next.Fingerprint == signal.Fingerprint
	next.Fingerprint, next.EmittedAt = signal.Fingerprint, now
	return next, observation, signal, true
}

func counterChange(before, after *string) (uint64, bool) {
	if before == nil || after == nil {
		return 0, false
	}
	a, errA := strconv.ParseUint(*before, 10, 64)
	b, errB := strconv.ParseUint(*after, 10, 64)
	if errA != nil || errB != nil || b < a {
		return 0, false
	}
	return b - a, true
}

func compareSiteIssue(a, b SiteIssue) int {
	if byName := cmp.Compare(a.Interface, b.Interface); byName != 0 {
		return byName
	}
	return cmp.Compare(a.Reason, b.Reason)
}

func (s SiteObservation) signal() Signal {
	issues, _ := json.Marshal(s.Issues)
	reasons := make([]string, 0, 3)
	for _, item := range s.Issues {
		if !slices.Contains(reasons, item.Reason) {
			reasons = append(reasons, item.Reason)
		}
	}
	slices.Sort(reasons)
	return Signal{Kind: SiteInput, Reasons: reasons, Fingerprint: hash(s.Site + "/" + string(issues))}
}

func NewSite(tenant, sensor, registration string, observation SiteObservation, signal Signal, now time.Time) (Event, error) {
	slices.SortFunc(observation.Samples, compareCheck)
	e := Event{SchemaVersion: 1, TenantID: tenant, SensorID: sensor, RegistrationID: registration, CreatedAt: now.UTC(), Signal: signal, Site: &observation}
	e.ID = e.siteID()
	return e, e.Validate()
}

func (e Event) siteID() string {
	return hash(e.TenantID + "/" + e.SensorID + "/" + e.RegistrationID + "/site/" + e.Site.ObservedAt.UTC().Format(time.RFC3339Nano) + "/" + e.Signal.Fingerprint)
}

func (e Event) validateSite() error {
	if e.Site == nil || !ValidSite(e.Site.Site) || e.Site.ObservedAt.Before(e.CreatedAt.Add(-time.Minute)) || e.Site.ObservedAt.After(e.CreatedAt.Add(5*time.Second)) ||
		!e.Site.validSamples() || e.Signal.PriorEventID != "" || e.Report.SchemaVersion != 0 || e.ID != e.siteID() {
		return ErrEvent
	}
	if e.Signal.Kind == SiteSample {
		if len(e.Site.Samples) == 0 || len(e.Site.Issues) != 0 || e.Signal.Reminder {
			return ErrEvent
		}
		o := *e.Site
		want := o.SampleSignal()
		if want.Fingerprint != e.Signal.Fingerprint || !slices.Equal(want.Reasons, e.Signal.Reasons) {
			return ErrEvent
		}
		return nil
	}
	if len(e.Site.Issues) < 1 || len(e.Site.Issues) > 32 {
		return ErrEvent
	}
	for i, issue := range e.Site.Issues {
		if !validInterface(issue.Interface) || !slices.Contains([]string{"mirror_source_missing", "mirror_input_idle", "driver_drops"}, issue.Reason) ||
			i > 0 && compareSiteIssue(e.Site.Issues[i-1], issue) >= 0 {
			return ErrEvent
		}
	}
	want := e.Site.signal()
	if !slices.Equal(want.Reasons, e.Signal.Reasons) || want.Fingerprint != e.Signal.Fingerprint {
		return ErrEvent
	}
	return nil
}

func ValidKind(kind string) bool {
	return slices.Contains([]string{"limitation", "policy", "uncertain", "interval_clear", "observation_resumed", SiteInput}, kind)
}

func (e Event) validIdentity() bool {
	return e.SchemaVersion == 1 && contract.ValidID(e.TenantID) && contract.ValidID(e.SensorID) && contract.ValidID(e.RegistrationID) && e.CreatedAt.Year() >= 2000 && e.CreatedAt.Year() <= 2100 && (ValidKind(e.Signal.Kind) || e.Signal.Kind == SiteSample)
}
