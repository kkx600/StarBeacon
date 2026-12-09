package qualityevent

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"
)

// 镜像网卡的状态回执随信号变化成批写入。单独归档的采样供首页核对。
const SiteSample = "site_sample"
const SiteSampleDataset = "starbeacon.collection_observation"

var siteReasons = []string{"driver_drops", "mirror_input_idle", "mirror_source_missing"}

// Measured 和 Affected 分别标记本次可比的计数与其中出现异常的计数。
// 驱动位 1 为 rx_dropped，位 2 为 rx_missed_errors。其他原因只使用位 1。
type SiteCheck struct {
	Interface string `json:"interface"`
	Reason    string `json:"reason"`
	PortID    string `json:"port_id,omitempty"`
	Measured  uint8  `json:"measured"`
	Affected  uint8  `json:"affected"`
}

type siteCheckState struct {
	SiteCheck
	RecordedAt time.Time `json:"recorded_at"`
}

func compareCheck(a, b SiteCheck) int {
	return cmp.Or(cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.Reason, b.Reason))
}

func (s *SiteState) confirm(o *SiteObservation, c SiteCheck) {
	if c.Measured == 0 {
		return
	}
	key := c.Interface + "/" + c.Reason
	last := s.Checks[key]
	if last.PortID != c.PortID {
		last = siteCheckState{}
	}
	next := c
	next.Measured |= last.Measured
	next.Affected |= last.Affected &^ c.Measured
	// 持续采样的来源在最短的一天留存期内也能留下新回执。只续写本次确实测到的指标。
	if next == last.SiteCheck && o.ObservedAt.Sub(last.RecordedAt) < 12*time.Hour {
		return
	}
	o.Samples = append(o.Samples, c)
	s.Checks[key] = siteCheckState{next, o.ObservedAt}
}

func (o *SiteObservation) SampleSignal() Signal {
	o.Issues = nil
	slices.SortFunc(o.Samples, compareCheck)
	raw, _ := json.Marshal(o.Samples)
	return Signal{Kind: SiteSample, Reasons: []string{"site_conditions"}, Fingerprint: hash(o.Site + "/checks/" + string(raw))}
}

func (o SiteObservation) validSamples() bool {
	if len(o.Samples) > 48 || len(o.Samples) > 0 && !o.Tracked {
		return false
	}
	for i, c := range o.Samples {
		if !validInterface(c.Interface) || !slices.Contains(siteReasons, c.Reason) || c.Measured == 0 || c.Measured > 3 ||
			c.Affected&^c.Measured != 0 || c.Reason != "driver_drops" && c.Measured != 1 ||
			c.Reason == "mirror_source_missing" && c.PortID != "" || c.Reason != "mirror_source_missing" && !digest(c.PortID) ||
			i > 0 && compareCheck(o.Samples[i-1], c) >= 0 {
			return false
		}
	}
	return true
}
