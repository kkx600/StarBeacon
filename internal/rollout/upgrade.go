package rollout

import (
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/detectionquality"
	"github.com/kkx600/StarBeacon/internal/model"
)

const (
	// ProductCollector 升级采集器程序，ProductEngine 升级检测引擎。
	ProductCollector = "collector"
	ProductEngine    = "engine"

	// AnomalySeconds 是异常需要持续的时间，避免重启和装载规则期间的波动触发回退。
	AnomalySeconds = 60
	// StepTimeout 是单台升级或回退的最长时间，超过后需要到主机上查看。
	StepTimeout = 15 * time.Minute
	// ConnectTimeout 是等待管理通道的最长时间。
	ConnectTimeout = 2 * time.Minute
	heartbeatLimit = 90 * time.Second
	// 丢包率比升级前增加这么多才视为异常，单位为万分之一。
	dropIncrease = 100
)

// UpgradeSpec 固定目标、版本和批次。检测引擎的版本由各主机的软件源决定，因此不填写。
type UpgradeSpec struct {
	Name         string   `json:"name"`
	Product      string   `json:"product"`
	Version      string   `json:"version,omitempty"`
	Sensors      []string `json:"sensors"`
	AutoRollback bool     `json:"auto_rollback"`
	Schedule
}

func (s UpgradeSpec) Validate() error {
	if !ValidName(s.Name) || !s.Valid(len(s.Sensors)) || s.Product != ProductCollector && s.Product != ProductEngine || (s.Product == ProductCollector) != (s.Version != "") || len(s.Version) > 64 {
		return ErrInput
	}
	seen := map[string]bool{}
	for _, id := range s.Sensors {
		if !contract.ValidID(id) || seen[id] {
			return ErrInput
		}
		seen[id] = true
	}
	return nil
}

type UpgradeCreate struct {
	ID   string      `json:"id"`
	Spec UpgradeSpec `json:"spec"`
}

func (c UpgradeCreate) Validate() error {
	if !contract.ValidID(c.ID) {
		return ErrInput
	}
	return c.Spec.Validate()
}

type UpgradeTarget struct {
	Ordinal        int    `json:"ordinal"`
	Batch          int    `json:"batch"`
	SensorID       string `json:"sensor_id"`
	SensorName     string `json:"sensor_name"`
	RegistrationID string `json:"registration_id"`
	// State 依次为 queued、active、sending、running、observing，结束于 succeeded、failed、reverted、revert_failed 或 stopped。
	State       string     `json:"state"`
	Code        string     `json:"code"`
	Message     string     `json:"message"`
	FromVersion string     `json:"from_version"`
	ToVersion   string     `json:"to_version"`
	StartedAt   *time.Time `json:"started_at"`
	UpgradedAt  *time.Time `json:"upgraded_at"`
	FinishedAt  *time.Time `json:"finished_at"`
}

type Upgrade struct {
	ID                   string          `json:"id"`
	Spec                 UpgradeSpec     `json:"spec"`
	CreatedBy            string          `json:"created_by"`
	CreatorName          string          `json:"creator_name"`
	State                string          `json:"state"`
	Code                 string          `json:"code"`
	CurrentBatch         int             `json:"current_batch"`
	CreatedAt            time.Time       `json:"created_at"`
	Deadline             time.Time       `json:"deadline"`
	ObservationStartedAt *time.Time      `json:"observation_started_at"`
	FinishedAt           *time.Time      `json:"finished_at"`
	ExpiresAt            time.Time       `json:"expires_at"`
	StopReason           string          `json:"stop_reason"`
	StoppedBy            string          `json:"stopped_by"`
	Targets              []UpgradeTarget `json:"targets,omitempty"`
}

// Baseline 是升级之前的运行情况，之后的异常与它比较。
type Baseline struct {
	Engine    bool  `json:"engine"`
	Resources bool  `json:"resources"`
	DropBPS   int64 `json:"drop_bps"`
	Errors    int   `json:"errors"`
}

// Limits 是运行异常设置中的内存和处理器告警线。
type Limits struct{ Memory, CPU int }

func (l Limits) exceeded(h model.HostHealth) bool {
	return h.MemoryPercent != nil && *h.MemoryPercent >= float64(l.Memory) || h.CPUPercent != nil && *h.CPUPercent >= float64(l.CPU)
}

func detecting(h model.HostHealth) bool {
	return h.EngineHealth != nil && h.EngineHealth.State == "observed" && h.EngineHealth.Code == ""
}

// dropRate 取最近一个原生统计区间的丢包率，没有统计时返回零。
func dropRate(h model.HostHealth) int64 {
	var capture struct {
		Quality *detectionquality.Report `json:"quality"`
	}
	if json.Unmarshal(h.Capture, &capture) != nil || capture.Quality == nil || len(capture.Quality.Counters) < 2 {
		return 0
	}
	var values [2]float64
	for i := range values {
		delta := capture.Quality.Counters[i].Delta
		if delta == nil {
			return 0
		}
		values[i], _ = strconv.ParseFloat(*delta, 64)
	}
	if values[0] <= 0 {
		return 0
	}
	return int64(math.Round(values[1] / values[0] * 10000))
}

func Measure(h model.HostHealth, limits Limits) Baseline {
	return Baseline{Engine: detecting(h), Resources: limits.exceeded(h), DropBPS: dropRate(h), Errors: len(h.Errors)}
}

// EngineVersion 是采集器报告的检测引擎版本，尚未核对时为空。
func EngineVersion(h model.HostHealth) string {
	if h.ProtocolCapabilities == nil {
		return ""
	}
	return h.ProtocolCapabilities.EngineVersion
}

// Anomaly 比较升级前后的运行情况，返回异常代码。waiting 表示升级后还没有新的心跳。
func Anomaly(spec UpgradeSpec, target UpgradeTarget, base Baseline, limits Limits, h model.HostHealth, seen, now time.Time) (code string, waiting bool) {
	if now.Sub(seen) > heartbeatLimit {
		return "heartbeat_lost", false
	}
	if target.UpgradedAt == nil || h.ObservedAt.Before(*target.UpgradedAt) {
		return "", true
	}
	engine := EngineVersion(h)
	switch {
	case spec.Product == ProductCollector && h.Version != spec.Version, spec.Product == ProductEngine && engine != "" && target.ToVersion != "" && engine != target.ToVersion:
		return "version_changed", false
	case base.Engine && !detecting(h):
		return "engine_health_failed", false
	case !base.Resources && limits.exceeded(h):
		return "resources_exceeded", false
	case dropRate(h) >= base.DropBPS+dropIncrease:
		return "packet_loss", false
	case len(h.Errors) > base.Errors:
		return "errors_reported", false
	}
	return "", false
}
