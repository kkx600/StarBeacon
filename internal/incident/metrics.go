package incident

import "time"

type MetricsQuery struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

func (q MetricsQuery) Validate() error {
	if q.Start.IsZero() || !q.End.After(q.Start) || q.End.Year() > 9999 || q.End.Sub(q.Start) > 31*24*time.Hour {
		return ErrInput
	}
	return nil
}

type Distribution struct {
	Samples int64    `json:"samples"`
	P50     *float64 `json:"p50"`
	P95     *float64 `json:"p95"`
	P99     *float64 `json:"p99"`
}

type ServiceLevel struct {
	Distribution
	Target   int   `json:"target_seconds"`
	Within   int64 `json:"within"`
	Breached int64 `json:"breached"`
	Pending  int64 `json:"pending"`
	Overdue  int64 `json:"overdue"`
	Unknown  int64 `json:"unknown"`
}

type Funnel struct {
	Ingested  int64 `json:"ingested"`
	Reviewed  int64 `json:"reviewed"`
	Confirmed int64 `json:"confirmed"`
	Escalated int64 `json:"escalated"`
	Closed    int64 `json:"closed"`
}

type DeviceMetrics struct {
	Distribution
	Execution  Distribution `json:"execution"`
	Authorized int64        `json:"authorized"`
	Verified   int64        `json:"verified"`
	Failed     int64        `json:"failed"`
	Unknown    int64        `json:"unknown"`
	Pending    int64        `json:"pending"`
	Cancelled  int64        `json:"cancelled"`
}

type ApprovalMetrics struct {
	Distribution
	Started int64 `json:"started"`
	Waiting int64 `json:"waiting"`
	Unknown int64 `json:"unknown"`
}

type Metrics struct {
	MetricsQuery
	ObservedAt       time.Time       `json:"observed_at"`
	SettingsRevision int64           `json:"settings_revision"`
	Funnel           Funnel          `json:"funnel"`
	Triage           ServiceLevel    `json:"triage"`
	Closure          ServiceLevel    `json:"closure"`
	Approval         ApprovalMetrics `json:"approval"`
	Device           DeviceMetrics   `json:"device"`
}
