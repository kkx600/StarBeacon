package response

import (
	"errors"
	"time"
)

var ErrEmergencyStopped = errors.New("应急停止已生效")

type EmergencyStop struct {
	RevokeActive *bool `json:"revoke_active"`
}

type Emergency struct {
	ID           string     `json:"id"`
	RevokeActive bool       `json:"revoke_active"`
	StartedAt    time.Time  `json:"started_at"`
	ResumedAt    *time.Time `json:"resumed_at"`
}

type EmergencyRevocation struct {
	OriginalTaskID string     `json:"original_task_id"`
	SensorID       string     `json:"sensor_id"`
	SourceKind     string     `json:"source_kind"`
	LeaseUntil     time.Time  `json:"lease_until"`
	TaskID         string     `json:"task_id"`
	State          string     `json:"state"`
	Code           string     `json:"code"`
	VerifiedAt     *time.Time `json:"verified_at"`
}

type EmergencyPage struct {
	Emergency  *Emergency            `json:"emergency"`
	Items      []EmergencyRevocation `json:"items"`
	NextCursor string                `json:"next_cursor"`
}
