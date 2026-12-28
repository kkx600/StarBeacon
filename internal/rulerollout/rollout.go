// Package rulerollout 定义固定同步计划修订的分批发布；停止不撤销已执行的规则。
package rulerollout

import (
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/rollout"
	"github.com/kkx600/StarBeacon/internal/rulesync"
)

var ErrInput, ErrQuota = rollout.ErrInput, rollout.ErrQuota

type Selection struct {
	PlanID   string `json:"plan_id"`
	Revision int64  `json:"revision"`
}

type Spec struct {
	Quality *rulesync.QualityPolicy `json:"quality,omitempty"`
	Name    string                  `json:"name"`
	Plans   []Selection             `json:"plans"`
	rollout.Schedule
}

func (s Spec) Validate() error {
	if s.Quality != nil && (!s.Quality.Valid() || s.Quality.ObservationSeconds != s.ObservationSeconds) {
		return ErrInput
	}
	// 至少留一个目标在首批之后，否则不需要分批。
	if !rollout.ValidName(s.Name) || !s.Valid(len(s.Plans)) || s.CanaryCount >= len(s.Plans) {
		return ErrInput
	}
	seen := map[string]bool{}
	for _, p := range s.Plans {
		if !contract.ValidID(p.PlanID) || p.Revision < 1 || p.Revision >= rulesync.MaxRevision-1 || seen[p.PlanID] {
			return ErrInput
		}
		seen[p.PlanID] = true
	}
	return nil
}

func (s Spec) Batch(index int) int { return s.Schedule.Batch(index, len(s.Plans)) }

type Create struct {
	ID   string `json:"id"`
	Spec Spec   `json:"spec"`
}

func (c Create) Validate() error {
	if !contract.ValidID(c.ID) {
		return ErrInput
	}
	return c.Spec.Validate()
}

type Target struct {
	Ordinal            int           `json:"ordinal"`
	Batch              int           `json:"batch"`
	PlanID             string        `json:"plan_id"`
	AuthorizedRevision int64         `json:"authorized_revision"`
	ExecutionRevision  int64         `json:"execution_revision"`
	Spec               rulesync.Spec `json:"spec"`
	State              string        `json:"state"`
	Code               string        `json:"code"`
	Run                *rulesync.Run `json:"run,omitempty"`
}

type Rollout struct {
	ID                   string     `json:"id"`
	Spec                 Spec       `json:"spec"`
	CreatedBy            string     `json:"created_by"`
	State                string     `json:"state"`
	Code                 string     `json:"code"`
	CurrentBatch         int        `json:"current_batch"`
	PackageSHA256        string     `json:"package_sha256"`
	CreatedAt            time.Time  `json:"created_at"`
	Deadline             time.Time  `json:"deadline"`
	NextAt               time.Time  `json:"next_at"`
	ObservationStartedAt *time.Time `json:"observation_started_at,omitempty"`
	FinishedAt           *time.Time `json:"finished_at,omitempty"`
	ExpiresAt            time.Time  `json:"expires_at"`
	StopReason           string     `json:"stop_reason"`
	StoppedBy            string     `json:"stopped_by"`
	Targets              []Target   `json:"targets,omitempty"`
}

// Stop 与终态判断和其他编排相同。
type Stop = rollout.Stop

func Terminal(state string) bool { return rollout.Terminal(state) }

// 成功终态不能显示等待原因；历史阶段码按终态解释，不改写设备回执。
func RecordCode(state, code string) string {
	if state == "succeeded" && code == "observing" {
		return "observed"
	}
	return code
}

// 固定规则和样本必须一致；设备身份和各自核对周期仍取各计划快照。
func SameRelease(a, b rulesync.Spec) bool {
	return a.PackageID == b.PackageID && a.PackageRevision == b.PackageRevision && a.PositiveSampleID == b.PositiveSampleID && a.NegativeSampleID == b.NegativeSampleID
}
