// Package rollout 是规则、采集器程序与检测引擎共用的分批编排：先在少量探针上执行并观察，确认正常后再扩大范围。
package rollout

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInput = errors.New("分批执行的参数无效，请核对目标、批次和观察时间")
	ErrQuota = errors.New("分批执行的数量或操作频率已达到上限")
)

// MaxTargets 是一次编排的最多目标数。
const MaxTargets = 200

// Schedule 是批次、观察时间和总期限。
type Schedule struct {
	CanaryCount        int `json:"canary_count"`
	BatchSize          int `json:"batch_size"`
	ObservationSeconds int `json:"observation_seconds"`
	TimeoutSeconds     int `json:"timeout_seconds"`
}

func (s Schedule) Valid(total int) bool {
	return total >= 1 && total <= MaxTargets && s.CanaryCount >= 1 && s.CanaryCount <= 20 && s.CanaryCount <= total && s.BatchSize >= 1 && s.BatchSize <= 20 &&
		s.ObservationSeconds >= 30 && s.ObservationSeconds <= 3600 && s.TimeoutSeconds >= 300 && s.TimeoutSeconds <= 86400 && s.TimeoutSeconds > s.ObservationSeconds
}

// Batch 返回第 index 个目标所在的批次。请求顺序决定批次，不按在线状态或后来的分组成员扩大范围。
func (s Schedule) Batch(index, total int) int {
	if index < 0 || index >= total || s.BatchSize < 1 {
		return -1
	}
	if index < s.CanaryCount {
		return 0
	}
	return 1 + (index-s.CanaryCount)/s.BatchSize
}

// ValidName 核对名称：单行、无首尾空白、最多 128 个字。
func ValidName(name string) bool { return line(name, 128) }

func line(value string, limit int) bool {
	count := utf8.RuneCountInString(value)
	return utf8.ValidString(value) && value == strings.TrimSpace(value) && count >= 1 && count <= limit && !strings.ContainsFunc(value, unicode.IsControl)
}

type Stop struct {
	Reason string `json:"reason"`
}

func (s Stop) Validate() error {
	if !line(s.Reason, 512) {
		return ErrInput
	}
	return nil
}

func Terminal(state string) bool {
	return state == "succeeded" || state == "stopped" || state == "blocked"
}
