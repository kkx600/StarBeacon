package decision

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const (
	MaxApprovals      = 3
	maxLevelApprovers = 8
)

var (
	ErrApprovals = errors.New("请核对已登记的审批、确认人数和冻结的处置范围")
	ErrApprovers = errors.New("审批人不存在、已停用或没有决策策略权限")
	ErrNotTurn   = errors.New("当前级别由指定的审批人确认")
)

// ApproverLevel 是一级审批中可以确认的人，留空表示任何有处置权限的人。
type ApproverLevel []string

// Approvers 按审批顺序列出各级审批人，每人只能确认其中一级。
type Approvers []ApproverLevel

// 只有一人的级别写作字符串，与早期编排的格式相同，已发布修订的摘要因此不变。
func (l ApproverLevel) MarshalJSON() ([]byte, error) {
	if len(l) == 1 {
		return json.Marshal(l[0])
	}
	return json.Marshal(append([]string{}, l...))
}

func (l *ApproverLevel) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*l = ApproverLevel{one}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(l))
}

// Valid 核对级数和人员，并确认各级能由不同的人完成。
func (a Approvers) Valid(levels int) bool {
	if len(a) == 0 {
		return true
	}
	return len(a) == levels && !slices.ContainsFunc(a, func(level ApproverLevel) bool {
		return len(level) > maxLevelApprovers || slices.ContainsFunc(level, func(id string) bool { return !contract.ValidID(id) }) ||
			len(slices.Compact(slices.Sorted(slices.Values(level)))) != len(level)
	}) && a.Staffed(nil)
}

// Staffed 判断各级能否由 used 以外的不同人员完成。
func (a Approvers) Staffed(used []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(a[0]) == 0 {
		return a[1:].Staffed(used)
	}
	return slices.ContainsFunc(a[0], func(id string) bool {
		return !slices.Contains(used, id) && a[1:].Staffed(append(slices.Clone(used), id))
	})
}

// Allows 判断某人能否确认下一级。decided 是已经确认的人；这个人确认后，剩余级别仍须有人能够确认。
func (a Approvers) Allows(decided []string, actor string) bool {
	if slices.Contains(decided, actor) {
		return false
	}
	step := len(decided)
	return step >= len(a) || (len(a[step]) == 0 || slices.Contains(a[step], actor)) &&
		a[step+1:].Staffed(append(slices.Clone(decided), actor))
}

func (a Approvers) IDs() []string {
	return slices.Compact(slices.Sorted(slices.Values(slices.Concat(a...))))
}

type ResponseApproval struct {
	ActorID   string    `json:"actor_id"`
	CreatedAt time.Time `json:"created_at"`
}

type ApprovalProgress struct {
	EvaluationSHA256 string             `json:"evaluation_sha256"`
	Required         int                `json:"required"`
	Request          *ResponseRequest   `json:"request,omitempty"`
	Approvals        []ResponseApproval `json:"approvals"`
	Revoked          bool               `json:"revoked"`
}

func (d Definition) RequiredApprovals() int {
	return max(1, d.ApprovalCount)
}
