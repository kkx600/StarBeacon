package decision

import (
	"errors"
	"time"
)

const MaxApprovals = 3

var ErrApprovals = errors.New("请核对已登记的审批、确认人数和冻结的处置范围")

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
