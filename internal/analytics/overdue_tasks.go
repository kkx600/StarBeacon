package analytics

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
)

const OverdueTasksDefinition = "incident-task-backlog.v1"

type OverdueTasksQuery struct {
	Window
	Page     int    `json:"page,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Snapshot string `json:"snapshot,omitempty"`
}

func (q *OverdueTasksQuery) Normalize(now time.Time) bool {
	return q.Window.normalizePage(now, &q.Page, &q.Limit, q.Snapshot)
}

type OverdueTask struct {
	ID           string    `json:"id"`
	IncidentID   string    `json:"incident_id"`
	Revision     int64     `json:"revision"`
	Title        string    `json:"title"`
	Status       string    `json:"status"`
	AssigneeName string    `json:"assignee_name"`
	DueAt        time.Time `json:"due_at"`
}

type OverdueTasksPage struct {
	Definition string        `json:"definition"`
	TenantID   string        `json:"tenant_id"`
	Window     Window        `json:"window"`
	Snapshot   string        `json:"snapshot"`
	Total      int           `json:"total"`
	Page       int           `json:"page"`
	Limit      int           `json:"limit"`
	Items      []OverdueTask `json:"items"`
}

// 最早到期的任务排在前面。分页摘要固定整份期末清单及其修订。
func OverdueTasksAt(q OverdueTasksQuery, tenant string, tasks []OverdueTask) OverdueTasksPage {
	if tasks == nil {
		tasks = []OverdueTask{}
	}
	slices.SortFunc(tasks, func(a, b OverdueTask) int {
		return cmp.Or(a.DueAt.Compare(b.DueAt), cmp.Compare(a.ID, b.ID))
	})
	raw, _ := json.Marshal([]any{OverdueTasksDefinition, tenant, q.Window, tasks})
	offset := min((q.Page-1)*q.Limit, len(tasks))
	return OverdueTasksPage{Definition: OverdueTasksDefinition, TenantID: tenant, Window: q.Window,
		Snapshot: control.Digest(raw), Total: len(tasks), Page: q.Page, Limit: q.Limit,
		Items: append([]OverdueTask{}, tasks[offset:min(offset+q.Limit, len(tasks))]...)}
}
