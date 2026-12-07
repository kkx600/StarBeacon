package analytics

import (
	"fmt"
	"testing"
	"time"
)

func TestOverdueTasksWindowPagingAndSnapshot(t *testing.T) {
	end := time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC)
	q := OverdueTasksQuery{Window: Window{Start: end.Add(-time.Hour), End: end}, Limit: 10}
	if !q.Normalize(end) || q.Page != 1 {
		t.Fatal(q)
	}
	var tasks []OverdueTask
	for i := 11; i >= 0; i-- {
		tasks = append(tasks, OverdueTask{ID: fmt.Sprintf("t_%02d", i), Revision: 1, DueAt: end.Add(-time.Duration(12-i/2) * time.Hour)})
	}
	first := OverdueTasksAt(q, "a", tasks)
	q.Page = 2
	if q.Normalize(end) {
		t.Fatal("翻页没有固定快照")
	}
	q.Snapshot = first.Snapshot
	if !q.Normalize(end) {
		t.Fatal(q)
	}
	next := OverdueTasksAt(q, "a", tasks)
	if first.Total != 12 || len(first.Items) != 10 || first.Items[0].ID != "t_00" ||
		next.Snapshot != first.Snapshot || len(next.Items) != 2 || next.Items[0].ID != "t_10" {
		t.Fatal(first, next)
	}
	tasks[0].Revision++
	if OverdueTasksAt(q, "a", tasks).Snapshot == first.Snapshot || OverdueTasksAt(q, "a", nil).Snapshot == OverdueTasksAt(q, "b", nil).Snapshot {
		t.Fatal("修订或租户变化沿用了旧快照")
	}
}
