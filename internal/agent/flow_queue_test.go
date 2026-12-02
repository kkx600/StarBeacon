package agent

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/flowmeter"
)

func TestFlowQueueRetainsUnacknowledgedRevisionAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.db")
	q, err := openFlowQueue(path, "registration_test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.db.Close() }()
	at := time.Now().UTC().Truncate(flowmeter.Interval)
	window := flowmeter.Window{Interface: "eth0", Epoch: "meter_test", Start: at, Sequence: at.Unix() / 5, Revision: 1, Rows: []flowmeter.Bucket{}}
	if err := q.save([]flowmeter.Window{window}); err != nil {
		t.Fatal(err)
	}
	id, previous, err := q.next()
	if err != nil || len(previous) == 0 {
		t.Fatalf("需保存首份持久窗口 %v", err)
	}
	window.Revision++
	if err := q.save([]flowmeter.Window{window}); err != nil {
		t.Fatal(err)
	}
	if err := q.acknowledge(id, previous); err != nil {
		t.Fatal(err)
	}
	if err := q.db.Close(); err != nil {
		t.Fatal(err)
	}
	if mismatch, err := openFlowQueue(path, "wrong_registration"); err == nil {
		mismatch.db.Close()
		t.Fatal("注册身份不匹配仍加载了待传窗口")
	}
	q, err = openFlowQueue(path, "registration_test")
	if err != nil {
		t.Fatal(err)
	}
	currentID, current, err := q.next()
	if err != nil || !bytes.Equal(id, currentID) || len(current) <= 8 || uintValue(current[:8]) != 2 {
		t.Fatalf("旧回执不应删除较新修订 %v", err)
	}
	if err := q.acknowledge(currentID, current); err != nil {
		t.Fatal(err)
	}
	if remaining, _, err := q.next(); err != nil || remaining != nil {
		t.Fatalf("确认最新修订后队列应为空 %v", err)
	}
}
