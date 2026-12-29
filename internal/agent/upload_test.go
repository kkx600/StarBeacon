package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	bolt "go.etcd.io/bbolt"
)

func contextWAL(t *testing.T, records int) *WAL {
	t.Helper()
	w, err := OpenWAL(filepath.Join(t.TempDir(), "agent.db"), "tenant_owned", "sensor_owned", "registration_owned", 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	for start := 0; start < records; start += contract.MaxBatchRecords {
		var entries []Entry
		for i := start; i < min(records, start+contract.MaxBatchRecords); i++ {
			entries = append(entries, Entry{Stream: "context", Route: "route_owned", Record: &sensorv1.EventRecord{SourceGenerationId: "generation", SourceOffset: uint64(i), Payload: []byte(`{"event_type":"flow"}`)}})
		}
		if err := w.AppendBatch(Source{}, entries); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func TestContextUploadsRunInParallelWithoutRepeatingInFlightRecords(t *testing.T) {
	const total = 9*contract.MaxBatchRecords + 7
	w := contextWAL(t, total)
	var mu sync.Mutex
	active, peak, failures := 0, 0, 0
	flying, accepted := map[uint64]bool{}, map[uint64]bool{}
	client := fixtureStreamClient(t, &streamFixture{upload: func(stream grpc.BidiStreamingServer[sensorv1.EventBatch, sensorv1.IngestAck]) error {
		batch, err := stream.Recv()
		if err != nil {
			return err
		}
		mu.Lock()
		active++
		peak = max(peak, active)
		for _, record := range batch.Records {
			if flying[record.Sequence] || accepted[record.Sequence] {
				t.Error("同一记录在确认前重复发送", record.Sequence)
			}
			flying[record.Sequence] = true
		}
		fail := batch.Records[0].Sequence == contract.MaxBatchRecords+1 && failures == 0
		if fail {
			failures++
		}
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		active--
		for _, record := range batch.Records {
			delete(flying, record.Sequence)
			accepted[record.Sequence] = !fail
		}
		if fail {
			for _, record := range batch.Records {
				delete(accepted, record.Sequence)
			}
			return status.Error(codes.Unavailable, "owned failure")
		}
		return stream.Send(acceptedBatch(batch))
	}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { upload(ctx, client, w, "context"); close(done) }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if count, _, _ := w.Stats(); count == 0 {
			break
		}
	}
	cancel()
	<-done
	count, size, err := w.Stats()
	if err != nil || count != 0 || size != 0 || len(accepted) != total || failures != 1 {
		t.Fatal("没有完整送达", count, size, len(accepted), failures, err)
	}
	if peak < 2 || peak > uploadWindow("context") {
		t.Fatal("同时等待确认的批次数不正确", peak)
	}
	if w.failures["upload_context_unavailable"] {
		t.Fatal("恢复后仍报告上送失败")
	}
}

func TestSparseContextIsStillCoalesced(t *testing.T) {
	w := contextWAL(t, 3)
	batches := make(chan int, 16)
	client := fixtureStreamClient(t, &streamFixture{upload: func(stream grpc.BidiStreamingServer[sensorv1.EventBatch, sensorv1.IngestAck]) error {
		batch, err := stream.Recv()
		if err != nil {
			return err
		}
		batches <- len(batch.Records)
		return stream.Send(acceptedBatch(batch))
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 900*time.Millisecond)
	defer cancel()
	go func() {
		for i := range 20 {
			time.Sleep(20 * time.Millisecond)
			_ = w.AppendBatch(Source{}, []Entry{{Stream: "context", Route: "route_owned", Record: &sensorv1.EventRecord{SourceGenerationId: "later", SourceOffset: uint64(i), Payload: []byte(`{}`)}}})
		}
	}()
	upload(ctx, client, w, "context")
	if len(batches) == 0 || len(batches) > 3 {
		t.Fatal("零散事件没有合并发送", len(batches))
	}
}

func TestPendingRecordsKeepReadingEarlierFormat(t *testing.T) {
	w := contextWAL(t, 2)
	// 把第一条改写成早期版本的 JSON 格式，并按它的长度修正账目。
	if err := w.DB.Update(func(tx *bolt.Tx) error {
		bucket, meta := tx.Bucket([]byte("context")), tx.Bucket([]byte("meta"))
		raw := bucket.Get(key(1))
		p, err := decodePending(raw)
		if err != nil {
			return err
		}
		legacy, err := json.Marshal(p)
		if err != nil {
			return err
		}
		size := uintValue(meta.Get([]byte("pending_bytes"))) - uint64(len(raw)) + uint64(len(legacy))
		if err := bucket.Put(key(1), legacy); err != nil {
			return err
		}
		return meta.Put([]byte("pending_bytes"), key(size))
	}); err != nil {
		t.Fatal(err)
	}
	batch, err := w.Next("context")
	if err != nil || len(batch.Records) != 2 || batch.RouteToken != "route_owned" {
		t.Fatal("新旧格式不能一起读取", batch, err)
	}
	if err := w.Confirm(batch, acceptedBatch(batch)); err != nil {
		t.Fatal(err)
	}
	if count, size, err := w.Stats(); count != 0 || size != 0 || err != nil {
		t.Fatal("确认后账目不为零", count, size, err)
	}
	for _, damaged := range [][]byte{nil, {1}, {2, 0}, {1, 200, 1}, {1, 9, 'a'}, []byte(`{"route":`)} {
		if _, err := decodePending(damaged); err == nil {
			t.Error("损坏的记录被接受", damaged)
		}
	}
}
