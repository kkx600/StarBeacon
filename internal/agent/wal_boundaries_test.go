package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
)

func acceptedBatch(b *sensorv1.EventBatch) *sensorv1.IngestAck {
	return &sensorv1.IngestAck{BatchId: b.BatchId, ProducerEpoch: b.ProducerEpoch, SensorRegistrationId: b.SensorRegistrationId, StreamId: b.StreamId, BatchSha256: b.BatchSha256, Status: sensorv1.AckStatus_ACK_STATUS_ACCEPTED, AcceptedRanges: contract.Ranges(b.Records)}
}

func TestWALInvalidRecordsAndSequenceOverflowAreAtomic(t *testing.T) {
	w, r, _ := readerFor(t, 8*1024*1024)
	if err := r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	batch, err := w.Next("alerts")
	if err != nil {
		t.Fatal(err)
	}
	source, _ := w.Source()
	count, bytes, _ := w.Stats()
	valid := Entry{Stream: "alerts", Route: "route_test", Record: batch.Records[0]}
	badUTF8 := proto.Clone(valid.Record).(*sensorv1.EventRecord)
	badUTF8.EventType = string([]byte{0xff})
	for _, entries := range [][]Entry{make([]Entry, pollRecords+1), {{Stream: "bad", Route: "route_test", Record: valid.Record}}, {{Stream: "alerts", Record: valid.Record}}, {{Stream: "alerts", Route: "route_test"}}, {valid, {Stream: "alerts", Route: "route_test", Record: badUTF8}}} {
		if err := w.AppendBatch(Source{Offset: 999}, entries); err == nil {
			t.Fatal("无效记录进入本地队列")
		}
		n, size, _ := w.Stats()
		s, _ := w.Source()
		if n != count || size != bytes || s != source {
			t.Fatal("无效批次留下部分提交")
		}
	}
	if err := w.DB.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("meta")).Put([]byte("alerts_sequence"), key(math.MaxUint64))
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(source, "alerts", "route_test", valid.Record); err == nil {
		t.Fatal("序列溢出后复用了身份")
	}
	if _, err := w.Next("nonexistent"); err == nil {
		t.Fatal("接受未知数据流")
	}
	bad := proto.Clone(batch).(*sensorv1.EventBatch)
	bad.StreamId = "nonexistent"
	contract.Seal(bad)
	if err := w.Confirm(bad, acceptedBatch(bad)); err == nil {
		t.Fatal("未知数据流确认被接受")
	}
	path := filepath.Join(t.TempDir(), "not_dir")
	if err := os.WriteFile(path, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWAL(filepath.Join(path, "wal.db"), "t", "s", "r", 4096); err == nil {
		t.Fatal("无法创建 WAL 目录仍启动")
	}
	if _, err := OpenWAL(t.TempDir(), "t", "s", "r", 4096); err == nil {
		t.Fatal("目录被作为 WAL 数据库打开")
	}
}

func TestWALBatchesDoNotMixRoutesOrExceedBudgets(t *testing.T) {
	for _, mode := range []string{"routes", "bytes", "records"} {
		t.Run(mode, func(t *testing.T) {
			w, r, _ := readerFor(t, 32*1024*1024)
			if err := r.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
			first, _ := w.Next("alerts")
			if err := w.Confirm(first, acceptedBatch(first)); err != nil {
				t.Fatal(err)
			}
			n := 3
			if mode == "records" {
				n = contract.MaxBatchRecords + 1
			}
			for i := 0; i < n; i++ {
				record := proto.Clone(first.Records[0]).(*sensorv1.EventRecord)
				record.SourceOffset = uint64(i + 1)
				route := "route_a"
				if mode == "routes" && i > 0 {
					route = "route_b"
				}
				if mode == "bytes" {
					record.Payload = make([]byte, 600*1024)
				}
				if err := w.Append(Source{}, "alerts", route, record); err != nil {
					t.Fatal(err)
				}
			}
			batch, err := w.Next("alerts")
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if mode == "records" {
				want = contract.MaxBatchRecords
			}
			if len(batch.Records) != want {
				t.Fatal("批次边界不正确", len(batch.Records), want)
			}
			if err = w.Confirm(batch, acceptedBatch(batch)); err != nil {
				t.Fatal(err)
			}
			if err = w.Confirm(batch, acceptedBatch(batch)); err != nil {
				t.Fatal("重复 ACK 破坏幂等性", err)
			}
			remaining, _, _ := w.Stats()
			if remaining != uint64(n-want) {
				t.Fatal("ACK 回收了未确认记录")
			}
		})
	}
}

func TestWALCorruptionFailsClosedAndPreservesUnconfirmedRecords(t *testing.T) {
	for _, mode := range []string{"encoding", "protobuf", "changed_route", "changed_record", "count_zero", "bytes_zero"} {
		t.Run(mode, func(t *testing.T) {
			w, r, _ := readerFor(t, 1024*1024)
			if err := r.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
			batch, err := w.Next("alerts")
			if err != nil {
				t.Fatal(err)
			}
			if err = w.DB.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket([]byte("alerts"))
				k := key(batch.Records[0].Sequence)
				raw := b.Get(k)
				v, err := decodePending(raw)
				if err != nil {
					return err
				}
				switch mode {
				case "encoding":
					return b.Put(k, []byte("{"))
				case "protobuf":
					v.Record = []byte{0xff}
				case "changed_route":
					v.Route = "route_other"
				case "changed_record":
					p := proto.Clone(batch.Records[0]).(*sensorv1.EventRecord)
					p.Payload = []byte("changed")
					v.Record, _ = proto.Marshal(p)
				case "count_zero":
					return tx.Bucket([]byte("meta")).Put([]byte("pending_count"), key(0))
				case "bytes_zero":
					return tx.Bucket([]byte("meta")).Put([]byte("pending_bytes"), key(0))
				}
				return b.Put(k, v.encode())
			}); err != nil {
				t.Fatal(err)
			}
			if mode == "encoding" || mode == "protobuf" {
				if _, err = w.Next("alerts"); err == nil {
					t.Fatal("损坏持久队列仍生成上传批次")
				}
			}
			if err = w.Confirm(batch, acceptedBatch(batch)); err == nil {
				t.Fatal("不一致 ACK 回收了数据")
			}
			if err = w.DB.View(func(tx *bolt.Tx) error {
				if tx.Bucket([]byte("alerts")).Get(key(batch.Records[0].Sequence)) == nil {
					t.Error("确认失败仍删除了事件")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("closed_database", func(t *testing.T) {
		w, r, _ := readerFor(t, 1024*1024)
		if err := r.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		batch, _ := w.Next("alerts")
		w.Close()
		if _, err := w.Next("alerts"); err == nil {
			t.Fatal("关闭的 WAL 仍能读取")
		}
		if err := w.Confirm(batch, acceptedBatch(batch)); err == nil {
			t.Fatal("关闭的 WAL 仍确认成功")
		}
	})
}

func TestLocalAuditExpiryAndConfigurationTransaction(t *testing.T) {
	w, _, _ := readerFor(t, 1024*1024)
	old := time.Now().AddDate(0, 0, -181)
	if err := w.DB.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("local_audits"))
		if err != nil {
			return err
		}
		if err = b.SetSequence(1); err != nil {
			return err
		}
		v, err := json.Marshal(LocalAudit{Username: "admin", Action: "old", CreatedAt: old})
		if err != nil {
			return err
		}
		return b.Put(key(1), v)
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.SaveLocalConfig([]byte(`{"interfaces":[]}`), "admin", "request_config"); err != nil {
		t.Fatal(err)
	}
	if err := w.DB.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("local_audits"))
		if b.Stats().KeyN != 1 {
			t.Error("到期审计未清理")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.DB.Update(func(tx *bolt.Tx) error {
		_, err := tx.Bucket([]byte("local_config")).CreateBucket([]byte("capture"))
		return err
	}); err == nil {
		t.Fatal("已有配置键应阻止建立同名子桶")
	}
	w2, _, _ := readerFor(t, 1024*1024)
	if err := w2.DB.Update(func(tx *bolt.Tx) error {
		_, err := tx.Bucket([]byte("local_config")).CreateBucket([]byte("capture"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := w2.SaveLocalConfig([]byte(`{}`), "admin", "request_reject"); err == nil {
		t.Fatal("存储异常被返回为配置成功")
	}
}

// 编号和编码在写事务之外进行。多处同时写入时序号仍须连续，编号与内容一致，确认后全部清除。
func TestWALConcurrentAppendsKeepSequencesContiguous(t *testing.T) {
	w, r, _ := readerFor(t, 8<<20)
	if err := r.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	sample, err := w.Next("alerts")
	if err != nil {
		t.Fatal(err)
	}
	const writers, rounds, size = 4, 8, 25
	var first uint64
	if err := w.DB.Update(func(tx *bolt.Tx) error {
		first = readSequences(tx.Bucket([]byte("meta"))).context + 1
		if err := tx.DeleteBucket([]byte("context")); err != nil {
			return err
		}
		_, err := tx.CreateBucket([]byte("context"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var tasks errgroup.Group
	for writer := range writers {
		tasks.Go(func() error {
			for round := range rounds {
				var entries []Entry
				for i := range size {
					record := proto.Clone(sample.Records[0]).(*sensorv1.EventRecord)
					record.SourceOffset = uint64((writer*rounds+round)*size + i)
					entries = append(entries, Entry{Stream: "context", Route: "route_owned", Record: record})
				}
				if err := w.AppendBatch(Source{}, entries); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := tasks.Wait(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	if err := w.DB.View(func(tx *bolt.Tx) error {
		next := first
		return tx.Bucket([]byte("context")).ForEach(func(k, raw []byte) error {
			p, err := decodePending(raw)
			if err != nil {
				return err
			}
			var r sensorv1.EventRecord
			if err = proto.Unmarshal(p.Record, &r); err != nil {
				return err
			}
			if binary.BigEndian.Uint64(k) != next || r.Sequence != next || seen[r.EventId] {
				return fmt.Errorf("第 %d 条的编号或身份不一致：%d %s", next, r.Sequence, r.EventId)
			}
			seen[r.EventId] = true
			next++
			return nil
		})
	}); err != nil || len(seen) != writers*rounds*size {
		t.Fatal("并发写入后序号不连续", len(seen), err)
	}
}
