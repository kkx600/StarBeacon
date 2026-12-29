// Package agent 保持来源检查点、待传事件和路由身份的同步持久化。
package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/datasource"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/hostmetrics"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
	"github.com/kkx600/StarBeacon/internal/upgrade"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
)

var ErrWALFull = errors.New("本地待传队列容量已满")

type WAL struct {
	DB                                        *bolt.DB
	TenantID, SensorID, RegistrationID, Epoch string
	MaxBytes                                  uint64
	mu                                        sync.RWMutex
	failures                                  map[string]bool
	taskCapabilities                          []string
	commandSignerSHA256                       string
	registeredRulesAvailable                  bool
	registeredRulesPath                       string
	captureSnapshot                           func() CaptureState
	packetArchives                            *PacketArchiveController
	upgrades                                  upgrade.Desk
	capabilities                              func() []string
	responseHealth                            func() []response.Health
	pluginBindings                            func() []response.PluginBinding
	applyManaged                              func(response.ManagedBundle) error
	managedStatus                             func() *response.ManagedStatus
	gatewayBlockHealth                        func(context.Context) *gatewayblock.Health
	syslogHealth                              func() []syslogdata.Health
	responseConfigCheck                       func() response.ConfigCheck
	applicationState                          func() json.RawMessage
	protocolSnapshot                          func(context.Context) *protocolcap.Report
	engineSnapshot                            func(context.Context) *enginehealth.Report
	certificateStatus                         func() probepki.LocalStatus
	probeDrain                                func() *control.ProbeDrainStatus
	hostMetrics                               *hostmetrics.Collector
}
type Source struct {
	FileID       string `json:"file_id"`
	Generation   string `json:"generation"`
	Offset       uint64 `json:"offset"`
	PrefixSHA256 string `json:"prefix_sha256,omitempty"`
	PrefixBytes  int    `json:"prefix_bytes,omitempty"`
}
type Pending struct {
	Route  string `json:"route"`
	Record []byte `json:"record"`
}
type Entry struct {
	Stream, Route string
	Record        *sensorv1.EventRecord
}

func key(n uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, n); return b }
func uintValue(b []byte) uint64 {
	if len(b) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

// EnableUpgrades 开启页面升级。desk 指向与主机升级服务约定的目录。
func (w *WAL) EnableUpgrades(desk upgrade.Desk) { w.upgrades = desk }

func OpenWAL(path, tenant, sensor, registration string, maxBytes uint64) (*WAL, error) {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	// 断网积压排空后会留下大量空闲页。空闲页列表不随每次提交写盘，打开时重新扫描得到，提交速度不再受曾经的积压影响。
	// 事件约 1 KB 一条，16 KiB 的页比默认的 4 KiB 少写四分之三的次数。只对新建的文件生效，已有文件沿用原来的页大小。
	db, e := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second, NoFreelistSync: true, FreelistType: bolt.FreelistMapType, PageSize: 16 << 10})
	if e != nil {
		return nil, e
	}
	w := &WAL{DB: db, TenantID: tenant, SensorID: sensor, RegistrationID: registration, MaxBytes: maxBytes, failures: map[string]bool{}}
	e = db.Update(func(tx *bolt.Tx) error {
		for _, s := range []string{"meta", "alerts", "context", "logs", "local_config"} {
			if _, e := tx.CreateBucketIfNotExists([]byte(s)); e != nil {
				return e
			}
		}
		m := tx.Bucket([]byte("meta"))
		if m.Get([]byte("pending_count")) == nil {
			var count uint64
			for _, stream := range []string{"alerts", "context", "logs"} {
				count += uint64(tx.Bucket([]byte(stream)).Stats().KeyN)
			}
			if e := m.Put([]byte("pending_count"), key(count)); e != nil {
				return e
			}
		}
		identity := tenant + "/" + sensor + "/" + registration
		if saved := m.Get([]byte("identity")); saved != nil && string(saved) != identity {
			return fmt.Errorf("本地队列属于其他注册身份，禁止覆盖")
		}
		if e := m.Put([]byte("identity"), []byte(identity)); e != nil {
			return e
		}
		w.Epoch = string(m.Get([]byte("epoch")))
		if w.Epoch == "" {
			w.Epoch = store.RandomID("wal_")
			return m.Put([]byte("epoch"), []byte(w.Epoch))
		}
		return nil
	})
	if e != nil {
		db.Close()
		return nil, e
	}
	return w, nil
}
func (w *WAL) Close() error { return w.DB.Close() }
func (w *WAL) Source() (Source, error) {
	return w.sourceMetadata("source")
}

func (w *WAL) DrainedSource() (Source, error) {
	return w.sourceMetadata("drained_source")
}

func (w *WAL) sourceMetadata(name string) (Source, error) {
	var s Source
	e := w.DB.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte("meta")).Get([]byte(name))
		if raw == nil {
			return nil
		}
		return json.Unmarshal(raw, &s)
	})
	return s, e
}

// 空的新文件也必须固化来源代次，才能在断电后安全回收已经排空的旧文件。
func (w *WAL) SwitchSource(expected, next Source) error {
	if (expected != (Source{}) && (expected.FileID == "" || expected.Generation == "")) || next.FileID == "" || next.Generation == "" || next.FileID == expected.FileID || next.Generation == expected.Generation || next.Offset != 0 || next.PrefixBytes != 0 || next.PrefixSHA256 != "" {
		return errors.New("轮转检查点格式无效")
	}
	return w.DB.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte("meta"))
		var current Source
		raw := meta.Get([]byte("source"))
		if (len(raw) > 0 && json.Unmarshal(raw, &current) != nil) || current != expected {
			return errors.New("EVE 来源检查点已经变化")
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		drained, err := json.Marshal(expected)
		if err != nil {
			return err
		}
		if err = meta.Put([]byte("drained_source"), drained); err != nil {
			return err
		}
		return meta.Put([]byte("source"), raw)
	})
}
func (w *WAL) Append(source Source, stream, route string, r *sensorv1.EventRecord) error {
	return w.AppendBatch(source, []Entry{{Stream: stream, Route: route, Record: r}})
}

// AppendBatch 一次同步提交事件和最终来源位置，避免逐行刷盘限制吞吐。
// AppendBatch 在一个事务中保存事件和来源的读取位置。entries 为空时只推进位置，用于跳过不保存的记录。
func (w *WAL) AppendBatch(source Source, entries []Entry) error {
	if len(entries) > pollRecords {
		return fmt.Errorf("本地提交记录数不合法")
	}
	// 队列、原包和任务共用一个写事务，编号、摘要和编码在取得写锁之前完成。
	// 期间序号被其他写入推进时，在事务内按新的序号重新编码。
	var base streamSequences
	if err := w.DB.View(func(tx *bolt.Tx) error { base = readSequences(tx.Bucket([]byte("meta"))); return nil }); err != nil {
		return err
	}
	ready, err := w.encodeEntries(base, entries)
	if err != nil {
		return err
	}
	state, err := json.Marshal(source)
	if err != nil {
		return err
	}
	return w.DB.Update(func(tx *bolt.Tx) error {
		m := tx.Bucket([]byte("meta"))
		last := readSequences(m)
		if last != base {
			if ready, err = w.encodeEntries(last, entries); err != nil {
				return err
			}
			base = last
		}
		n := uintValue(m.Get([]byte("pending_bytes")))
		buckets := map[string]*bolt.Bucket{}
		for _, stream := range []string{"alerts", "context"} {
			buckets[stream] = appendBucket(tx, stream)
		}
		for _, item := range ready {
			r := item.record
			// 协议记录最多用到九成，其余留给告警。协议记录写不进时留在检测日志的暂存中等待。
			limit := w.MaxBytes
			if item.stream == "context" && r.EventType != "stats" {
				limit -= w.MaxBytes / 10
			}
			if n > limit || uint64(len(item.saved)) > limit-n {
				return ErrWALFull
			}
			if e := buckets[item.stream].Put(key(r.Sequence), item.saved); e != nil {
				return e
			}
			if item.stream == "alerts" {
				last.alerts = r.Sequence
			} else {
				last.context = r.Sequence
			}
			if item.stream == "alerts" && w.packetArchives != nil && w.packetArchives.Spool.RetentionFile != "" && r.ObservedAt.IsValid() {
				if e := packetarchive.RecordRetentionAlert(tx, r.Payload, r.EventId, r.ObservedAt.AsTime()); e != nil {
					return e
				}
			}
			n += uint64(len(item.saved))
		}
		for name, value := range map[string]uint64{"alerts_sequence": last.alerts, "context_sequence": last.context,
			"pending_bytes": n, "pending_count": uintValue(m.Get([]byte("pending_count"))) + uint64(len(entries))} {
			if e := m.Put([]byte(name), key(value)); e != nil {
				return e
			}
		}
		return m.Put([]byte("source"), state)
	})
}

type streamSequences struct{ alerts, context uint64 }

func readSequences(meta *bolt.Bucket) streamSequences {
	return streamSequences{uintValue(meta.Get([]byte("alerts_sequence"))), uintValue(meta.Get([]byte("context_sequence")))}
}

type encodedEntry struct {
	stream string
	record *sensorv1.EventRecord
	saved  []byte
}

// encodeEntries 从 last 之后依次编号，生成写入队列的内容。
func (w *WAL) encodeEntries(last streamSequences, entries []Entry) ([]encodedEntry, error) {
	out := make([]encodedEntry, 0, len(entries))
	for _, entry := range entries {
		if (entry.Stream != "alerts" && entry.Stream != "context") || entry.Route == "" || entry.Record == nil {
			return nil, fmt.Errorf("数据流、路由或事件不合法")
		}
		sequence := &last.context
		if entry.Stream == "alerts" {
			sequence = &last.alerts
		}
		if *sequence++; *sequence == 0 {
			return nil, fmt.Errorf("本地序列已耗尽")
		}
		r := proto.Clone(entry.Record).(*sensorv1.EventRecord)
		r.Sequence = *sequence
		r.EventId = contract.EventID(w.TenantID, w.RegistrationID, r.SourceGenerationId, r.SourceOffset, r.RecordOrdinal)
		data, err := proto.Marshal(r)
		if err != nil {
			return nil, err
		}
		out = append(out, encodedEntry{entry.Stream, r, Pending{entry.Route, data}.encode()})
	}
	return out, nil
}

// appendBucket 返回按序号追加的队列。新记录总在末尾，页面写到九成再分裂，写盘量比默认的一半少四成以上。
func appendBucket(tx *bolt.Tx, stream string) *bolt.Bucket {
	bucket := tx.Bucket([]byte(stream))
	bucket.FillPercent = 0.9
	return bucket
}
func (w *WAL) Next(stream string) (*sensorv1.EventBatch, error) {
	b, _, err := w.nextEligible(stream, 0, nil)
	return b, err
}

func (w *WAL) nextEligible(stream string, after uint64, delayed map[datasource.Key]time.Time) (*sensorv1.EventBatch, uint64, error) {
	if !contract.ValidStream(stream) {
		return nil, 0, fmt.Errorf("数据流不合法")
	}
	b := &sensorv1.EventBatch{SensorId: w.SensorID, SensorRegistrationId: w.RegistrationID, ProducerEpoch: w.Epoch, SchemaVersion: "1.0", StreamId: stream}
	through := after
	e := w.DB.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(stream))
		if bucket == nil {
			return fmt.Errorf("数据流不合法")
		}
		c := bucket.Cursor()
		size := 0
		k, v := c.First()
		if after > 0 {
			k, v = c.Seek(key(after))
			if k != nil && uintValue(k) == after {
				k, v = c.Next()
			}
		}
		for scanned := 0; k != nil && scanned < 2048; scanned++ {
			p, e := decodePending(v)
			if e != nil {
				return e
			}
			if len(delayed) == 0 && len(b.Records) != 0 && b.RouteToken != p.Route {
				break
			}
			var r sensorv1.EventRecord
			if e := proto.Unmarshal(p.Record, &r); e != nil {
				return e
			}
			if len(delayed) != 0 && !delayed[datasource.RecordKey(&r)].IsZero() {
				through = uintValue(k)
				k, v = c.Next()
				continue
			}
			if len(b.Records) == 0 {
				b.RouteToken = p.Route
			}
			if b.RouteToken != p.Route {
				break
			}
			if len(b.Records) > 0 && size+len(r.Payload)+len(r.ApplicationJson) > 1024*1024 {
				break
			}
			b.Records = append(b.Records, &r)
			size += len(r.Payload) + len(r.ApplicationJson)
			if len(b.Records) >= contract.MaxBatchRecords {
				break
			}
			k, v = c.Next()
		}
		return nil
	})
	if e != nil {
		return nil, 0, e
	}
	if len(b.Records) == 0 {
		return nil, through, nil
	}
	contract.Seal(b)
	return b, after, nil
}
func (w *WAL) Confirm(b *sensorv1.EventBatch, ack *sensorv1.IngestAck) error {
	if e := contract.ValidateAck(b, ack); e != nil {
		return e
	}
	wanted := make([][]byte, len(b.Records))
	for i, r := range b.Records {
		var e error
		if wanted[i], e = proto.Marshal(r); e != nil {
			return e
		}
	}
	// 几批事件往往同时得到确认，合并成一次提交，减少与写入争用刷盘。
	return w.DB.Batch(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(b.StreamId))
		if bucket == nil {
			return fmt.Errorf("数据流不存在")
		}
		m := tx.Bucket([]byte("meta"))
		n := uintValue(m.Get([]byte("pending_bytes")))
		logs := uintValue(m.Get([]byte("logs_pending_bytes")))
		count := uintValue(m.Get([]byte("pending_count")))
		var confirmed uint64
		for i, r := range b.Records {
			raw := bucket.Get(key(r.Sequence))
			if raw == nil {
				continue
			}
			p, e := decodePending(raw)
			if e != nil {
				return e
			}
			if p.Route != b.RouteToken || (b.StreamId == "logs" && len(p.Route) != 64) || !bytes.Equal(wanted[i], p.Record) {
				return fmt.Errorf("确认与本地记录不一致")
			}
			// 损坏的容量账目不能通过无符号下溢变成成功回收；保留事件供核对恢复。
			if uint64(len(raw)) > n {
				return fmt.Errorf("本地队列字节账目不一致")
			}
			n -= uint64(len(raw))
			if b.StreamId == "logs" {
				if uint64(len(raw)) > logs {
					return fmt.Errorf("日志队列字节账目不一致")
				}
				logs -= uint64(len(raw))
			}
			if count == 0 {
				return fmt.Errorf("本地队列计数不一致")
			}
			count--
			if e = bucket.Delete(key(r.Sequence)); e != nil {
				return e
			}
			confirmed++
		}
		if confirmed == 0 {
			return nil
		}
		if b.StreamId == "logs" {
			if err := m.Put([]byte("logs_pending_bytes"), key(logs)); err != nil {
				return err
			}
		}
		if err := m.Put([]byte("pending_count"), key(count)); err != nil {
			return err
		}
		if b.StreamId == "alerts" || b.StreamId == "context" {
			metric := []byte(b.StreamId + "_confirmed")
			if err := m.Put(metric, key(uintValue(m.Get(metric))+confirmed)); err != nil {
				return err
			}
		}
		return m.Put([]byte("pending_bytes"), key(n))
	})
}
func (w *WAL) Stats() (uint64, uint64, error) {
	var count, n uint64
	e := w.DB.View(func(tx *bolt.Tx) error {
		count = uintValue(tx.Bucket([]byte("meta")).Get([]byte("pending_count")))
		n = uintValue(tx.Bucket([]byte("meta")).Get([]byte("pending_bytes")))
		return nil
	})
	return count, n, e
}

// oldestPending 返回各数据流中最早一条待传记录的时间。每条流按写入顺序保存，只需读取第一条。
func (w *WAL) oldestPending() (*time.Time, error) {
	var oldest *time.Time
	err := w.DB.View(func(tx *bolt.Tx) error {
		for _, stream := range []string{"alerts", "context", "logs"} {
			_, raw := tx.Bucket([]byte(stream)).Cursor().First()
			if raw == nil {
				continue
			}
			pending, err := decodePending(raw)
			if err != nil {
				return err
			}
			var record sensorv1.EventRecord
			if err := proto.Unmarshal(pending.Record, &record); err != nil {
				return err
			}
			if at := record.GetObservedAt().AsTime(); oldest == nil || at.Before(*oldest) {
				oldest = &at
			}
		}
		return nil
	})
	return oldest, err
}
func (w *WAL) LocalConfig() (json.RawMessage, error) {
	var v json.RawMessage
	e := w.DB.View(func(tx *bolt.Tx) error {
		v = bytes.Clone(tx.Bucket([]byte("local_config")).Get([]byte("capture")))
		return nil
	})
	if len(v) == 0 {
		v = json.RawMessage(`{"interfaces":[],"status":"not_applied"}`)
	}
	return v, e
}
func (w *WAL) SaveLocalConfig(data []byte, username, requestID string) error {
	return w.SaveLocalConfigWithContext(context.Background(), data, username, requestID)
}

func (w *WAL) seedCaptureDefaults(ctx context.Context, defaults control.CaptureSettings) error {
	return w.DB.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte("local_config"))
		if bucket.Get([]byte("capture")) != nil || ctx.Err() != nil {
			return ctx.Err()
		}
		now := time.Now().UTC()
		configuration, _ := json.Marshal(CaptureState{CaptureSettings: CaptureSettings(defaults), Revision: 1, UpdatedAt: now, Status: "pending"})
		if err := bucket.Put([]byte("capture"), configuration); err != nil {
			return err
		}
		return appendAudit(tx, LocalAudit{Username: "platform", Action: "capture.migration", RequestID: w.RegistrationID, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, 180)})
	})
}
func (w *WAL) SaveLocalConfigWithContext(ctx context.Context, data []byte, username, requestID string) error {
	return w.DB.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e := tx.Bucket([]byte("local_config")).Put([]byte("capture"), data); e != nil {
			return e
		}
		meta := model.RequestMetadataFrom(ctx)
		return appendAudit(tx, LocalAudit{Username: username, Action: "capture.configure", RequestID: requestID, SourceIP: meta.SourceIP, UserAgent: meta.UserAgent, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().AddDate(0, 0, 180)})
	})
}
func (w *WAL) setFailure(code string, active bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.failures[code] = active
}
