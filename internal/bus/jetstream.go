// Package bus 管理有界持久流，接收确认仅在 JetStream PubAck 之后产生。
package bus

import (
	"context"
	"encoding"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/klauspost/compress/s2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const Alerts = "SB_ALERTS"
const Context = "SB_CONTEXT"
const Logs = "SB_LOGS"
const Quarantine = "SB_QUARANTINE"
const Indexed = "SB_INDEXED"
const FlowMetrics = "SB_FLOW_METRICS"
const FlowMetricsSubject = "sb.flow.metrics"
const RawArchive = "SB_RAW_ARCHIVE"
const RawArchiveSubject = "sb.archive.raw."

var streams = []struct{ name, subject string }{
	{Alerts, "sb.events.alerts"}, {Context, "sb.events.context"}, {Logs, "sb.events.logs"},
	{Quarantine, "sb.quarantine"}, {Indexed, "sb.indexed"}, {FlowMetrics, FlowMetricsSubject},
	{RawArchive, RawArchiveSubject + "*"},
}

func StreamNames() []string {
	names := make([]string, 0, len(streams))
	for _, stream := range streams {
		names = append(names, stream.name)
	}
	return names
}

// Envelope 的 Index 为路由冻结的共享索引；缺失或不属于该数据流时拒绝写入。
type Envelope struct {
	TenantID   string    `json:"tenant_id"`
	Partition  string    `json:"partition"`
	Index      string    `json:"index"`
	ReceivedAt time.Time `json:"received_at"`
	Batch      []byte    `json:"batch"`
}

// envelopeFormat 是压缩信封的首字节。JSON 信封以左花括号开头，两种格式不会混淆。
const envelopeFormat = 1

// maxEnvelopeBatch 限制解压后的批次，避免损坏的长度占用大量内存。
const maxEnvelopeBatch = 8 << 20

// MarshalBinary 把路由信息和批次分开保存：首字节、路由信息长度、路由信息 JSON，其余为 S2 压缩后的批次。
// 批次多是重复的 JSON 文本，压缩后约为原来 JSON 信封的五分之一，队列的磁盘写入和副本同步随之减少。
func (e Envelope) MarshalBinary() ([]byte, error) {
	batch := e.Batch
	e.Batch = nil
	head, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+binary.MaxVarintLen32+len(head)+s2.MaxEncodedLen(len(batch)))
	out = binary.AppendUvarint(append(out, envelopeFormat), uint64(len(head)))
	out = append(out, head...)
	return out[:len(out)+len(s2.Encode(out[len(out):cap(out)], batch))], nil
}

// splitEnvelope 拆出压缩信封的路由信息和批次，packed 为假时是 JSON 信封。
func splitEnvelope(data []byte) (head, body []byte, packed bool, err error) {
	if len(data) == 0 || data[0] != envelopeFormat {
		return nil, nil, false, nil
	}
	size, n := binary.Uvarint(data[1:])
	if n <= 0 || size > uint64(len(data)-1-n) {
		return nil, nil, true, errEnvelope
	}
	head, body = data[1+n:1+n+int(size)], data[1+n+int(size):]
	if plain, err := s2.DecodedLen(body); err != nil || plain > maxEnvelopeBatch {
		return nil, nil, true, errEnvelope
	}
	return head, body, true, nil
}

// MessageSize 返回处理一条队列消息所需的内存，压缩信封按解压后的批次计算。
func MessageSize(data []byte) int64 {
	_, body, packed, err := splitEnvelope(data)
	if !packed || err != nil {
		return int64(len(data))
	}
	plain, _ := s2.DecodedLen(body)
	return int64(max(plain, len(data)))
}

// ReadEnvelope 读取队列中的信封，也接受升级前写入的 JSON 信封。
func ReadEnvelope(data []byte) (Envelope, error) {
	var out Envelope
	head, body, packed, err := splitEnvelope(data)
	if err != nil {
		return out, err
	}
	if !packed {
		return out, json.Unmarshal(data, &out)
	}
	if err := json.Unmarshal(head, &out); err != nil {
		return out, err
	}
	batch, err := s2.Decode(nil, body)
	out.Batch = batch
	return out, err
}

var errEnvelope = errors.New("队列信封长度无效")

type Bus struct {
	Namespace string
	NC        *nats.Conn
	JS        jetstream.JetStream
}

func OpenNamespace(ctx context.Context, url, namespace string) (*Bus, error) {
	if !contract.ValidID(namespace) {
		return nil, fmt.Errorf("队列命名空间不合法")
	}
	nc, e := nats.Connect(url, nats.Name("starbeacon"), nats.Timeout(5*time.Second), nats.MaxReconnects(-1))
	if e != nil {
		return nil, e
	}
	js, e := jetstream.New(nc)
	if e != nil {
		nc.Close()
		return nil, e
	}
	return &Bus{NC: nc, JS: js, Namespace: namespace}, nil
}
func (b *Bus) StreamName(name string) string {
	return strings.ToUpper(b.Namespace) + "_" + strings.TrimPrefix(name, "SB_")
}
func (b *Bus) Subject(subject string) string {
	return b.Namespace + "." + strings.TrimPrefix(subject, "sb.")
}
func (b *Bus) Close() { b.NC.Close() }

// streamBudget 是一条流在每个副本上预留的存储。
func streamBudget(name string, maxBytes int64) int64 {
	if name == RawArchive {
		return min(maxBytes, 64*1024*1024)
	}
	return maxBytes
}

// RequiredStorage 返回全部流在每个节点上需要的存储额度。流在建立时就预留额度，不足时不能建立。
func RequiredStorage(maxBytes int64) (total int64) {
	for _, s := range streams {
		total += streamBudget(s.name, maxBytes)
	}
	return total
}

func (b *Bus) Ensure(ctx context.Context, replicas int, maxBytes int64) error {
	for _, s := range streams {
		age := 72 * time.Hour
		messageBytes := int32(4 * 1024 * 1024)
		retention := jetstream.LimitsPolicy
		if s.name == Alerts || s.name == Context || s.name == Logs {
			age = 0
			retention = jetstream.WorkQueuePolicy
		}
		if s.name == Indexed {
			// 只保留尚未完成通知的批次，确认后立即删除。按时长保留会写满额度并使索引停止。
			retention = jetstream.InterestPolicy
		}
		if s.name == Quarantine {
			age = 180 * 24 * time.Hour
		}
		if s.name == FlowMetrics {
			age = 0
			retention = jetstream.WorkQueuePolicy
			messageBytes = 256 * 1024
		}
		budget, discard := streamBudget(s.name, maxBytes), jetstream.DiscardNew
		if s.name == Quarantine {
			// 写满时淘汰最旧的隔离记录，持续发送坏数据的来源不能阻塞其他数据入库。
			discard = jetstream.DiscardOld
		}
		if s.name == RawArchive {
			discard = jetstream.DiscardOld
		}
		config := jetstream.StreamConfig{Name: b.StreamName(s.name), Subjects: []string{b.Subject(s.subject)}, Storage: jetstream.FileStorage, Replicas: replicas, Retention: retention, Discard: discard, MaxAge: age, MaxBytes: budget, MaxMsgSize: messageBytes, Duplicates: 2 * time.Minute}
		if e := settle(ctx, streamAttempt, func(attempt context.Context) error {
			_, e := b.JS.CreateOrUpdateStream(attempt, config)
			return e
		}); e != nil {
			return e
		}
	}
	return nil
}

// streamAttempt 是第一次请求的等待时间，之后逐次加倍，机械盘上建立三个副本也有足够时间。
const streamAttempt = 2 * time.Second

// settle 限制单次请求的等待时间，超时后重新请求，总时长由 ctx 决定。
// 接入和后台处理同时启动时会建立同一批流，NATS 只应答其中一个请求，另一个会一直等到启动超时。
func settle(ctx context.Context, limit time.Duration, request func(context.Context) error) error {
	for ; ; limit = min(2*limit, 16*time.Second) {
		attempt, cancel := context.WithTimeout(ctx, limit)
		err := request(attempt)
		cancel()
		if err == nil || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, nats.ErrTimeout) {
			return err
		}
	}
}
func (b *Bus) Publish(ctx context.Context, subject, id string, v any) error {
	if !strings.HasPrefix(subject, "sb.") {
		return fmt.Errorf("队列主题不合法")
	}
	encode := func() ([]byte, error) { return json.Marshal(v) }
	if packed, ok := v.(encoding.BinaryMarshaler); ok {
		encode = packed.MarshalBinary
	}
	data, e := encode()
	if e != nil {
		return e
	}
	ack, e := b.JS.Publish(ctx, b.Subject(subject), data, jetstream.WithMsgID(id))
	if e != nil {
		return e
	}
	if ack == nil || ack.Sequence == 0 {
		return fmt.Errorf("缺少持久接收确认")
	}
	return nil
}

// NotificationConsumer 须在索引开始前建立。没有消费者时完成通知不会保留；停用通知 72 小时后消费者自动移除。
func (b *Bus) NotificationConsumer(ctx context.Context) (jetstream.Consumer, error) {
	return b.JS.CreateOrUpdateConsumer(ctx, b.StreamName(Indexed), jetstream.ConsumerConfig{Durable: "notification-outbox-v1", AckPolicy: jetstream.AckExplicitPolicy, DeliverPolicy: jetstream.DeliverAllPolicy,
		AckWait: 60 * time.Second, MaxAckPending: 128, MaxDeliver: -1, MaxWaiting: 4, InactiveThreshold: 72 * time.Hour})
}

func (b *Bus) Consumer(ctx context.Context, stream string) (jetstream.Consumer, error) {
	stream = b.StreamName(stream)
	return b.JS.CreateOrUpdateConsumer(ctx, stream, jetstream.ConsumerConfig{Durable: "indexer-v1", AckPolicy: jetstream.AckExplicitPolicy, DeliverPolicy: jetstream.DeliverAllPolicy, AckWait: 60 * time.Second, MaxAckPending: 512, MaxDeliver: -1, MaxWaiting: 16})
}
