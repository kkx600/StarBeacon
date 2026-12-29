// Package bus 管理有界持久流，接收确认仅在 JetStream PubAck 之后产生。
package bus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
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
	data, e := json.Marshal(v)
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
