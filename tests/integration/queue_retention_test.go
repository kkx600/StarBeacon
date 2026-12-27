//go:build integration

package integration

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/nats-io/nats.go/jetstream"
)

// 完成通知按时长保留时会写满额度，此后每批索引都报错重试，整条数据流停住。
// 旧部署的流和消费者须能原地更新，累计流量超过额度后仍可继续发布。
func TestCompletedNotificationsAndQuarantineCannotStopIndexing(t *testing.T) {
	if os.Getenv("SB_NATS_URL") == "" {
		t.Skip("仅在独立开发依赖中运行")
	}
	const budget = 1 << 20
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	queue, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("it_"))
	require(t, err)
	defer queue.Close()
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		for _, name := range bus.StreamNames() {
			_ = queue.JS.DeleteStream(clean, queue.StreamName(name))
		}
	}()
	previous := map[string]string{bus.Indexed: "sb.indexed", bus.Quarantine: "sb.quarantine"}
	for name, subject := range previous {
		_, err = queue.JS.CreateStream(ctx, jetstream.StreamConfig{Name: queue.StreamName(name), Subjects: []string{queue.Subject(subject)}, Storage: jetstream.FileStorage, Retention: jetstream.LimitsPolicy, Discard: jetstream.DiscardNew, MaxAge: 72 * time.Hour, MaxBytes: budget, MaxMsgSize: 4 << 20, Duplicates: 2 * time.Minute})
		require(t, err)
	}
	_, err = queue.JS.CreateConsumer(ctx, queue.StreamName(bus.Indexed), jetstream.ConsumerConfig{Durable: "notification-outbox-v1", AckPolicy: jetstream.AckExplicitPolicy, DeliverPolicy: jetstream.DeliverAllPolicy, AckWait: 60 * time.Second, MaxAckPending: 4, MaxDeliver: -1, MaxWaiting: 4})
	require(t, err)
	body := map[string]string{"padding": strings.Repeat("x", 64<<10)}
	require(t, queue.Publish(ctx, "sb.indexed", "before_upgrade", body))

	require(t, queue.Ensure(ctx, 1, budget))
	consumer, err := queue.NotificationConsumer(ctx)
	require(t, err)
	for i := range 40 {
		require(t, queue.Publish(ctx, "sb.indexed", store.RandomID("batch_"), body))
		message, err := consumer.Next(jetstream.FetchMaxWait(5 * time.Second))
		require(t, err)
		require(t, message.DoubleAck(ctx))
		require(t, queue.Publish(ctx, "sb.quarantine", store.RandomID("bad_"), body))
		if i == 0 && message.Headers().Get(jetstream.MsgIDHeader) != "before_upgrade" {
			t.Fatal("更新配置丢失了尚未通知的批次")
		}
	}
	for name := range previous {
		stream, err := queue.JS.Stream(ctx, queue.StreamName(name))
		require(t, err)
		state := stream.CachedInfo().State
		if name == bus.Indexed && state.Msgs != 1 || state.Bytes > budget || name == bus.Quarantine && state.Msgs == 0 {
			t.Fatal("已完成的通知没有释放，或隔离记录没有按额度淘汰", name, state.Msgs, state.Bytes)
		}
	}
}
