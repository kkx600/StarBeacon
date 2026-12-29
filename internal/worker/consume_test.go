package worker

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

type failingConsumer struct {
	jetstream.Consumer
	errs  []error
	calls int
}

func (f *failingConsumer) Fetch(int, ...jetstream.FetchOpt) (jetstream.MessageBatch, error) {
	err := f.errs[min(f.calls, len(f.errs)-1)]
	f.calls++
	return nil, err
}

// 队列集群选举或重启时继续等待，其他错误交给进程的守护者处理。
func TestConsumeWaitsWhileQueueIsUnavailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		final := errors.New("消费者已删除")
		consumer := &failingConsumer{errs: []error{nats.ErrNoResponders, jetstream.ErrConsumerLeadershipChanged, nats.ErrTimeout, final}}
		began := time.Now()
		err := consume(t.Context(), "SB_ALERTS", consumer, 1, func(context.Context, []byte) error { return nil })
		if !errors.Is(err, final) || consumer.calls != 4 || time.Since(began) != 3*interruptedWait {
			t.Fatal("队列暂时不可用时没有等待恢复", err, consumer.calls, time.Since(began))
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := consume(ctx, "SB_ALERTS", &failingConsumer{errs: []error{nats.ErrNoResponders}}, 1, nil); err != nil {
		t.Fatal("停止时仍在等待队列", err)
	}
}
