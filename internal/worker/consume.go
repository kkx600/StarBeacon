package worker

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// consume 并行处理一条流。有空闲处理位时才领取下一条，不在本地预取，避免排队占用确认时限。
// 处理成功后确认，失败则延迟重投。各处理函数按业务标识幂等，完成顺序不影响结果。
func consume(ctx context.Context, name string, consumer jetstream.Consumer, limit int, process func(context.Context, []byte) error) error {
	messages, e := consumer.Messages(jetstream.PullMaxMessages(1))
	if e != nil {
		return e
	}
	defer context.AfterFunc(ctx, messages.Stop)()
	defer messages.Stop()
	slots := make(chan struct{}, limit)
	var running sync.WaitGroup
	defer running.Wait()
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		m, e := messages.Next()
		if e != nil {
			<-slots
			if ctx.Err() != nil {
				return nil
			}
			// 心跳缺失由客户端自动重新领取，其余错误表示消费者已经不可用。
			if errors.Is(e, jetstream.ErrNoHeartbeat) {
				slog.Warn("等待消息超时，继续领取", "stream", name)
				continue
			}
			return e
		}
		running.Go(func() {
			defer func() { <-slots }()
			work, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			e := process(work, m.Data())
			if e == nil {
				e = m.DoubleAck(work)
			} else {
				_ = m.NakWithDelay(5 * time.Second)
			}
			if e != nil && ctx.Err() == nil {
				slog.Error("队列消息待重试", "stream", name, "error", e)
			}
		})
	}
}
