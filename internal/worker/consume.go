package worker

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

const (
	// consumeBytes 限制一条流同时处理的消息总量。并发按小批次设定；每批 500 条时约同时处理 32 批，再多反而变慢。
	consumeBytes = 24 << 20
	// 两路领取交替进行，一路等待往返时另一路已在取下一批。
	consumeFetchers = 2
	fetchWait       = 2 * time.Second
)

// consume 并行处理一条流。每次领取的数量等于当时的空闲处理位，领到即处理，不在本地排队占用确认时限。
// 处理成功后确认，失败则延迟重投。各处理函数按业务标识幂等，完成顺序不影响结果。
func consume(ctx context.Context, name string, consumer jetstream.Consumer, limit int, process func(context.Context, []byte) error) error {
	slots := make(chan struct{}, limit)
	memory := semaphore.NewWeighted(consumeBytes)
	var running sync.WaitGroup
	defer running.Wait()
	handle := func(m jetstream.Msg, weight int64) {
		defer func() {
			memory.Release(weight)
			<-slots
		}()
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
	}
	// 每路最多领取一半处理位，避免一路占满后另一路空等。
	share := max(1, limit/consumeFetchers)
	fetch := func() error {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		wanted := 1
		for wanted < share {
			select {
			case slots <- struct{}{}:
				wanted++
				continue
			default:
			}
			break
		}
		batch, e := consumer.Fetch(wanted, jetstream.FetchMaxWait(fetchWait), jetstream.FetchHeartbeat(fetchWait/4))
		received := 0
		defer func() {
			for ; received < wanted; received++ {
				<-slots
			}
		}()
		if e != nil {
			return e
		}
		for m := range batch.Messages() {
			weight := min(bus.MessageSize(m.Data()), consumeBytes)
			if memory.Acquire(ctx, weight) != nil {
				return nil
			}
			received++
			running.Go(func() { handle(m, weight) })
		}
		return batch.Error()
	}
	group, ctx := errgroup.WithContext(ctx)
	for range min(consumeFetchers, limit) {
		group.Go(func() error {
			for ctx.Err() == nil {
				e := fetch()
				switch {
				case e == nil || ctx.Err() != nil:
				case errors.Is(e, jetstream.ErrNoHeartbeat):
					slog.Warn("等待消息超时，继续领取", "stream", name)
				case interrupted(e):
					slog.Warn("消息队列暂时不可用，稍后继续领取", "stream", name, "error", e)
					select {
					case <-time.After(interruptedWait):
					case <-ctx.Done():
					}
				default:
					return e
				}
			}
			return nil
		})
	}
	return group.Wait()
}

// interruptedWait 是队列暂时不可用时再次领取前的等待时间。
const interruptedWait = 2 * time.Second

// interrupted 判断领取失败是否由队列短暂不可用引起，例如节点重启、集群选举或正在重连。
// 这时退出进程会打断正在执行的研判和报告，等待恢复即可。
func interrupted(err error) bool {
	return slices.ContainsFunc([]error{nats.ErrNoResponders, nats.ErrTimeout, nats.ErrDisconnected, nats.ErrConnectionReconnecting, jetstream.ErrConsumerLeadershipChanged, jetstream.ErrServerShutdown},
		func(known error) bool { return errors.Is(err, known) })
}
