package bus

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSettleRepeatsOnlyLostReplies(t *testing.T) {
	calls := 0
	// 前两次没有应答，第三次成功。
	err := settle(context.Background(), 10*time.Millisecond, func(ctx context.Context) error {
		if calls++; calls < 3 {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Errorf("应答丢失后应重新请求：%d %v", calls, err)
	}
	refused, calls := errors.New("额度不足"), 0
	if err := settle(context.Background(), time.Second, func(context.Context) error { calls++; return refused }); err != refused || calls != 1 {
		t.Errorf("明确的拒绝不应重试：%d %v", calls, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := settle(ctx, 10*time.Millisecond, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("总时限到达后应停止：%v", err)
	}
}
