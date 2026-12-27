package transport

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
)

// RetryLimit 是平台不可达时采集器两次重试的最长间隔，决定服务恢复后多久开始补传。
const RetryLimit = 10 * time.Second

// Dial 建立采集器到平台或事件接入的连接。gRPC 默认的重连间隔最长为两分钟，长时间中断后补传会明显滞后。
func Dial(target string, config *tls.Config, maxSend int) (*grpc.ClientConn, error) {
	retry := backoff.DefaultConfig
	retry.MaxDelay = RetryLimit
	return grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(config)),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxSend)),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: retry, MinConnectTimeout: 20 * time.Second}))
}

// RotatingConn 使现有 RPC 客户端在证书切换后使用新连接；旧流由各自的持久重试机制恢复。
type RotatingConn struct {
	connection atomic.Pointer[grpc.ClientConn]
}

func NewRotatingConn(c *grpc.ClientConn) *RotatingConn {
	r := &RotatingConn{}
	r.connection.Store(c)
	return r
}
func (r *RotatingConn) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	return r.connection.Load().Invoke(ctx, method, args, reply, opts...)
}
func (r *RotatingConn) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	return r.connection.Load().NewStream(ctx, desc, method, opts...)
}
func (r *RotatingConn) Replace(c *grpc.ClientConn) error {
	old := r.connection.Swap(c)
	return old.Close()
}
func (r *RotatingConn) Close() error { return r.connection.Load().Close() }
