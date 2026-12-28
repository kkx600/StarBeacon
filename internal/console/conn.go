// Package console 在采集器主动建立的 gRPC 流上承载 HTTP/2，平台据此访问采集器的本机管理接口。
// 采集器不需要开放端口，通信沿用探针隧道的 TLS 1.3 与双向证书。
package console

import (
	"net"
	"sync"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
)

const maxFrame = 32 << 10

// Stream 是 gRPC 双向流两端共有的收发方法。
type Stream interface {
	Send(*sensorv1.ConsoleData) error
	Recv() (*sensorv1.ConsoleData, error)
}

// Conn 把一条流作为网络连接使用。存活由 HTTP/2 的探测帧判断，不使用读写时限。
type Conn struct {
	stream Stream
	rest   []byte
	write  sync.Mutex
	once   sync.Once
	closed chan struct{}
	err    error
}

func NewConn(stream Stream) *Conn { return &Conn{stream: stream, closed: make(chan struct{})} }

func (c *Conn) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		message, err := c.stream.Recv()
		if err != nil {
			c.once.Do(func() { c.err = err; close(c.closed) })
			return 0, err
		}
		c.rest = message.Data
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	c.write.Lock()
	defer c.write.Unlock()
	for sent := 0; sent < len(p); {
		select {
		case <-c.closed:
			return sent, net.ErrClosed
		default:
		}
		end := min(sent+maxFrame, len(p))
		if err := c.stream.Send(&sensorv1.ConsoleData{Data: p[sent:end]}); err != nil {
			return sent, err
		}
		sent = end
	}
	return len(p), nil
}

// Close 只标记连接结束，流由持有它的一方取消。
func (c *Conn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// Done 在连接结束后关闭。
func (c *Conn) Done() <-chan struct{} { return c.closed }

// Err 返回流异常结束的原因，正常关闭或尚未结束时为 nil。
func (c *Conn) Err() error {
	select {
	case <-c.closed:
		return c.err
	default:
		return nil
	}
}

type address struct{}

func (address) Network() string { return "console" }
func (address) String() string  { return "console" }

func (*Conn) LocalAddr() net.Addr              { return address{} }
func (*Conn) RemoteAddr() net.Addr             { return address{} }
func (*Conn) SetDeadline(time.Time) error      { return nil }
func (*Conn) SetReadDeadline(time.Time) error  { return nil }
func (*Conn) SetWriteDeadline(time.Time) error { return nil }
