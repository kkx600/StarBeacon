package packetarchive

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type gatedWriter struct {
	bytes.Buffer
	gate  chan struct{}
	limit int
}

var errDisk = errors.New("磁盘写入失败")

func (w *gatedWriter) Write(p []byte) (int, error) {
	<-w.gate
	if w.limit > 0 && w.Len()+len(p) > w.limit {
		return 0, errDisk
	}
	return w.Buffer.Write(p)
}

func TestBackgroundWriterKeepsOrderWhileDiskIsBlocked(t *testing.T) {
	target := &gatedWriter{gate: make(chan struct{})}
	w := newBackgroundWriter(target)
	var want []byte
	// 磁盘完全停住时仍能收下一批数据，调用方可以立刻复用自己的缓冲。
	chunk := make([]byte, 1000)
	for i := range captureQueue / 2 {
		for j := range chunk {
			chunk[j] = byte(i)
		}
		if n, err := w.Write(chunk); err != nil || n != len(chunk) {
			t.Fatal(n, err)
		}
		want = append(want, chunk...)
	}
	close(target.gate)
	if err := w.drain(); err != nil || !bytes.Equal(target.Bytes(), want) {
		t.Fatal("后台写出的内容或顺序与提交不一致", err)
	}
	if _, err := w.Write(chunk); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(w.close(), w.close()); err != nil || !bytes.Equal(target.Bytes(), append(want, chunk...)) {
		t.Fatal("关闭时没有写完剩余内容", err)
	}
	if _, err := w.Write(chunk); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("关闭后仍接受写入", err)
	}
}

func TestBackgroundWriterReportsFailureAndStopsWriting(t *testing.T) {
	target := &gatedWriter{gate: make(chan struct{}), limit: 1500}
	close(target.gate)
	w := newBackgroundWriter(target)
	for range 2 {
		if _, err := w.Write(make([]byte, 1000)); err != nil && !errors.Is(err, errDisk) {
			t.Fatal(err)
		}
	}
	if err := w.drain(); !errors.Is(err, errDisk) {
		t.Fatal("写盘失败没有返回", err)
	}
	if _, err := w.Write(make([]byte, 100)); !errors.Is(err, errDisk) {
		t.Fatal("写盘失败后仍接受数据", err)
	}
	if err := w.close(); !errors.Is(err, errDisk) || target.Len() != 1000 {
		t.Fatal("失败后继续写入，文件中间会缺一段", err, target.Len())
	}
}
