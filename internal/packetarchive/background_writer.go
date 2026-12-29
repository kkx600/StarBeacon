package packetarchive

import (
	"io"
	"sync"
)

const (
	// captureBuffer 是原包每次交给后台写出的数据量，captureQueue 是等待写出的块数上限。写满后抓包循环才等待磁盘。
	captureBuffer = 256 << 10
	captureQueue  = 64
)

var captureBuffers = sync.Pool{New: func() any { b := make([]byte, 0, captureBuffer); return &b }}

type writeRequest struct {
	data *[]byte
	done chan struct{}
}

// backgroundWriter 在后台按顺序写文件。抓包循环只复制到内存，磁盘繁忙时不会停下来等。
// 写入、排空和关闭由同一个使用者依次调用。
type backgroundWriter struct {
	target io.Writer
	queue  chan writeRequest
	ended  chan struct{}
	mu     sync.Mutex
	err    error
	closed bool
}

func newBackgroundWriter(target io.Writer) *backgroundWriter {
	w := &backgroundWriter{target: target, queue: make(chan writeRequest, captureQueue), ended: make(chan struct{})}
	go w.run()
	return w
}

func (w *backgroundWriter) run() {
	defer close(w.ended)
	for request := range w.queue {
		if request.done != nil {
			close(request.done)
			continue
		}
		// 出错后不再写入，避免文件中间缺一段而后面仍有内容。
		if w.failure() == nil {
			n, err := w.target.Write(*request.data)
			if err == nil && n < len(*request.data) {
				err = io.ErrShortWrite
			}
			if err != nil {
				w.mu.Lock()
				w.err = err
				w.mu.Unlock()
			}
		}
		captureBuffers.Put(request.data)
	}
}

func (w *backgroundWriter) failure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *backgroundWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if err := w.failure(); err != nil {
		return 0, err
	}
	data := captureBuffers.Get().(*[]byte)
	*data = append((*data)[:0], p...)
	w.queue <- writeRequest{data: data}
	return len(p), nil
}

// drain 等待此前的内容全部写入文件，返回写入过程中的错误。
func (w *backgroundWriter) drain() error {
	done := make(chan struct{})
	w.queue <- writeRequest{done: done}
	<-done
	return w.failure()
}

// close 写完剩余内容并结束后台任务。
func (w *backgroundWriter) close() error {
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	<-w.ended
	return w.failure()
}
