package httpapi

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

type packetDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *packetDeadlineWriter) SetWriteDeadline(at time.Time) error {
	w.deadline = at
	return nil
}

func TestLargePacketResponseDeadlineLeavesSmallRequestsOnDefault(t *testing.T) {
	w := &packetDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	SetLargePacketWriteDeadline(w, packetarchive.Encoding{RawBytes: 64 << 20}, true)
	if !w.deadline.IsZero() {
		t.Fatal("小段更改了通用响应时限")
	}
	encoding := packetarchive.Encoding{RawBytes: 4 << 30}
	wait := packetarchive.TransferTimeout(encoding)
	start := time.Now()
	SetLargePacketWriteDeadline(w, encoding, false)
	if d := w.deadline.Sub(start); d < wait || d > wait+time.Second {
		t.Fatal("大段协议查看遗漏核验时间", d)
	}
	SetLargePacketWriteDeadline(w, encoding, true)
	if d := w.deadline.Sub(start); d < 2*wait || d > 2*wait+time.Second {
		t.Fatal("大段下载遗漏核验或写出时间", d)
	}
}
