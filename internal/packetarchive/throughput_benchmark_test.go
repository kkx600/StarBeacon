package packetarchive

import (
	"encoding/binary"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	bolt "go.etcd.io/bbolt"
)

// BenchmarkSpoolPrepare 测量单台采集器把已封存原包压缩、落盘并校验到可上传状态的速度，按原始字节计。
// TMPDIR 应指向真实磁盘。
func BenchmarkSpoolPrepare(b *testing.B) {
	const segment, payload, flows = 64 << 20, 1400, 64
	random := rand.NewChaCha8([32]byte{1})
	frames := make([][]byte, flows)
	for i := range frames {
		frame := make([]byte, 42+payload)
		copy(frame, []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0})
		binary.BigEndian.PutUint16(frame[16:], 28+payload)
		frame[22], frame[23] = 64, 17
		copy(frame[26:], []byte{10, 0, 0, byte(i), 198, 51, 100, 7})
		binary.BigEndian.PutUint16(frame[34:], uint16(20000+i))
		binary.BigEndian.PutUint16(frame[36:], 9000)
		binary.BigEndian.PutUint16(frame[38:], 8+payload)
		_, _ = random.Read(frame[42 : 42+payload/2])
		frames[i] = frame
	}
	for _, retention := range []bool{false, true} {
		b.Run(map[bool]string{false: "full", true: "retention"}[retention], func(b *testing.B) {
			for b.Loop() {
				b.StopTimer()
				root := b.TempDir()
				db, err := bolt.Open(filepath.Join(root, "state.db"), 0600, nil)
				if err != nil {
					b.Fatal(err)
				}
				s, err := NewSpool(db, filepath.Join(root, "packets"), "tenant_one", "sensor_one", "registration_one", 1<<30, segment)
				if err != nil {
					b.Fatal(err)
				}
				if retention {
					s.RetentionFile = filepath.Join(root, "retention.json")
					installRetention(b, s, `{"network_domain":"bench","revision":1}`)
				}
				header := captureHeader()
				p, err := s.Begin(header)
				if err != nil {
					b.Fatal(err)
				}
				const packets = (segment - 2<<20) / (payload + 100)
				for i := range packets {
					frame := frames[i%flows]
					if err = p.Recorder.Write(gopacket.CaptureInfo{Timestamp: header.StartedAt.Add(time.Duration(i) * 20 * time.Microsecond), CaptureLength: len(frame), Length: len(frame)}, frame, nil); err != nil {
						b.Fatal(err)
					}
				}
				if err = p.Seal(header.StartedAt.Add(time.Second), "rotation", nil); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				row, err := s.Prepare(b.Context(), header.ID, "zstd")
				if err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(packets * len(frames[0])))
				b.StopTimer()
				if row.State != "ready" {
					b.Fatal(row.State)
				}
				_ = db.Close()
				b.StartTimer()
			}
		})
	}
}
