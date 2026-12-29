package bus

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/s2"
)

func TestEnvelopeKeepsRoutingAndBatch(t *testing.T) {
	want := Envelope{TenantID: "tenant_owned", Partition: "2026-12-29", Index: "sb-v2-context-logsdb-r180-d2026.12.29", ReceivedAt: time.Date(2026, 12, 29, 1, 2, 3, 456789, time.UTC),
		Batch: []byte(strings.Repeat(`{"event_type":"http","src_ip":"192.0.2.7"}`, 500))}
	packed, err := want.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.Marshal(want)
	if len(packed)*5 > len(legacy) {
		t.Error("重复的批次没有压缩", len(packed), len(legacy))
	}
	// 升级时队列中可能还有 JSON 信封。
	for name, data := range map[string][]byte{"压缩": packed, "升级前的 JSON": legacy} {
		got, err := ReadEnvelope(data)
		if err != nil || got.TenantID != want.TenantID || got.Partition != want.Partition || got.Index != want.Index || !got.ReceivedAt.Equal(want.ReceivedAt) || !bytes.Equal(got.Batch, want.Batch) {
			t.Error(name, "信封读回后不一致", err)
		}
	}
	if size := MessageSize(packed); size != int64(len(want.Batch)) || MessageSize(legacy) != int64(len(legacy)) || MessageSize(nil) != 0 {
		t.Error("处理消息所需的内存没有按解压后的批次计算", size)
	}
	empty, err := Envelope{TenantID: "tenant_owned"}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadEnvelope(empty); err != nil || got.TenantID != "tenant_owned" || len(got.Batch) != 0 {
		t.Error("空批次读回后不一致", got, err)
	}
}

func TestReadEnvelopeRejectsDamagedInput(t *testing.T) {
	packed, _ := Envelope{TenantID: "tenant_owned", Batch: bytes.Repeat([]byte("abc"), 1000)}.MarshalBinary()
	oversized := append([]byte{envelopeFormat, 2, '{', '}'}, binary.AppendUvarint(nil, maxEnvelopeBatch+1)...)
	for name, data := range map[string][]byte{
		"空消息": nil, "只有格式字节": {envelopeFormat}, "头部超出消息": {envelopeFormat, 200, 1, '{'}, "头部不是 JSON": {envelopeFormat, 1, 'x', 0},
		"批次截断": packed[:len(packed)-3], "批次声明过大": oversized, "未知格式": {9, 9, 9}, "旧格式损坏": []byte(`{"batch":`)} {
		if _, err := ReadEnvelope(data); err == nil {
			t.Error("接受了损坏的信封：", name)
		}
	}
	if size, err := s2.DecodedLen(oversized[4:]); err != nil || size <= maxEnvelopeBatch {
		t.Fatal("超限样本没有生效", size, err)
	}
}
