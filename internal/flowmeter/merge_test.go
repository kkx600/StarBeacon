package flowmeter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestWindowKeepsProductTotalsWhenAddressPairsExceedRows(t *testing.T) {
	window := &tally{start: time.Unix(1790000000/5*5, 0).UTC(), rows: map[flowSample]*sampleCount{}}
	labels := []Label{{Status: "unknown"}, {Status: "candidate", Product: "drive", ProductName: "云盘", Category: "storage"}}
	want := map[Label]uint64{}
	for i := range 3 * MaxRows {
		label := labels[i%len(labels)]
		address := netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i % 250)})
		flow := Flow{A: netip.AddrPortFrom(address, 1000), B: netip.MustParseAddrPort("192.0.2.1:443")}
		window.rows[flowSample{flow: flow}] = &sampleCount{Label: label, Count: Bucket{AToB: uint64(100 + i), Packets: 1, Active: 1}}
		want[label] += uint64(100 + i)
	}
	rows, limited := aggregate(window)
	if !limited || len(rows) > MaxRows {
		t.Fatal("超出明细行数时没有合并", limited, len(rows))
	}
	got, detailed := map[Label]uint64{}, 0
	for _, row := range rows {
		got[row.Label] += row.AToB
		if row.A.IsValid() {
			detailed++
		}
	}
	if got[labels[0]] != want[labels[0]] || got[labels[1]] != want[labels[1]] || len(got) != 2 || detailed != MaxRows-3 {
		t.Fatal("合并后应用流量总量改变", got, want, detailed)
	}
	value := Window{Interface: "eth0", Epoch: "meter_epoch", Start: window.start, Sequence: window.start.Unix() / 5, Revision: 1, Limited: true, Rows: rows}
	if err := value.Validate(window.start.Add(time.Minute)); err != nil {
		t.Fatal("合并后的窗口无法通过校验", err)
	}
	value.Limited = false
	if value.Validate(window.start.Add(time.Minute)) == nil {
		t.Fatal("未标明受限的窗口不应包含缺少地址的明细")
	}
}

// 会话表用满后，新流量仍按地址计入未识别流量；旧会话结束后恢复跟踪。
func TestMeterKeepsCountingWhenSessionTableIsFull(t *testing.T) {
	const perWindow = maxFlowsPerWindow / 2
	frame := make([]byte, 14+20+8+10)
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	frame[14], frame[22], frame[23] = 0x45, 64, 17
	binary.BigEndian.PutUint16(frame[16:], 38)
	copy(frame[30:], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint16(frame[34:], 40000)
	binary.BigEndian.PutUint16(frame[36:], 443)
	binary.BigEndian.PutUint16(frame[38:], 18)
	meter := New("eth0", "meter_epoch")
	start := time.Unix(1790000000/5*5, 0).UTC()
	sent, address, at := uint64(0), uint32(10<<24), start
	send := func(count int) {
		for range count {
			address++
			binary.BigEndian.PutUint32(frame[26:], address)
			meter.Observe(frame, len(frame), nil, at)
			sent++
		}
	}
	var counted uint64
	flush := func() Window {
		at = at.Add(Interval)
		windows := meter.Flush(at, nil)
		last := windows[len(windows)-1]
		if err := last.Validate(at); err != nil {
			t.Fatal("计量窗口无效", err)
		}
		totals, _ := last.Totals()
		counted += totals.Packets
		return last
	}
	for range maxSessions / perWindow {
		send(perWindow)
		flush()
	}
	if len(meter.sessions) != maxSessions {
		t.Fatal("会话没有全部跟踪", len(meter.sessions))
	}
	send(1000)
	full := flush()
	if len(meter.sessions) != maxSessions || !full.Limited || counted != sent {
		t.Fatal("会话表已满时丢失了流量", len(meter.sessions), full.Limited, counted, sent)
	}
	for _, row := range full.Rows {
		if row.Status == "other" {
			t.Fatal("未跟踪的流量被混入其他", row)
		}
	}
	at = at.Add(sessionRetention + 2*Interval)
	meter.Flush(at, nil)
	send(1)
	flush()
	if len(meter.sessions) != 1 {
		t.Fatal("已结束的会话没有释放", len(meter.sessions))
	}
}
