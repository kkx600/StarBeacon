package flowmeter

import (
	"net/netip"
	"testing"
	"time"
)

func TestWindowKeepsProductTotalsWhenAddressPairsExceedRows(t *testing.T) {
	window := &tally{start: time.Unix(1790000000/5*5, 0).UTC(), rows: map[flowSample]sampleCount{}}
	labels := []Label{{Status: "unknown"}, {Status: "candidate", Product: "drive", ProductName: "云盘", Category: "storage"}}
	want := map[Label]uint64{}
	for i := range 3 * MaxRows {
		label := labels[i%len(labels)]
		address := netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i % 250)})
		flow := Flow{A: netip.AddrPortFrom(address, 1000), B: netip.MustParseAddrPort("192.0.2.1:443")}
		window.rows[flowSample{flow: flow}] = sampleCount{Label: label, Count: Bucket{AToB: uint64(100 + i), Packets: 1, Active: 1}}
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
