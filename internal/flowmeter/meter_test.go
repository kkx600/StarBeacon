package flowmeter

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func fixtureFrame(backwards bool, length uint16) []byte {
	const ethernet, ip = 14, 20
	frame := make([]byte, ethernet+ip+20)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	frame[ethernet], frame[ethernet+9] = 0x45, 6
	binary.BigEndian.PutUint16(frame[ethernet+2:ethernet+4], length)
	a, b, src, dst := []byte{192, 0, 2, 17}, []byte{198, 51, 100, 49}, uint16(22001), uint16(443)
	if backwards {
		a, b, src, dst = b, a, dst, src
	}
	copy(frame[ethernet+12:], a)
	copy(frame[ethernet+16:], b)
	binary.BigEndian.PutUint16(frame[ethernet+ip:], src)
	binary.BigEndian.PutUint16(frame[ethernet+ip+2:], dst)
	return frame
}

func TestWindowRevisionPreservesBidirectionalWireIPBytes(t *testing.T) {
	start := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	meter := New("eth0.10", "meter_test")
	baseline, drops, tag := uint64(100), uint64(102), uint16(10)
	meter.Coverage(start, &baseline)
	meter.Observe(fixtureFrame(false, 40), 54, &tag, start.Add(time.Second))
	meter.Observe(fixtureFrame(true, 140), 154, &tag, start.Add(2*time.Second))
	meter.Observe(fixtureFrame(true, 999), 154, &tag, start.Add(3*time.Second))
	windows := meter.Flush(start.Add(Interval), &drops)
	if len(windows) != 1 || len(windows[0].Rows) != 1 {
		t.Fatalf("需合并同一会话的双向计量，得到 %+v", windows)
	}
	original := windows[0]
	want := Bucket{AToB: 40, BToA: 140, Packets: 2, Active: 1, New: 1}
	total, ok := original.Totals()
	if !ok || total != want || original.Rows[0].Status != "unknown" || original.Drops == nil || *original.Drops != 2 {
		t.Fatalf("冻结原始窗口计数错误，得到 %+v", original)
	}
	meter.Observe(fixtureFrame(false, 40), 54, &tag, start.Add(3*time.Second))
	flow, _ := OrderedFlow(netip.MustParseAddrPort("192.0.2.17:22001"), netip.MustParseAddrPort("198.51.100.49:443"), 6, "10")
	product := Label{Product: "example", ProductName: "示例业务", Category: "service", Status: "candidate"}
	if meter.Classify(flow, start.Add(time.Minute), product) || !meter.Classify(flow, start.Add(time.Second), product) {
		t.Fatal("分类应关联同一时间范围内的同一会话")
	}
	revised := meter.Flush(start.Add(Interval), &drops)
	if len(revised) != 1 || revised[0].Key("reg") != original.Key("reg") || revised[0].Revision != 2 || revised[0].Rows[0].Label != product {
		t.Fatalf("迟到分类没有替换原窗口，得到 %+v", revised)
	}
	if total, _ := revised[0].Totals(); total != want {
		t.Fatalf("分类修订改变了计量总数，得到 %+v", total)
	}
	raw, err := json.Marshal(revised[0])
	if err != nil {
		t.Fatal(err)
	}
	if result, err := Read(raw, start.Add(Interval)); err != nil || result.Revision != 2 || result.Drops == nil || *result.Drops != 2 {
		t.Fatalf("持久窗口转码失败 %+v %v", result, err)
	}
	product.Product = "other_service"
	if !meter.Classify(flow, start.Add(2*time.Second), product) {
		t.Fatal("遗漏同一会话的后到冲突")
	}
	revised = meter.Flush(start.Add(2*Interval), &drops)
	if len(revised) != 2 || revised[0].Rows[0].Status != "mixed" || len(revised[1].Rows) != 0 || revised[1].Limited {
		t.Fatalf("应保留归因冲突和完整空窗，得到 %+v", revised)
	}
}

func TestApplicationEvidenceMatchesTheObservedTupleAndVLAN(t *testing.T) {
	raw := []byte(`{"in_iface":"Ethernet.10","src_ip":"198.51.100.49","dest_ip":"192.0.2.17","src_port":443,"dest_port":22001,"proto":"TCP","vlan":[10,100],"timestamp":"2026-11-27T10:00:01.123456+00:00"}`)
	attribute := []byte(`{"product_id":"example","product_name":"示例业务","category_id":"service","result":{"status":"candidate","protocol":"tls"}}`)
	evidence, ok := ReadEvidence(raw, attribute)
	if !ok || evidence.Interface != "Ethernet.10" || evidence.Flow.VLAN != "10,100" || evidence.Flow.A.String() != "192.0.2.17:22001" || evidence.Label.ProductName != "示例业务" {
		t.Fatalf("协议证据关联字段与原始记录不一致 %+v", evidence)
	}
	dns := []byte(`{"product_id":"example","category_id":"service","result":{"status":"candidate","protocol":"dns"}}`)
	if _, ok := ReadEvidence(raw, dns); ok {
		t.Fatal("DNS 观测不得归因到目标产品会话")
	}
}
