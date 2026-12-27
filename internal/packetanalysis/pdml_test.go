package packetanalysis

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func frame(ordinal int, timestamp, protocol string) string {
	return fmt.Sprintf(`<packet><proto name="geninfo">
<field name="num" show="%d"/><field name="len" show="90"/><field name="caplen" show="60"/>%s
</proto>%s</packet>`, ordinal, timestamp, protocol)
}

func TestReadPDMLPreservesRepeatedFieldsAndEngineHints(t *testing.T) {
	input := `<?xml version="1.0"?>
<?xml-stylesheet type="text/xsl" href="pdml2html.xsl"?>
<pdml creator="wireshark/4.6.9">` +
		frame(2, `<field name="timestamp" show="Nov 14, 2023 22:13:20.123456789 UTC" value="1700000000.123456789"/>`,
			`<proto name="ip" showname="外层 IP" pos="14" size="20"><field name="ip.addr" show="192.0.2.1"/><field name="ip.addr" show="192.0.2.2"/></proto><proto name="ip" showname="内层 IP"><field name="ip.addr" show="198.51.100.1"/></proto>`) +
		frame(5, "", "") + `</pdml>`
	var packets []Packet
	count, err := ReadPDML(strings.NewReader(input), int64(len(input)), func(packet Packet) error {
		packets = append(packets, packet)
		return nil
	})
	if err != nil || count != 2 || len(packets) != 2 {
		t.Fatal("没有顺序读取两条匹配帧", count, err)
	}
	first := packets[0]
	if first.Ordinal != 2 || first.OriginalLength != 90 || first.CapturedLength != 60 ||
		first.EngineCapturedAt == nil || !first.EngineCapturedAt.Equal(time.Unix(1700000000, 123456789)) {
		t.Fatalf("元数据未保留原序号和纳秒值：%+v", first)
	}
	if len(first.Layers) != 3 || first.Layers[1].Display != "外层 IP" || first.Layers[2].Display != "内层 IP" ||
		len(first.Layers[1].Subfields) != 2 || first.Layers[1].Subfields[1].Display != "192.0.2.2" {
		t.Fatal("同名字段或内外层顺序出现丢失", first.Layers)
	}
	if hint := first.Layers[1].Range; hint == nil || hint.Offset != "14" || hint.Length != "20" || hint.Status != "engine_hint" {
		t.Fatal("范围必须标记为解析器提示", hint)
	}
	if packets[1].Ordinal != 5 || packets[1].EngineCapturedAt != nil {
		t.Fatal("筛选后的原序号或未采集的时间被改写", packets[1])
	}
}

func TestReadPDMLRejectsIncompleteAndOversizedResults(t *testing.T) {
	valid := `<pdml>` + frame(1, "", "") + `</pdml>`
	noop := func(Packet) error { return nil }
	for name, input := range map[string]string{
		"截断":   strings.TrimSuffix(valid, `</pdml>`),
		"指令":   `<!DOCTYPE pdml>` + valid,
		"重复":   `<pdml>` + frame(1, "", "") + frame(1, "", "") + `</pdml>`,
		"无效长度": strings.Replace(valid, `name="caplen" show="60"`, `name="caplen" show="100"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadPDML(strings.NewReader(input), int64(len(input)), noop)
			if !errors.Is(err, ErrPDMLFormat) {
				t.Fatal("损坏结果未被明确拒绝", err)
			}
		})
	}
	if _, err := ReadPDML(strings.NewReader(valid), int64(len(valid)-1), noop); !errors.Is(err, ErrOutputLimit) {
		t.Fatal("输出字节预算失效", err)
	}
}

func TestReadPDMLLimitsOnePacketWithoutLosingTheRest(t *testing.T) {
	huge := `<proto name="tcp"><field name="tcp.payload" show="` + strings.Repeat("a", maxRawAttribute) + `&amp;` + strings.Repeat("b", 3<<20) + `" value="` + strings.Repeat("0", 2*maxRawAttribute) + `"/></proto>`
	for name, body := range map[string]string{
		"嵌套过深": strings.Repeat(`<field name="f">`, maxNodeDepth+1) + strings.Repeat(`</field>`, maxNodeDepth+1),
		"字段过多": strings.Repeat(`<field name="f"/>`, maxPacketNodes+1),
		"属性过长": huge,
	} {
		t.Run(name, func(t *testing.T) {
			input := `<pdml>` + frame(1, "", body) + frame(2, "", `<proto name="ip"/>`) + `</pdml>`
			var packets []Packet
			count, err := ReadPDML(strings.NewReader(input), int64(len(input)), func(packet Packet) error {
				packets = append(packets, packet)
				return nil
			})
			if err != nil || count != 2 {
				t.Fatal("单个报文超限中断了其余报文", count, err)
			}
			if packets[0].FieldsLimited != (name != "属性过长") || packets[1].FieldsLimited || packets[1].Layers[1].Name != "ip" {
				t.Fatal("字段截断没有标记到对应报文", packets[0].FieldsLimited, packets[1].FieldsLimited)
			}
			if field := packets[0].Layers[1]; name == "属性过长" && (!field.Subfields[0].DisplayLimited || field.Subfields[0].tcpPayload != nil) {
				t.Fatal("截短的载荷被当作完整内容")
			}
		})
	}
}

func TestReadPDMLBoundsDisplayAndReturnsConsumerErrors(t *testing.T) {
	long := strings.Repeat("长", maxAttribute)
	input := `<pdml>` + frame(1, `<field name="timestamp" value="-0.500000001"/>`,
		`<proto name="data"><field name="data.text" show="`+long+`"/></proto>`) + `</pdml>`
	stop := errors.New("取消写入制品")
	count, err := ReadPDML(strings.NewReader(input), int64(len(input)), func(packet Packet) error {
		field := packet.Layers[1].Subfields[0]
		if !field.DisplayLimited || len(field.Display) > maxAttribute || !utf8.ValidString(field.Display) {
			t.Fatal("长字段的显示边界不可靠", len(field.Display))
		}
		if packet.EngineCapturedAt == nil || packet.EngineCapturedAt.UnixNano() != -500000001 {
			t.Fatal("纪元前捕获时间计算错误", packet.EngineCapturedAt)
		}
		return stop
	})
	if count != 0 || !errors.Is(err, stop) {
		t.Fatal("消费者失败被伪装为已交付的结果", count, err)
	}
}

func TestReadPDMLUnwrapsFieldsAndFindsQuotedHeaders(t *testing.T) {
	quoted := `<proto name="ip"><field name="ip.src" show="192.0.2.1"/><field name="ip.dst" show="192.0.2.53"/></proto><proto name="udp"><field name="udp.srcport" show="5353"/><field name="udp.dstport" show="53"/></proto>`
	input := "<pdml>" + frame(1, "", `<proto name="frame"><field name="frame.protocols" show="eth:ethertype:ip:icmp:ip:udp:dns"/></proto><proto name="ip"><field name="ip.src" show="192.0.2.53"/><field name="ip.dst" show="192.0.2.1"/></proto><proto name="icmp">`+quoted+`</proto>`) +
		frame(2, "", `<proto name="ip"/><proto name="fake-field-wrapper"><field name="data" value="61"/></proto>`) +
		frame(3, "", `<proto name="tcp"/><proto name="fake-field-wrapper"><field name="tcp.segments"/></proto><proto name="http"/>`) + "</pdml>"
	var names []string
	var flows []ProtocolFlow
	if _, err := ReadPDML(strings.NewReader(input), 1<<20, func(packet Packet) error {
		names = append(names, strings.Join(protocolSequence(packet.Layers), " "))
		flows = append(flows, networkFlows(packet.Layers)...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, "|") != "eth ip icmp ip udp dns|ip data|tcp http" {
		t.Fatal("协议名包含内部占位或缺少嵌套协议", names)
	}
	if len(flows) != 2 || flows[1] != (ProtocolFlow{Layer: "quoted", Source: "192.0.2.1", Target: "192.0.2.53", Transport: "udp", SourcePort: 5353, TargetPort: 53, Tunnel: "icmp"}) {
		t.Fatal("没有识别差错报文引用的会话", flows)
	}
}
