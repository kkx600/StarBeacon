package packetanalysis

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// 以下参照实现使用标准库 XML 解码器，只用于核对专用解析器的结果和拒绝条件。

type outputBudget struct {
	source         io.Reader
	total, packet  int64
	exceeded       bool
	quoted, entity bool
	length         int
}

func (b *outputBudget) Read(p []byte) (int, error) {
	for {
		if b.total <= 0 || b.packet <= 0 {
			b.exceeded = true
			return 0, ErrOutputLimit
		}
		n, err := b.source.Read(p[:min(int64(len(p)), b.total)])
		b.total -= int64(n)
		kept := b.trim(p[:n])
		b.packet -= int64(kept)
		if kept > 0 || err != nil || len(p) == 0 {
			return kept, err
		}
	}
}

// trim 原地去掉属性超出长度的部分，不从转义序列中间截断。
func (b *outputBudget) trim(data []byte) (kept int) {
	for _, c := range data {
		switch {
		case c == '"':
			b.quoted, b.entity, b.length = !b.quoted, false, 0
		case b.quoted:
			if b.length++; b.length > maxRawAttribute+1 && !b.entity {
				continue
			}
			b.entity = c == '&' || b.entity && c != ';'
		}
		data[kept] = c
		kept++
	}
	return kept
}

func referencePDML(source io.Reader, maxBytes int64, emit func(Packet) error) (int, error) {
	bounded := &outputBudget{source: source, total: maxBytes + 1, packet: MaxPacketPDMLBytes}
	count, err := referencePackets(xml.NewDecoder(bounded), bounded, emit)
	if bounded.exceeded {
		return count, ErrOutputLimit
	}
	return count, err
}

func referencePackets(decoder *xml.Decoder, budget *outputBudget, emit func(Packet) error) (int, error) {
	var opened, closed bool
	var count int
	var last uint32
	for {
		token, err := decoder.Token()
		if err != nil {
			if errors.Is(err, io.EOF) && closed {
				return count, nil
			}
			return count, ErrPDMLFormat
		}
		switch t := token.(type) {
		case xml.ProcInst:
			if opened || (t.Target != "xml" && t.Target != "xml-stylesheet") {
				return count, ErrPDMLFormat
			}
		case xml.StartElement:
			if !opened && t.Name == (xml.Name{Local: "pdml"}) {
				opened = true
				continue
			}
			if !opened || closed || t.Name != (xml.Name{Local: "packet"}) {
				return count, ErrPDMLFormat
			}
			if count == MaxPacketRows {
				return count, ErrOutputLimit
			}
			fields := nodeBudget{left: maxPacketNodes}
			layers, err := referenceNodes(decoder, t.Name, 0, &fields)
			if err != nil {
				return count, err
			}
			packet, err := packetMetadata(layers)
			if err != nil || packet.Ordinal <= last {
				return count, ErrPDMLFormat
			}
			packet.FieldsLimited = fields.limited
			budget.packet = MaxPacketPDMLBytes
			if err := emit(packet); err != nil {
				return count, err
			}
			count++
			last = packet.Ordinal
		case xml.EndElement:
			if !opened || closed || t.Name != (xml.Name{Local: "pdml"}) {
				return count, ErrPDMLFormat
			}
			closed = true
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return count, ErrPDMLFormat
			}
		case xml.Comment:
		default:
			return count, ErrPDMLFormat
		}
	}
}

func referenceNodes(decoder *xml.Decoder, parent xml.Name, depth int, budget *nodeBudget) ([]ProtocolNode, error) {
	var nodes []ProtocolNode
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, ErrPDMLFormat
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Space != "" || (t.Name.Local != "proto" && t.Name.Local != "field") {
				return nil, ErrPDMLFormat
			}
			if budget.left == 0 || depth >= maxNodeDepth {
				budget.limited = true
				if decoder.Skip() != nil {
					return nil, ErrPDMLFormat
				}
				continue
			}
			budget.left--
			node, err := referenceNode(t)
			if err != nil {
				return nil, err
			}
			node.Subfields, err = referenceNodes(decoder, t.Name, depth+1, budget)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, node)
		case xml.EndElement:
			if t.Name != parent {
				return nil, ErrPDMLFormat
			}
			return nodes, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, ErrPDMLFormat
			}
		default:
			return nil, ErrPDMLFormat
		}
	}
}

func referenceNode(element xml.StartElement) (ProtocolNode, error) {
	node := ProtocolNode{isProtocol: element.Name.Local == "proto"}
	var offset, length, displayName, value string
	for _, attr := range element.Attr {
		if attr.Name.Space != "" {
			return ProtocolNode{}, ErrPDMLFormat
		}
		switch attr.Name.Local {
		case "name":
			if len(attr.Value) > 256 {
				return ProtocolNode{}, ErrOutputLimit
			}
			node.Name = attr.Value
		case "show":
			node.Display = attr.Value
		case "showname":
			displayName = attr.Value
		case "pos":
			offset = attr.Value
		case "size":
			length = attr.Value
		case "value":
			value = attr.Value
		}
	}
	if node.Name == "timestamp" && len(value) <= 32 {
		node.epoch = value
	}
	if len(value) <= 32 {
		node.wireValue = value
	}
	if node.Name == "tcp.payload" && len(value) <= maxRawAttribute {
		if payload, err := hex.DecodeString(value); err == nil {
			node.tcpPayload = payload
		}
	}
	if node.Display == "" {
		node.Display = displayName
	}
	if len(node.Display) > maxAttribute {
		node.Display = strings.ToValidUTF8(node.Display[:maxAttribute], "")
		node.DisplayLimited = true
	}
	start, startErr := strconv.ParseUint(offset, 10, 32)
	size, sizeErr := strconv.ParseUint(length, 10, 32)
	if startErr == nil && sizeErr == nil && size > 0 {
		node.Range = &EngineRange{Offset: strconv.FormatUint(start, 10), Length: strconv.FormatUint(size, 10), Status: "engine_hint"}
	}
	return node, nil
}

func randomPDML(random *rand.Rand) string {
	texts := []string{"192.0.2.1", "a&amp;b &lt;tag&gt; &quot;引用&quot; &apos;x&apos;", "中文字段 é 😀", "", "行一&#10;行二&#x9;制表", strings.Repeat("ab", 40), strings.Repeat("长", 5000), "1700000000.123456789", "0a0b0c"}
	names := []string{"ip", "ip.addr", "tcp", "tcp.payload", "timestamp", "http.request.uri", "_ws.expert", "data-text.lines"}
	attribute := func(name string) string { return " " + name + `="` + texts[random.IntN(len(texts))] + `"` }
	var fields func(int) string
	fields = func(depth int) string {
		var out strings.Builder
		for range random.IntN(4) {
			element := []string{"field", "proto"}[random.IntN(2)]
			fmt.Fprintf(&out, "<%s name=%q", element, names[random.IntN(len(names))])
			for _, name := range []string{"show", "showname", "value", "unmaskedvalue"} {
				if random.IntN(2) == 0 {
					out.WriteString(attribute(name))
				}
			}
			if random.IntN(2) == 0 {
				fmt.Fprintf(&out, ` pos="%d" size="%d"`, random.IntN(200), random.IntN(50))
			}
			if depth > 5 || random.IntN(3) == 0 {
				out.WriteString("/>\n")
			} else {
				out.WriteString(">\n" + fields(depth+1) + "</" + element + ">\n")
			}
		}
		return out.String()
	}
	var out strings.Builder
	out.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<?xml-stylesheet type=\"text/xsl\" href=\"pdml2html.xsl\"?>\n<!-- 由解析器生成 -->\n<pdml version=\"0\" creator=\"wireshark/4.6.9\">\n")
	for i := range 1 + random.IntN(4) {
		out.WriteString(frame(i+1, "", fields(0)))
	}
	return out.String() + "</pdml>\n"
}

func TestPDMLReaderMatchesStandardDecoder(t *testing.T) {
	for seed := range uint64(6) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			t.Parallel()
			comparePDMLReaders(t, rand.New(rand.NewPCG(seed, 2)), 500)
		})
	}
}

func comparePDMLReaders(t *testing.T, random *rand.Rand, samples int) {
	t.Helper()
	read := func(parse func(io.Reader, int64, func(Packet) error) (int, error), input string) ([]Packet, error) {
		var packets []Packet
		_, err := parse(strings.NewReader(input), int64(len(input)), func(packet Packet) error {
			packets = append(packets, packet)
			return nil
		})
		return packets, err
	}
	accepted, rejected := 0, 0
	for range samples {
		input := randomPDML(random)
		damaged := random.IntN(3) != 0
		if damaged {
			// 随机改动、删除或重复一段内容。标准库会放过属性间缺空格等不规范写法，专用解析器可以更严格，但不能更宽松。
			start := strings.Index(input, "<pdml")
			at, size := start+random.IntN(len(input)-start), 1+random.IntN(12)
			end := min(len(input), at+size)
			switch random.IntN(3) {
			case 0:
				input = input[:at] + input[end:]
			case 1:
				input = input[:end] + input[at:]
			default:
				damage := "<>&\"/= ;x\x00\xff"
				i := random.IntN(len(damage))
				input = input[:at] + damage[i:i+1] + input[at+1:]
			}
		}
		want, wantErr := read(referencePDML, input)
		got, gotErr := read(ReadPDML, input)
		stricter := damaged && wantErr == nil && gotErr != nil
		if !stricter && ((wantErr == nil) != (gotErr == nil) || !reflect.DeepEqual(want, got)) {
			t.Fatalf("与标准解码器结果不同：%v / %v\n%s", wantErr, gotErr, input)
		}
		if gotErr == nil {
			accepted++
		} else {
			rejected++
		}
	}
	if accepted < samples/6 || rejected < samples/6 {
		t.Fatal("样本没有同时覆盖接受与拒绝", accepted, rejected)
	}
}

func BenchmarkReadPDML(b *testing.B) {
	field := `<field name="http.request.line" showname="Accept: text/html,application/xhtml+xml\r\n" size="47" pos="120" show="Accept: text/html,application/xhtml+xml" value="4163636570743a20746578742f68746d6c2c6170706c69636174696f6e2f7868746d6c2b786d6c0d0a"/>` + "\n"
	var input strings.Builder
	input.WriteString("<pdml>")
	const packets = 300
	for i := range packets {
		input.WriteString(frame(i+1, "", `<proto name="http" showname="Hypertext Transfer Protocol" size="500" pos="54">`+strings.Repeat(field, 100)+"</proto>"))
	}
	input.WriteString("</pdml>")
	for name, parse := range map[string]func(io.Reader, int64, func(Packet) error) (int, error){"reader": ReadPDML, "standard": referencePDML} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(input.Len()))
			for b.Loop() {
				if count, err := parse(strings.NewReader(input.String()), int64(input.Len()), func(Packet) error { return nil }); err != nil || count != packets {
					b.Fatal(count, err)
				}
			}
			b.ReportMetric(float64(packets*b.N)/b.Elapsed().Seconds(), "packets/s")
		})
	}
}
