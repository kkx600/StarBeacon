package attachment

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/text/encoding/simplifiedchinese"
	utf16 "golang.org/x/text/encoding/unicode"
)

func archiveOf(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := zip.NewWriter(&out)
	for name, body := range parts {
		file, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestTextEncodingsAndBinaryRejection(t *testing.T) {
	const line = "拒绝访问 192.0.2.1\r\n\x1b[31m告警"
	gbk, err := simplifiedchinese.GB18030.NewEncoder().String(line)
	if err != nil {
		t.Fatal(err)
	}
	wide, err := utf16.UTF16(utf16.LittleEndian, utf16.UseBOM).NewEncoder().String(line)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"a.log": line, "b.txt": gbk, "c.txt": wide, "d.txt": "\ufeff" + line} {
		file, err := Read(t.Context(), name, []byte(data))
		if err != nil || file.Kind != "text" || file.Text != "拒绝访问 192.0.2.1\n[31m告警" {
			t.Fatalf("文本解码错误 %s：%q %v", name, file.Text, err)
		}
	}
	for name, want := range map[string]string{"a.csv": "text/csv", "a.json": "application/json", "a.md": "text/markdown", "a.html": "text/html", "a.xml": "application/xml", "a.conf": "text/plain"} {
		if file, err := Read(t.Context(), name, []byte("内容")); err != nil || file.MediaType != want {
			t.Fatal("文件类型错误", name, file.MediaType, err)
		}
	}
	for data, want := range map[string]error{"": ErrEmpty, " \n\t": ErrEmpty, "%PDF-1.7": ErrPDF, "MZ\x00\x00\x03\x00": ErrUnsupported, "\x01\x02\x03\x04\x05\x06": ErrUnsupported, "\xff\xfe\x00": ErrUnsupported} {
		if _, err := Read(t.Context(), "x", []byte(data)); !errors.Is(err, want) {
			t.Fatalf("内容 %q 的提示错误：%v", data, err)
		}
	}
	if _, err := Read(t.Context(), "old.doc", []byte{0xd0, 0xcf, 0x11, 0xe0, 1}); err == nil || !strings.Contains(err.Error(), "docx") {
		t.Fatal("旧版 Office 没有给出处理办法", err)
	}
	file, err := Read(t.Context(), "big.log", []byte(strings.Repeat("字", MaxText)))
	if err != nil || !file.Truncated || len(file.Text) > MaxText || !strings.HasSuffix(file.Text, "字") {
		t.Fatal("过长文本没有按字符截断", len(file.Text), err)
	}
}

func TestImagesAreReencodedWithoutMetadata(t *testing.T) {
	picture := image.NewRGBA(image.Rect(0, 0, 32, 32))
	picture.Set(1, 1, color.RGBA{R: 255, A: 128})
	var asPNG, asJPEG, asGIF bytes.Buffer
	if png.Encode(&asPNG, picture) != nil || jpeg.Encode(&asJPEG, picture, nil) != nil || gif.Encode(&asGIF, picture, nil) != nil {
		t.Fatal("图片夹具生成失败")
	}
	hidden := append(asJPEG.Bytes(), []byte("GPS-owned-location")...)
	for media, data := range map[string][]byte{"image/png": asPNG.Bytes(), "image/jpeg": hidden} {
		file, err := Read(t.Context(), "图片", data)
		if err != nil || file.Kind != "image" || file.MediaType != media || bytes.Contains(file.Image, []byte("GPS-owned")) {
			t.Fatal("图片处理错误", media, file.MediaType, err)
		}
	}
	if file, err := Read(t.Context(), "a.gif", asGIF.Bytes()); err != nil || file.MediaType != "image/png" {
		t.Fatal("GIF 没有转成静态图", err)
	}
	noise := image.NewRGBA(image.Rect(0, 0, 1400, 1400))
	seed := uint32(1)
	for i := range noise.Pix {
		seed = seed*1664525 + 1013904223
		noise.Pix[i] = byte(seed >> 24)
	}
	asPNG.Reset()
	if err := png.Encode(&asPNG, noise); err != nil {
		t.Fatal(err)
	}
	if file, err := Read(t.Context(), "大图", asPNG.Bytes()); err != nil || file.MediaType != "image/jpeg" || len(file.Image) >= asPNG.Len() {
		t.Fatal("过大的 PNG 没有压缩", err)
	}
	asPNG.Reset()
	if err := png.Encode(&asPNG, image.NewGray(image.Rect(0, 0, 5000, 10))); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(t.Context(), "长图", asPNG.Bytes()); !errors.Is(err, ErrImageSize) {
		t.Fatal("超大尺寸没有拒绝", err)
	}
	if _, err := Read(t.Context(), "坏图", []byte("\x89PNG\r\n\x1a\nbroken")); !errors.Is(err, ErrBroken) {
		t.Fatal("损坏图片没有拒绝", err)
	}
}

func TestOfficeDocuments(t *testing.T) {
	word := archiveOf(t, map[string]string{"word/document.xml": `<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>第一段</w:t><w:tab/><w:t>续</w:t><w:br/></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:t>单元格</w:t></w:p></w:tc></w:tr></w:tbl><w:instrText>隐藏域</w:instrText></w:body></w:document>`})
	file, err := Read(t.Context(), "a.docx", word)
	if err != nil || !strings.Contains(file.Text, "第一段\t续\n") || !strings.Contains(file.Text, "单元格") || strings.Contains(file.Text, "隐藏域") {
		t.Fatalf("Word 解析错误：%q %v", file.Text, err)
	}
	sheet := map[string]string{
		"xl/workbook.xml":            `<workbook xmlns:r="r"><sheets><sheet name="资产" r:id="rId2"/><sheet name="说明" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>`,
		"xl/sharedStrings.xml":       `<sst><si><t>地址</t></si><si><r><t>数据</t></r><r><t>库</t></r></si></sst>`,
		"xl/worksheets/sheet1.xml":   `<worksheet><sheetData><row><c r="A1" t="inlineStr"><is><t>备注</t></is></c></row></sheetData></worksheet>`,
		"xl/worksheets/sheet2.xml":   `<worksheet><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row><row><c r="A2"><v>443</v></c></row></sheetData></worksheet>`,
	}
	file, err = Read(t.Context(), "a.xlsx", archiveOf(t, sheet))
	if err != nil || file.Text != "## 工作表 资产\n地址\t\t数据库\n443\n## 工作表 说明\n备注\n" {
		t.Fatalf("Excel 解析错误：%q %v", file.Text, err)
	}
	sheet["xl/worksheets/sheet2.xml"] = `<worksheet><row><c t="s"><v>9</v></c></row></worksheet>`
	if _, err = Read(t.Context(), "a.xlsx", archiveOf(t, sheet)); !errors.Is(err, ErrBroken) {
		t.Fatal("越界的共享文本被接受", err)
	}
	slides := map[string]string{"ppt/presentation.xml": "<p/>"}
	for _, name := range []string{"10", "2", "1"} {
		slides["ppt/slides/slide"+name+".xml"] = `<p:sld xmlns:p="p" xmlns:a="a"><a:p><a:t>页` + name + `</a:t></a:p></p:sld>`
	}
	file, err = Read(t.Context(), "a.pptx", archiveOf(t, slides))
	if err != nil || strings.Index(file.Text, "页2") > strings.Index(file.Text, "页10") {
		t.Fatalf("PPT 页序错误：%q %v", file.Text, err)
	}
	for name, data := range map[string][]byte{"普通压缩包": archiveOf(t, map[string]string{"a.txt": "x"}), "损坏的正文": archiveOf(t, map[string]string{"word/document.xml": "<w:p><w:t>"}), "截断的压缩包": word[:len(word)/2]} {
		if _, err := Read(t.Context(), "a.docx", data); err == nil {
			t.Fatal("无效文档被接受", name)
		}
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := Read(cancelled, "a.docx", word); !errors.Is(err, context.Canceled) {
		t.Fatal("取消后仍继续解析", err)
	}
	if column("AB12") != 27 || column("") != -1 {
		t.Fatal("列号换算错误")
	}
}

// 很小的表格可以让大量单元格引用同一段长文字，展开后的内容必须受限。
func TestSpreadsheetRepeatedTextStaysBounded(t *testing.T) {
	parts := map[string]string{
		"xl/workbook.xml":            `<workbook xmlns:r="r"><sheets><sheet name="表" r:id="a"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="a" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/sharedStrings.xml":       `<sst><si><t>` + strings.Repeat("x", 90<<10) + `</t></si><si><t>` + strings.Repeat("y", maximumCell+1) + `</t></si></sst>`,
		"xl/worksheets/sheet1.xml":   `<worksheet><sheetData><row>` + strings.Repeat(`<c t="s"><v>0</v></c>`, 20000) + `</row><row><c t="s"><v>1</v></c></row></sheetData></worksheet>`,
	}
	data := archiveOf(t, parts)
	if len(data) > 64<<10 {
		t.Fatal("样本本身应当很小", len(data))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	file, err := Read(t.Context(), "a.xlsx", data)
	runtime.ReadMemStats(&after)
	if err != nil || !file.Truncated || len(file.Text) != MaxText {
		t.Fatal("重复引用的长文字没有按上限截断", len(file.Text), file.Truncated, err)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 128<<20 {
		t.Fatal("展开重复文字占用了过多内存", used>>20)
	}
}

func TestCaptureSummaryShowsBothDirections(t *testing.T) {
	var out bytes.Buffer
	writer := pcapgo.NewWriter(&out)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	send := func(reverse, udp bool, payload string) {
		from, to, source, destination := net.IP{192, 0, 2, 1}, net.IP{198, 51, 100, 2}, 40000, 8080
		if reverse {
			from, to, source, destination = to, from, destination, source
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: from, DstIP: to}
		var transport gopacket.SerializableLayer = &layers.TCP{SrcPort: layers.TCPPort(source), DstPort: layers.TCPPort(destination), PSH: true, ACK: true, Window: 100}
		if udp {
			ip.Protocol = layers.IPProtocolUDP
			transport = &layers.UDP{SrcPort: layers.UDPPort(source), DstPort: layers.UDPPort(destination)}
		}
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, &layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeIPv4}, ip, transport, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		raw := buffer.Bytes()
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(raw), Length: len(raw)}, raw); err != nil {
			t.Fatal(err)
		}
	}
	send(false, false, "GET /admin HTTP/1.1\r\n\r\n")
	send(true, false, "HTTP/1.1 403 Forbidden\r\n\r\n")
	send(false, true, "\x00\x01\x02\xff\xfe")
	file, err := Read(t.Context(), "a.pcap", out.Bytes())
	if err != nil || !strings.Contains(file.Text, "3 个报文，2 个会话") || !strings.Contains(file.Text, "192.0.2.1:40000 → 198.51.100.2:8080") ||
		!strings.Contains(file.Text, "客户端发送：\nGET /admin") || !strings.Contains(file.Text, "服务端返回：\nHTTP/1.1 403") || !strings.Contains(file.Text, "（二进制）00 01 02 ff fe") {
		t.Fatalf("流量摘要错误：%s %v", file.Text, err)
	}
	if _, err := Read(t.Context(), "bad.pcap", append([]byte{0xd4, 0xc3, 0xb2, 0xa1}, make([]byte, 40)...)); err == nil {
		t.Fatal("损坏的流量文件被接受")
	}
}
