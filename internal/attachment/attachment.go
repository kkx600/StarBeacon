// Package attachment 把用户上传的文件转换为可以交给模型的文本或图片。文件内容不可信，只读取不执行。
package attachment

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	utf16 "golang.org/x/text/encoding/unicode"
)

const (
	// MaxBytes 是单个上传文件的上限。
	MaxBytes int64 = 20 << 20
	// MaxText 是解析后保留的文本上限，实际发送量还受模型上下文限制。
	MaxText = 2 << 20
)

var (
	ErrUnsupported = errors.New("不支持这种文件，可以上传图片、文本、日志、代码、Word、Excel、PPT 和 PCAP")
	ErrPDF         = errors.New("PDF 需要在页面上传，由浏览器提取文字")
	ErrBroken      = errors.New("文件已损坏或内容无法读取")
	ErrEmpty       = errors.New("文件中没有可以读取的文字")
	ErrImageSize   = errors.New("图片尺寸过大，请缩小到四千像素以内")
)

type File struct {
	Kind      string // image 或 text
	MediaType string
	Text      string
	Image     []byte
	Truncated bool
}

// Read 按内容判断类型，扩展名只用于给出更准确的提示。
func Read(ctx context.Context, name string, data []byte) (File, error) {
	if len(data) == 0 {
		return File{}, ErrEmpty
	}
	extension := strings.ToLower(filepath.Ext(name))
	switch {
	case isImage(data):
		return readImage(data)
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return File{}, ErrPDF
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return readOffice(ctx, data)
	case isCapture(data):
		return readCapture(ctx, data)
	case bytes.HasPrefix(data, []byte{0xd0, 0xcf, 0x11, 0xe0}):
		return File{}, errors.New("不支持旧版 Office 格式，请另存为 docx、xlsx 或 pptx")
	}
	text, ok := decode(data)
	if !ok {
		return File{}, ErrUnsupported
	}
	media := "text/plain"
	switch extension {
	case ".csv":
		media = "text/csv"
	case ".json", ".jsonl", ".ndjson":
		media = "application/json"
	case ".md", ".markdown":
		media = "text/markdown"
	case ".html", ".htm":
		media = "text/html"
	case ".xml":
		media = "application/xml"
	}
	return textFile(media, text)
}

func textFile(media, text string) (File, error) {
	text = Clean(text)
	if strings.TrimSpace(text) == "" {
		return File{}, ErrEmpty
	}
	out := File{Kind: "text", MediaType: media, Text: text}
	if len(text) > MaxText {
		end := MaxText
		for !utf8.RuneStart(text[end]) {
			end--
		}
		out.Text, out.Truncated = text[:end], true
	}
	return out, nil
}

// Clean 统一换行并去掉终端控制字符，避免日志中的颜色代码和空字节进入模型与页面。
func Clean(text string) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' || r == '\ufeff' {
			return -1
		}
		return r
	}, text)
}

// decode 识别 UTF-8、带标记的 UTF-16 和 GB18030。国内设备导出的日志常用后者。
func decode(data []byte) (string, bool) {
	if bytes.HasPrefix(data, []byte{0xff, 0xfe}) || bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		out, err := utf16.UTF16(utf16.LittleEndian, utf16.ExpectBOM).NewDecoder().Bytes(data)
		return string(out), err == nil && !bytes.ContainsRune(out, utf8.RuneError) && plausible(string(out))
	}
	if utf8.Valid(data) {
		return string(data), plausible(string(data))
	}
	out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(data)
	if err != nil || bytes.ContainsRune(out, utf8.RuneError) {
		return "", false
	}
	return string(out), plausible(string(out))
}

// plausible 排除碰巧能解码的二进制内容。
func plausible(text string) bool {
	total, control := 0, 0
	for _, r := range text {
		total++
		if r == 0 {
			return false
		}
		if unicode.IsControl(r) && !strings.ContainsRune("\n\r\t\x1b\f\b", r) {
			control++
		}
		if total >= 65536 {
			break
		}
	}
	return total > 0 && control*50 <= total
}
