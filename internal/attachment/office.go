package attachment

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
)

// 压缩包展开后的读取上限，防止很小的文件展开成巨量内容。
const maximumExpanded = 64 << 20

// 单元格文字上限，与 Excel 自身的 32,767 字相当。共享文字可被任意多个单元格引用，不限制时小文件也能展开成巨量内容。
const maximumCell = 96 << 10

type archive struct {
	ctx       context.Context
	files     map[string]*zip.File
	remaining int64
}

func readOffice(ctx context.Context, data []byte) (File, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) > 10000 {
		return File{}, ErrBroken
	}
	pack := archive{ctx: ctx, files: map[string]*zip.File{}, remaining: maximumExpanded}
	for _, file := range reader.File {
		pack.files[file.Name] = file
	}
	var out strings.Builder
	media := "application/vnd.openxmlformats-officedocument."
	switch {
	case pack.files["word/document.xml"] != nil:
		media += "wordprocessingml.document"
		err = pack.paragraphs("word/document.xml", &out)
	case pack.files["xl/workbook.xml"] != nil:
		media += "spreadsheetml.sheet"
		err = pack.sheets(&out)
	case pack.files["ppt/presentation.xml"] != nil:
		media += "presentationml.presentation"
		for i, name := range pack.numbered("ppt/slides/slide") {
			out.WriteString("## 第 " + strconv.Itoa(i+1) + " 页\n")
			if err = pack.paragraphs(name, &out); err != nil {
				break
			}
		}
	default:
		return File{}, errors.New("不支持压缩包，请解压后上传其中的文件")
	}
	if err != nil {
		return File{}, err
	}
	return textFile(media, out.String())
}

// numbered 按编号顺序返回同一前缀的部件，压缩包内的顺序不可靠。
func (a *archive) numbered(prefix string) []string {
	index := func(name string) int {
		value, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".xml"))
		if err != nil {
			return -1
		}
		return value
	}
	var out []string
	for name := range a.files {
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".xml") && index(name) > 0 {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, func(x, y string) int { return index(x) - index(y) })
	return out
}

// walk 逐个读取标记，总量受限，不构建文档树。
func (a *archive) walk(name string, visit func(xml.Token) error) error {
	file := a.files[name]
	if file == nil {
		return ErrBroken
	}
	body, err := file.Open()
	if err != nil {
		return ErrBroken
	}
	defer body.Close()
	limited := &io.LimitedReader{R: body, N: a.remaining}
	decoder := xml.NewDecoder(limited)
	for {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		token, err := decoder.Token()
		if err == io.EOF && limited.N > 0 {
			a.remaining = limited.N
			return nil
		}
		if err != nil {
			return ErrBroken
		}
		if err := visit(token); err != nil {
			return err
		}
	}
}

func (a *archive) paragraphs(name string, out *strings.Builder) error {
	text := false
	return a.walk(name, func(token xml.Token) error {
		switch node := token.(type) {
		case xml.StartElement:
			switch node.Name.Local {
			case "t":
				text = true
			case "tab":
				out.WriteByte('\t')
			case "br":
				out.WriteByte('\n')
			}
		case xml.EndElement:
			switch node.Name.Local {
			case "t":
				text = false
			case "tc":
				out.WriteByte('\t')
			case "p", "tr":
				out.WriteByte('\n')
			}
		case xml.CharData:
			if text && out.Len() <= MaxText {
				out.Write(node)
			}
		}
		return nil
	})
}

func (a *archive) shared() ([]string, error) {
	const name = "xl/sharedStrings.xml"
	if a.files[name] == nil {
		return nil, nil
	}
	var out []string
	var item strings.Builder
	text := false
	err := a.walk(name, func(token xml.Token) error {
		switch node := token.(type) {
		case xml.StartElement:
			text = node.Name.Local == "t"
			if node.Name.Local == "si" {
				item.Reset()
			}
		case xml.EndElement:
			text = false
			if node.Name.Local == "si" {
				out = append(out, item.String())
			}
		case xml.CharData:
			if text && item.Len()+len(node) <= maximumCell {
				item.Write(node)
			}
		}
		return nil
	})
	return out, err
}

func (a *archive) sheets(out *strings.Builder) error {
	texts, err := a.shared()
	if err != nil {
		return err
	}
	// 工作表文件的编号与显示顺序无关，名称须经关系表对应。
	targets := map[string]string{}
	if err := a.walk("xl/_rels/workbook.xml.rels", func(token xml.Token) error {
		if node, ok := token.(xml.StartElement); ok && node.Name.Local == "Relationship" {
			targets[attribute(node, "Id")] = path.Join("xl", attribute(node, "Target"))
		}
		return nil
	}); err != nil {
		return err
	}
	type sheet struct{ title, file string }
	var sheets []sheet
	if err := a.walk("xl/workbook.xml", func(token xml.Token) error {
		if node, ok := token.(xml.StartElement); ok && node.Name.Local == "sheet" {
			sheets = append(sheets, sheet{attribute(node, "name"), targets[attribute(node, "id")]})
		}
		return nil
	}); err != nil {
		return err
	}
	for _, item := range sheets {
		if !strings.HasPrefix(item.file, "xl/worksheets/") {
			continue
		}
		out.WriteString("## 工作表 " + item.title + "\n")
		if err := a.sheet(item.file, texts, out); err != nil {
			return err
		}
	}
	return nil
}

func attribute(node xml.StartElement, name string) string {
	for _, item := range node.Attr {
		if item.Name.Local == name {
			return item.Value
		}
	}
	return ""
}

// column 把单元格位置的列号还原为从零开始的序号，空单元格在文件中不出现。
func column(reference string) int {
	value := 0
	for _, r := range reference {
		if r < 'A' || r > 'Z' {
			break
		}
		value = value*26 + int(r-'A') + 1
	}
	return value - 1
}

func (a *archive) sheet(name string, texts []string, out *strings.Builder) error {
	var row []string
	var cell strings.Builder
	kind, position, value, size := "", 0, false, 0
	return a.walk(name, func(token xml.Token) error {
		switch node := token.(type) {
		case xml.StartElement:
			switch node.Name.Local {
			case "row":
				row, size = row[:0], 0
			case "c":
				position = len(row)
				cell.Reset()
				kind = attribute(node, "t")
				if at := column(attribute(node, "r")); at >= len(row) && at < 1024 {
					position = at
				}
			case "v", "t":
				value = true
			}
		case xml.CharData:
			if value && cell.Len()+len(node) <= maximumCell {
				cell.Write(node)
			}
		case xml.EndElement:
			switch node.Name.Local {
			case "v", "t":
				value = false
			case "c":
				text := cell.String()
				if kind == "s" {
					index, err := strconv.Atoi(text)
					if err != nil || index < 0 || index >= len(texts) {
						return ErrBroken
					}
					text = texts[index]
				}
				// 已超出可用长度的内容不再保留，整份文字随后按上限截断。
				if size += len(text) + 1; size+out.Len() > 2*MaxText {
					return nil
				}
				for len(row) < position {
					row = append(row, "")
				}
				row = append(row, strings.Join(strings.Fields(text), " "))
			case "row":
				if out.Len() <= MaxText {
					out.WriteString(strings.Join(row, "\t") + "\n")
				}
			}
		}
		return nil
	})
}
