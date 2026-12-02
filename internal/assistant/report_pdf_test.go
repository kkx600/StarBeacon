package assistant

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReportRendererChecksPayloadAndReturnsPDFAttachmentBytes(t *testing.T) {
	const document = `<!doctype html><html lang="zh-CN"><h1>星烽安全日报</h1></html>`
	const pdf = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, header, err := r.FormFile("files")
		if err != nil {
			t.Errorf("渲染请求缺少报告文件：%v", err)
			w.WriteHeader(400)
			return
		}
		defer file.Close()
		got, err := io.ReadAll(file)
		if err != nil || string(got) != document || header.Filename != "index.html" || r.Method != "POST" ||
			r.URL.Path != "/forms/chromium/convert/html" || r.Header.Get("Accept") != "application/pdf" || r.FormValue("preferCssPageSize") != "true" {
			t.Error("渲染请求不符合报告文件契约")
		}
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = io.WriteString(w, pdf)
	}))
	defer service.Close()
	client, err := NewReportRenderer(service.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, err := client.Render(t.Context(), []byte(document))
	if err != nil || string(data) != pdf {
		t.Fatal("未取得已生成的 PDF 文件", err)
	}
}

func TestReportRendererRejectsWrongContentAndStopsFixedEndpointRedirects(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"HTML", "text/html", "<html>代理错误</html>", 200},
		{"截断", "application/pdf", "%PDF-1.7\n", 200},
		{"超限", "application/pdf", "%PDF-1.7\n" + strings.Repeat("x", maxReportPDFBytes) + "%%EOF", 200},
		{"重定向", "application/pdf", "", 307},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/next" {
					t.Error("报告文件被重定向到其他路径")
				}
				w.Header().Set("Location", "/next")
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer service.Close()
			client, err := NewReportRenderer(service.URL)
			if err != nil {
				t.Fatal(err)
			}
			if data, err := client.Render(t.Context(), []byte("<h1>安全日报</h1>")); !errors.Is(err, ErrReportPDF) || data != nil {
				t.Fatal("异常渲染被作为有效 PDF", err)
			}
		})
	}
}
