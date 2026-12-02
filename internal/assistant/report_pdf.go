package assistant

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxReportPDFBytes = 8 * 1024 * 1024

var ErrReportPDF = errors.New("报告 PDF 生成服务暂不可用")

// ReportRenderer 把平台生成的静态报告送到部署时配置的内部渲染服务。
type ReportRenderer struct {
	endpoint string
	client   *http.Client
}

func NewReportRenderer(origin string) (*ReportRenderer, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("SB_REPORT_PDF_URL 须为 HTTP 或 HTTPS 服务地址")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &ReportRenderer{
		endpoint: strings.TrimRight(u.String(), "/") + "/forms/chromium/convert/html",
		client: &http.Client{
			Transport: transport,
			Timeout:   20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (p *ReportRenderer) Render(ctx context.Context, html []byte) ([]byte, error) {
	if p == nil || len(html) == 0 || len(html) > 1024*1024 {
		return nil, ErrReportPDF
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	file, err := form.CreateFormFile("files", "index.html")
	if err != nil {
		return nil, ErrReportPDF
	}
	if _, err := file.Write(html); err != nil {
		return nil, ErrReportPDF
	}
	if form.WriteField("preferCssPageSize", "true") != nil || form.WriteField("printBackground", "true") != nil || form.Close() != nil {
		return nil, ErrReportPDF
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, &body)
	if err != nil {
		return nil, ErrReportPDF
	}
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.Header.Set("Accept", "application/pdf")
	response, err := p.client.Do(request)
	if err != nil {
		return nil, ErrReportPDF
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/pdf" || response.ContentLength > maxReportPDFBytes {
		return nil, ErrReportPDF
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxReportPDFBytes+1))
	if err != nil || len(data) > maxReportPDFBytes || !bytes.HasPrefix(data, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimSpace(data), []byte("%%EOF")) {
		return nil, ErrReportPDF
	}
	return data, nil
}
