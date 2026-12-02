package assistant

import (
	"bytes"
	_ "embed"
	"html/template"
)

//go:embed report.html
var reportSource string

var reportTemplate = template.Must(template.New("report").Parse(reportSource))

func ReportHTML(job Job) ([]byte, error) {
	title := ReportTitle(job.Request)
	if title == "" || job.State == "queued" || job.State == "running" {
		return nil, ErrInput
	}
	var output bytes.Buffer
	err := reportTemplate.Execute(&output, struct {
		Job   Job
		Title string
		Facts []Fact
	}{job, title, job.Evidence.Facts()})
	return output.Bytes(), err
}

func ReportTitle(request Request) string {
	switch request.Kind {
	case "daily":
		return "安全日报 · " + request.Period
	case "weekly":
		return "安全周报 · " + request.Period
	case "monthly":
		return "安全月报 · " + request.Period
	case "topic":
		return "安全专题报告 · " + request.Title
	default:
		return ""
	}
}
