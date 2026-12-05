package assistant

import (
	"bytes"
	_ "embed"
	"html/template"

	"github.com/kkx600/StarBeacon/internal/analytics"
)

//go:embed report.html
var reportSource string

var reportFactorLabels = map[string]string{
	"detection": "检测严重度", "asset": "资产重要性", "behavior": "近期行为", "intelligence": "情报质量", "evidence": "证据等级", "response": "处置状态",
}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"factorLabel": func(key string) string { return reportFactorLabels[key] },
	"sampleRefs":  func(refs []string) []string { return refs[:min(2, len(refs))] },
}).Parse(reportSource))

func ReportHTML(job Job) ([]byte, error) {
	title := ReportTitle(job.Request)
	if title == "" || job.State == "queued" || job.State == "running" {
		return nil, ErrInput
	}
	var facts []Fact
	if !job.GroupReport {
		facts = job.Evidence.Facts()
	}
	if r := job.ReportRisk; r != nil && len(r.Items) > analytics.ReportRiskLimit {
		return nil, ErrInput
	}
	var output bytes.Buffer
	err := reportTemplate.Execute(&output, struct {
		Job   Job
		Title string
		Facts []Fact
	}{job, title, facts})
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
