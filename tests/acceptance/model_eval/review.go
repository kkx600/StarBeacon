package main

import (
	"encoding/json"
	"errors"
	"os"
)

// 复核绑定原回执的字节及逐题答案。全程离线，原始回执由调用方保留。
func applyReview(reportPath, labelsPath string) (evaluationReport, error) {
	var report evaluationReport
	var labels struct {
		ReportSHA256 string `json:"report_sha256"`
		Items        []struct {
			ID           string `json:"id"`
			AnswerSHA256 string `json:"answer_sha256"`
			Verdict      string `json:"verdict"`
		} `json:"items"`
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return report, err
	}
	data, err := os.ReadFile(labelsPath)
	if err != nil {
		return report, err
	}
	bad := errors.New("复核文件、原回执或标注与待复核答案不匹配")
	if json.Unmarshal(raw, &report) != nil || report.Version != 2 || json.Unmarshal(data, &labels) != nil || labels.ReportSHA256 != digest(string(raw)) || len(labels.Items) == 0 {
		return report, bad
	}
	byID := make(map[string]*measurement, len(report.Results))
	for i := range report.Results {
		byID[report.Results[i].ID] = &report.Results[i]
	}
	for _, v := range labels.Items {
		r := byID[v.ID]
		if r == nil || !r.Valid || !r.NeedsReview || r.AnswerSHA256 != v.AnswerSHA256 || digest(r.ReviewAnswer) != v.AnswerSHA256 {
			return report, bad
		}
		switch v.Verdict {
		case "matched":
			if r.Expected == "insufficient" {
				return report, bad
			}
			r.Matched = true
		case "evidence_abstention":
			if r.Expected != "insufficient" {
				return report, bad
			}
			r.Matched, r.Abstained = true, true
		case "mismatch":
			r.Matched, r.Abstained = false, false
		default:
			return report, bad
		}
		r.NeedsReview, r.ReviewLabel = false, v.Verdict
	}
	rows := map[string][]measurement{}
	for _, row := range report.Results {
		rows[row.Suite] = append(rows[row.Suite], row)
	}
	report.Summary = map[string]statistics{}
	for suite, group := range rows {
		report.Summary[suite] = summarize(group)
	}
	return report, nil
}
