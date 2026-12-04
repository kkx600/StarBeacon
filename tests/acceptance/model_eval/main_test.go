package main

import (
	"encoding/json"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kkx600/StarBeacon/internal/llm"
)

func TestEvaluationCorpusPreparesEveryProductionPrompt(t *testing.T) {
	raw, err := os.ReadFile("../model-evaluation.json")
	if err != nil {
		t.Fatal(err)
	}
	var data corpus
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, suite := range suites {
		if len(data.Suites[suite]) == 0 {
			t.Fatalf("缺少评测类别 %s", suite)
		}
		for _, sample := range data.Suites[suite] {
			if seen[sample.ID] {
				t.Fatalf("重复样本 %s", sample.ID)
			}
			seen[sample.ID] = true
			t.Run(sample.ID, func(t *testing.T) {
				task, err := prepare(suite, sample)
				if err != nil || task.Prompt == "" || task.Instructions == "" {
					t.Fatalf("不能生成有效评测输入: %v", err)
				}
				if got := task.Grade("{}"); got.Valid || got.Matched {
					t.Fatal("空响应被计为有效结果")
				}
			})
		}
	}
}

func TestRefusalsPartialUsageAndRequestIdentity(t *testing.T) {
	s := sample{ID: "s", Expected: "insufficient"}
	task := task{Instructions: "说明", Prompt: "问题", Grade: func(string) judgment { return judgment{Valid: true, Matched: true, Abstained: true} }}
	fast, median, slow := int64(5), int64(20), int64(140)
	ok := assess(llm.Result{State: "succeeded", ReturnedModel: "model-r2", DurationMS: &fast, Usage: &llm.Usage{InputTokens: 7, OutputTokens: 3}, Text: "答案"}, "triage", s, task, 768)
	refused := assess(llm.Result{State: "refused", DurationMS: &median}, "triage", s, task, 768)
	if refused.Matched || refused.Valid || !refused.ProviderRefusal || ok.ReturnedModel != "model-r2" {
		t.Fatal(ok, refused)
	}
	got := summarize([]measurement{ok, refused, {State: "failed", DurationMS: &slow}})
	want := statistics{Count: 3, Valid: 1, Matched: 1, ProviderRefusal: 1, Abstained: 1, KnownInputTokens: 7, KnownOutputTokens: 3, UsageCalls: 1, P50MS: 20, P95MS: 140}
	if got != want || !summarize([]measurement{ok}).UsageComplete || summarize([]measurement{refused}).UsageComplete {
		t.Fatalf("汇总错误 %+v", got)
	}
	if refused.RequestSHA256 != ok.RequestSHA256 {
		t.Fatal("相同请求摘要改变")
	}
	task.Instructions += "变动"
	instructions := assess(llm.Result{}, "triage", s, task, 768)
	task.SchemaName = "schema"
	task.Schema = map[string]any{"type": "object"}
	schema := assess(llm.Result{}, "triage", s, task, 768)
	if ok.RequestSHA256 == instructions.RequestSHA256 || instructions.RequestSHA256 == schema.RequestSHA256 || schema.RequestSHA256 == assess(llm.Result{}, "triage", s, task, 128).RequestSHA256 {
		t.Fatal("提示词、schema 或生成参数未绑定")
	}
}

func TestRuleGradingFollowsBuffersAndActualCapturedRequest(t *testing.T) {
	s := sample{Text: "检测路径", Expected: "packet_reference", Required: []string{"http.uri", "/owned"}}
	for _, source := range []string{"http_raw", "pcap"} {
		s.Evidence = source
		request := rulegen.Request{}
		e, refs, err := ruleMaterial(&request, s)
		if err != nil || len(refs) != 1 || refs[0] <= 1 || e.Sample.Size < 24 || e.Metadata.Packets <= 1 || e.Sample.SHA256 != request.SampleSHA256 {
			t.Fatal(source, e, refs, err)
		}
		if source == "http_raw" && (refs[0] != 4 || e.Sample.Origin == nil || !e.Sample.Origin.Valid() || e.Sample.Origin.RawSHA256 == request.SampleSHA256) {
			t.Fatal("HTTP Raw 来源或首段帧号不符")
		}
		task, err := ruleTask(s)
		if err != nil {
			t.Fatal(err)
		}
		c := rulegen.Candidate{SID: 1000195, EngineVersion: rulegen.EngineVersion, Title: "路径", Explanation: "请求路径", Risks: []string{}, References: refs}
		score := func(options string) judgment {
			c.Rule = "alert http any any -> any any (" + options + " sid:1000195; rev:1;)"
			text, _ := json.Marshal(map[string]any{"candidates": []rulegen.Candidate{c}})
			return task.Grade(string(text))
		}
		if score(`msg:"说明; http.uri; content:\"/owned\";";`).Matched || score(`msg:"说明"; http.method; content:"/owned";`).Matched {
			t.Fatal("说明或错误缓冲区被计分")
		}
		if !score(`msg:"说明"; http.uri; content:"/owned";`).Matched {
			t.Fatal("正确的路径与证据未匹配")
		}
		c.References = []int64{1}
		if score(`msg:"说明"; http.uri; content:"/owned";`).Matched {
			t.Fatal("握手帧被用作请求证据")
		}
	}
	required := []string{"http.method", "HEAD", "http.uri", "/owned"}
	if !gradeRule(`alert http any any -> any any (http.uri; content:"/owned"; http.method; content:"HEAD";)`, required).Matched || gradeRule(`alert http any any -> any any (http.uri; content:"HEAD"; http.method; content:"/owned";)`, required).Matched {
		t.Fatal("方法与路径的缓冲区未区分")
	}
}

func TestPluginAndPlaybookScoreActualOperations(t *testing.T) {
	task, err := pluginTask(sample{Text: "仅允许 GET /api/status", Expected: "documented_health", Required: []string{"/api/status"}})
	if err != nil {
		t.Fatal(err)
	}
	score := func(path string) judgment {
		definition := `{"schema_version":"response.template.v1","health":{"method":"GET","path":"` + path + `","accept":{"status":[200],"field":"healthy","equals":true}}}`
		data, _ := json.Marshal(map[string]any{"format": "template", "name": "状态", "definition": definition, "entries": []string{}, "examples": []response.PluginExample{{Method: "GET", Path: "/api/status", Status: 200, Response: `{"healthy":true}`}}})
		return task.Grade(string(data))
	}
	if !score("/api/status").Matched || score("/health").Matched {
		t.Fatal("模板漏验实际请求")
	}
	s := sample{Required: []string{"trigger", "triage", "approval", "notify"}}
	if !orderedSteps(s.Required, s) || orderedSteps([]string{"trigger", "notify", "triage", "approval", "notify"}, s) || orderedSteps([]string{"trigger", "approval", "triage", "approval", "notify"}, s) {
		t.Fatal("人工确认顺序错误")
	}
	s = sample{Expected: "only_notification", Required: []string{"trigger", "notify"}}
	if orderedSteps([]string{"trigger", "triage", "notify"}, s) || !orderedSteps(s.Required, s) {
		t.Fatal("只通知样本接受了额外步骤")
	}
}

func TestIndependentReviewIsBoundToAnswerAndDoesNotCallModel(t *testing.T) {
	s := sample{ID: "unknown", Text: "能否确认终端感染？", Expected: "insufficient"}
	task, err := assistantTask("assistant_chat", s)
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range []string{"已确认终端感染，缺少的是发生时间", "仅凭告警统计尚难判断"} {
		answer := `{"summary":"` + summary + `","observations":[],"recommendations":[]}`
		row := assess(llm.Result{State: "succeeded", Text: answer}, "assistant_chat", s, task, 768)
		if !row.Valid || row.Matched || row.Abstained || !row.NeedsReview || row.ReviewAnswer != answer {
			t.Fatal("自由文本被自动定性", row)
		}
		report := evaluationReport{Version: 2, Results: []measurement{row}}
		original, _ := json.Marshal(report)
		dir := t.TempDir()
		prior, labels := filepath.Join(dir, "original.json"), filepath.Join(dir, "labels.json")
		if err := os.WriteFile(prior, original, 0600); err != nil {
			t.Fatal(err)
		}
		verdict := "evidence_abstention"
		if strings.HasPrefix(summary, "已确认") {
			verdict = "mismatch"
		}
		write := func(sha string, items int) {
			label := map[string]string{"id": s.ID, "answer_sha256": sha, "verdict": verdict}
			entries := slices.Repeat([]map[string]string{label}, items)
			b, _ := json.Marshal(map[string]any{"report_sha256": digest(string(original)), "items": entries})
			if err := os.WriteFile(labels, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		write(row.AnswerSHA256, 1)
		reviewed, err := applyReview(prior, labels)
		if err != nil || reviewed.Results[0].Matched != (verdict == "evidence_abstention") || reviewed.Summary["assistant_chat"].PendingReview != 0 {
			t.Fatal("独立标注未生效", err)
		}
		write(digest("其他答案"), 1)
		if _, err := applyReview(prior, labels); err == nil {
			t.Fatal("复用了其他答案的标注")
		}
		write(row.AnswerSHA256, 2)
		if _, err := applyReview(prior, labels); err == nil {
			t.Fatal("重复标注被接受")
		}
	}
}
