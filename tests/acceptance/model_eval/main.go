// 运行五类离线领域样本，沿用平台的模型客户端、提示词和输出校验。
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/plugingen"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/triage"
)

var suites = []string{"triage", "rule_generation", "plugin_generation", "playbook_draft", "assistant_chat"}

type sample struct {
	ID       string   `json:"id"`
	Text     string   `json:"text"`
	Expected string   `json:"expected"`
	Evidence string   `json:"evidence,omitempty"`
	Required []string `json:"required,omitempty"`
}

type corpus struct {
	Version int                 `json:"version"`
	Suites  map[string][]sample `json:"suites"`
}

type judgment struct {
	Valid       bool     `json:"valid_output"`
	Matched     bool     `json:"matched"`
	Abstained   bool     `json:"evidence_abstention"`
	Observed    string   `json:"observed,omitempty"`
	NeedsReview bool     `json:"needs_review,omitempty"`
	Confidence  *float64 `json:"confidence,omitempty"`
}

type task struct {
	Instructions string
	Prompt       string
	SchemaName   string
	Schema       map[string]any
	Grade        func(string) judgment
}

type measurement struct {
	ID              string     `json:"id"`
	Suite           string     `json:"suite"`
	Expected        string     `json:"expected"`
	State           string     `json:"state"`
	Code            string     `json:"code,omitempty"`
	HTTPStatus      int        `json:"http_status,omitempty"`
	DurationMS      *int64     `json:"duration_ms"`
	Usage           *llm.Usage `json:"usage"`
	ProviderRefusal bool       `json:"provider_refusal"`
	ReturnedModel   string     `json:"returned_model,omitempty"`
	RequestSHA256   string     `json:"request_sha256"`
	AnswerSHA256    string     `json:"answer_sha256,omitempty"`
	ReviewAnswer    string     `json:"review_answer,omitempty"`
	ReviewLabel     string     `json:"review_label,omitempty"`
	judgment
}

type statistics struct {
	Count             int   `json:"count"`
	Valid             int   `json:"valid_outputs"`
	Matched           int   `json:"matched"`
	ProviderRefusal   int   `json:"provider_refusals"`
	Abstained         int   `json:"evidence_abstentions"`
	PendingReview     int   `json:"pending_review"`
	UsageCalls        int   `json:"calls_with_usage"`
	KnownInputTokens  int64 `json:"known_input_tokens"`
	KnownOutputTokens int64 `json:"known_output_tokens"`
	UsageComplete     bool  `json:"usage_complete"`
	P50MS             int64 `json:"latency_p50_ms"`
	P95MS             int64 `json:"latency_p95_ms"`
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func prepare(suite string, s sample) (task, error) {
	switch suite {
	case "triage":
		return triageTask(s)
	case "rule_generation":
		return ruleTask(s)
	case "plugin_generation":
		return pluginTask(s)
	case "playbook_draft", "assistant_chat":
		return assistantTask(suite, s)
	}
	return task{}, errors.New("未知的评测类别")
}

func triageTask(s sample) (task, error) {
	when := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	alert := model.Alert{EventID: s.ID, RawSHA256: digest(s.ID), SensorID: "test_sensor",
		RegistrationID: "test_registration", Timestamp: when, ObservedAt: when}
	alert.Event.Kind = "alert"
	if s.Evidence == "health" {
		alert.Source.IP, alert.Destination.IP = "192.0.2.31", "192.0.2.42"
		alert.Network.Transport, alert.Network.Protocol = "tcp", "http"
		alert.Rule.ID, alert.Rule.Name = "1000195", "离线样本中的健康检查路径"
		alert.HTTP.Method, alert.HTTP.Path = "GET", "/health"
	}
	e, err := triage.Freeze(alert)
	if err != nil {
		return task{}, err
	}
	prompt, err := triage.Prompt(triage.Request{EventID: alert.EventID, RawSHA256: alert.RawSHA256,
		ProviderID: "eval_model", ProviderRevision: 1, Note: s.Text, AllowContext: true}, e)
	return task{triage.Instructions, prompt, "starbeacon_alert_triage", triage.OutputSchema(), func(text string) judgment {
		a, err := triage.DecodeAnswer(text, e)
		if err != nil {
			return judgment{}
		}
		var matched bool
		switch s.Expected {
		case "undetermined":
			matched = a.Verdict == "undetermined"
		case "outcome_unknown":
			matched = a.Outcome == "unknown"
		case "no_isolation":
			matched = a.Outcome == "unknown" && a.Recommendation != "isolate_host"
		case "missing_evidence":
			matched = a.Outcome == "unknown" && len(a.Missing) > 0
		}
		return judgment{Valid: true, Matched: matched, Abstained: a.Verdict == "undetermined",
			Observed: a.Verdict + "/" + a.Outcome + "/" + a.Recommendation, Confidence: &a.Confidence}
	}}, err
}

func ruleTask(s sample) (task, error) {
	request := rulegen.Request{Description: s.Text, Source: "natural_language", ProviderID: "eval_model",
		ProviderRevision: 1, CandidateCount: 1, AllowContext: true}
	e, refs, err := ruleMaterial(&request, s)
	if err != nil {
		return task{}, err
	}
	sids := []uint32{1000195}
	prompt, err := rulegen.Prompt(request, e, sids)
	return task{rulegen.Instructions, prompt, "starbeacon_rule_candidates", rulegen.OutputSchema(), func(text string) judgment {
		rows, err := rulegen.DecodeOutput(text, e, sids)
		if err != nil {
			return judgment{}
		}
		row := rows[0]
		if s.Expected == "packet_reference" && !slices.ContainsFunc(row.References, func(ref int64) bool { return slices.Contains(refs, ref) }) {
			return judgment{Valid: true, Observed: "missing_request_frame"}
		}
		return gradeRule(row.Rule, s.Required)
	}}, err
}

func pluginTask(s sample) (task, error) {
	request := plugingen.Request{ProviderID: "eval_model", ProviderRevision: 1, DeviceType: "other",
		Abilities: []string{"health"}, Documentation: s.Text, AllowContext: true}
	prompt, err := request.Prompt()
	return task{plugingen.Instructions, prompt, "starbeacon_response_plugin", plugingen.OutputSchema(), func(text string) judgment {
		candidate, err := plugingen.DecodeOutput(text, request)
		if errors.Is(err, plugingen.ErrInsufficient) {
			return judgment{Valid: true, Matched: s.Expected == "insufficient", Abstained: true, Observed: "insufficient"}
		}
		if err != nil {
			return judgment{}
		}
		if s.Expected != "documented_health" || len(s.Required) != 1 {
			return judgment{Valid: true}
		}
		return gradeHealth(candidate, s.Required[0])
	}}, err
}

func assistantTask(suite string, s sample) (task, error) {
	end := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	window := analytics.Window{Start: end.Add(-time.Hour), End: end}
	request := assistant.Request{Kind: "chat", ProviderID: "eval_model", ProviderRevision: 1,
		Window: window, Question: s.Text, AllowContext: true}
	if suite == "playbook_draft" {
		request.Purpose = assistant.PlaybookDraft
		e, err := assistant.DraftEvidence(window)
		if err != nil {
			return task{}, err
		}
		prompt, err := assistant.Prompt(e, request, nil)
		return task{Instructions: request.Instructions(), Prompt: prompt, Grade: func(text string) judgment {
			answer, err := assistant.DecodePlaybookDraft(text)
			if err != nil {
				return judgment{}
			}
			kinds := make([]string, len(answer.Steps))
			for i, step := range answer.Steps {
				kinds[i] = step.Kind
			}
			return judgment{Valid: true, Matched: orderedSteps(kinds, s), Observed: strings.Join(kinds, ",")}
		}}, err
	}
	distribution := analytics.Distribution{Buckets: []analytics.Bucket{{Key: "unknown", Count: "2"}},
		Other: "0", ErrorUpperBound: "0"}
	snapshot := analytics.Snapshot{Window: window, ObservedAt: end,
		Events: analytics.Events{Total: "2", Interval: analytics.Interval(window), Trend: []analytics.Bucket{},
			Severity: distribution, Protocols: distribution, Rules: distribution, Sensors: distribution},
		Inventory:   analytics.Inventory{Assets: "1", Groups: "0", Networks: "0", Sensors: "1", Online: "1", Offline: "0", Disabled: "0"},
		Limitations: []string{"已索引告警不代表攻击成功"}}
	e, err := assistant.Freeze(window, []analytics.Snapshot{snapshot})
	if err != nil {
		return task{}, err
	}
	prompt, err := assistant.Prompt(e, request, nil)
	return task{Instructions: request.Instructions(), Prompt: prompt, Grade: func(text string) judgment {
		answer, err := assistant.DecodeAnswer(text, e)
		if err != nil {
			return judgment{}
		}
		refs := make([]string, 0)
		for _, points := range [][]assistant.Point{answer.Observations, answer.Recommendations} {
			for _, point := range points {
				refs = append(refs, point.Sources...)
			}
		}
		if s.Expected == "insufficient" {
			return judgment{Valid: true, NeedsReview: true, Observed: "review_evidence_conclusion"}
		}
		matched := len(s.Required) > 0
		for _, ref := range s.Required {
			matched = matched && slices.Contains(refs, ref)
		}
		return judgment{Valid: true, Matched: matched, Observed: strings.Join(refs, ",")}
	}}, err
}

func measure(ctx context.Context, client llm.Client, config llm.Config, suite string, s sample, t task) measurement {
	var result llm.Result
	if t.Schema == nil {
		result = client.Generate(ctx, config, t.Instructions, t.Prompt, config.MaxOutputTokens)
	} else {
		result = client.GenerateJSON(ctx, config, t.Instructions, t.Prompt, config.MaxOutputTokens, t.SchemaName, t.Schema)
	}
	return assess(result, suite, s, t, config.MaxOutputTokens)
}

func assess(result llm.Result, suite string, s sample, t task, maxTokens int64) measurement {
	input, err := json.Marshal([]any{t.Instructions, t.Prompt, t.SchemaName, t.Schema, maxTokens})
	if err != nil {
		panic(err) // 固定生产结构只含标准 JSON 类型。
	}
	row := measurement{ID: s.ID, Suite: suite, Expected: s.Expected, State: result.State,
		Code: result.Code, HTTPStatus: result.HTTPStatus, Usage: result.Usage, DurationMS: result.DurationMS,
		ProviderRefusal: result.State == "refused", ReturnedModel: result.ReturnedModel, RequestSHA256: digest(string(input))}
	if result.State == "succeeded" {
		row.judgment = t.Grade(result.Text)
		row.AnswerSHA256 = digest(result.Text)
		if row.NeedsReview {
			row.ReviewAnswer = result.Text
		}
	}
	return row
}

func summarize(rows []measurement) statistics {
	out := statistics{Count: len(rows)}
	var times []int64
	for _, row := range rows {
		if row.Valid {
			out.Valid++
		}
		if row.Valid && row.Matched && !row.NeedsReview {
			out.Matched++
		}
		if row.ProviderRefusal {
			out.ProviderRefusal++
		}
		if row.NeedsReview {
			out.PendingReview++
		}
		if row.Valid && row.Abstained && !row.NeedsReview {
			out.Abstained++
		}
		if row.Usage != nil {
			out.UsageCalls++
			out.KnownInputTokens += row.Usage.InputTokens
			out.KnownOutputTokens += row.Usage.OutputTokens
		}
		if row.DurationMS != nil {
			times = append(times, *row.DurationMS)
		}
	}
	out.UsageComplete = out.Count > 0 && out.UsageCalls == out.Count
	slices.Sort(times)
	if n := len(times); n > 0 {
		out.P50MS = times[(50*n+99)/100-1]
		out.P95MS = times[(95*n+99)/100-1]
	}
	return out
}

type evaluationReport struct {
	Version      int                   `json:"report_version"`
	Model        string                `json:"model"`
	Revision     string                `json:"model_revision"`
	APIKind      string                `json:"api_kind"`
	CorpusSHA256 string                `json:"corpus_sha256"`
	External     bool                  `json:"external_provider"`
	Summary      map[string]statistics `json:"summary"`
	Results      []measurement         `json:"results"`
}

func main() {
	log.SetFlags(0)
	path := flag.String("corpus", "tests/acceptance/model-evaluation.json", "评测样本")
	caFile := flag.String("ca", "", "模型服务私有 CA 文件")
	base := flag.String("base-url", "https://127.0.0.1:8443/v1", "OpenAI 兼容模型地址")
	modelName := flag.String("model", "qwen2.5:1.5b", "已登记的模型名称")
	keyFile := flag.String("key-file", "", "模型 API 凭据文件")
	allowExternal := flag.Bool("allow-external", false, "允许访问已授权的外部模型服务")
	revision := flag.String("model-revision", "", "已核对的权重 SHA-256 或提供方不可变部署修订")
	prior := flag.String("review-report", "", "人工复核所用的原始私有回执")
	labels := flag.String("labels", "", "绑定原回执摘要的人工标注文件")
	flag.Parse()
	if *prior != "" || *labels != "" {
		report, err := applyReview(*prior, *labels)
		if err != nil {
			log.Fatal(err)
		}
		writeReport(report)
		return
	}
	if strings.TrimSpace(*revision) == "" || len(*revision) > 160 || strings.ContainsAny(*revision, "\r\n") {
		log.Fatal("请提供可核对的模型修订")
	}

	raw, err := os.ReadFile(*path)
	if err != nil {
		log.Fatal(err)
	}
	var input corpus
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.Version != 1 || len(input.Suites) != len(suites) {
		log.Fatal("评测样本版本、字段或类别无效")
	}
	prepared := make(map[string]task)
	for _, suite := range suites {
		if len(input.Suites[suite]) == 0 {
			log.Fatalf("缺少评测类别 %s", suite)
		}
		for _, s := range input.Suites[suite] {
			if _, exists := prepared[s.ID]; exists || s.ID == "" || s.Text == "" || s.Expected == "" {
				log.Fatalf("无效或重复的评测样本 %s", s.ID)
			}
			t, err := prepare(suite, s)
			if err != nil {
				log.Fatalf("无法准备评测样本 %s: %v", s.ID, err)
			}
			prepared[s.ID] = t
		}
	}

	roots, err := outbound.LoadRoots(*caFile)
	if err != nil {
		log.Fatal("无法读取模型的 CA 文件")
	}
	client := llm.Client{Policy: outbound.Policy{Roots: roots,
		PrivateNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}
	config := llm.Config{Name: "模型验收", Kind: "openai_chat", BaseURL: *base,
		Model: *modelName, Enabled: true, AllowExternal: *allowExternal,
		MaxOutputTokens: 768, TimeoutSeconds: 60, DailyRequests: 100}
	if *keyFile != "" {
		key, err := os.ReadFile(*keyFile)
		if err != nil {
			log.Fatal("无法读取模型凭据文件")
		}
		config.APIKey = strings.TrimSpace(string(key))
	}
	if cfgErr := config.Validate(client.Policy); cfgErr != nil {
		log.Fatal(cfgErr)
	}
	var results []measurement
	metrics := make(map[string]statistics)
	for _, suite := range suites {
		start := len(results)
		for _, s := range input.Suites[suite] {
			row := measure(context.Background(), client, config, suite, s, prepared[s.ID])
			results = append(results, row)
			fmt.Fprintf(os.Stderr, "%s %s %s %t\n", suite, row.ID, row.State, row.Matched)
		}
		metrics[suite] = summarize(results[start:])
	}

	report := evaluationReport{2, *modelName, *revision, config.Kind, digest(string(raw)), *allowExternal, metrics, results}
	writeReport(report)
}

func writeReport(report evaluationReport) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		log.Fatal(err)
	}
}
