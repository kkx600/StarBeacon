package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

func (c Config) IsDecision() bool { return c.Kind == "jev" || c.Kind == "laya" }

type ChoiceQuestion struct {
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria"`
}

type Decision struct {
	Choice     string  `json:"choice"`
	Confidence float64 `json:"confidence"`
}

type systemOneResponse struct {
	Model   string `json:"model"`
	Answers map[string]struct {
		Type          string   `json:"type"`
		Choice        string   `json:"choice"`
		Confidence    *float64 `json:"confidence"`
		LowConfidence bool     `json:"low_confidence"`
		Status        string   `json:"status"`
	} `json:"answers"`
	Usage *struct {
		Input  *int64 `json:"input_tokens"`
		Output *int64 `json:"output_tokens"`
	} `json:"usage"`
}

// Decide 使用 Jev 和自托管 Laya 通用的 System One 选择协议。
// 问题由调用处给定，响应仅保留固定分类和供应商置信度。
func (c Client) Decide(ctx context.Context, cfg Config, state string, question ChoiceQuestion) (out Result) {
	started := time.Now()
	defer func() {
		elapsed := time.Since(started).Milliseconds()
		out.DurationMS, out.Cost = &elapsed, cfg.Price.Cost(out.Usage)
	}()
	out.State, out.Code = "failed", "invalid_config"
	if cfg.Validate(c.Policy) != nil || !cfg.IsDecision() || !cfg.Enabled || !utf8.ValidString(state) ||
		strings.TrimSpace(state) == "" || strings.ContainsRune(state, 0) || len(state) > 24576 || !validChoiceQuestion(question) {
		return out
	}
	type choice struct {
		Type string `json:"type"`
		ChoiceQuestion
	}
	requestBody, _ := json.Marshal(struct {
		State     string            `json:"state"`
		Model     string            `json:"model"`
		Questions map[string]choice `json:"questions"`
	}{state, cfg.Model, map[string]choice{"decision": {Type: "choice", ChoiceQuestion: question}}})
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	work, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	var sent atomic.Bool
	work = httptrace.WithClientTrace(work, &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) { sent.Store(info.Err == nil) }})
	request, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(cfg.BaseURL, "/")+"/systemone", bytes.NewReader(requestBody))
	if err != nil {
		return out
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if cfg.APIKey != "" {
		request.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	policy := c.Policy
	policy.PrivateOnly = !cfg.AllowExternal
	client := policy.HTTPClient()
	client.Timeout = timeout
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		switch {
		case errors.Is(err, outbound.ErrTarget):
			out.Code = "target_denied"
		case sent.Load():
			out.State, out.Code = "uncertain", "provider_result_unknown"
		case work.Err() != nil:
			out.Code = "request_cancelled"
		default:
			out.Code = "provider_unavailable"
		}
		return out
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		out.HTTPStatus = response.StatusCode
		switch {
		case response.StatusCode >= 300 && response.StatusCode < 400:
			out.Code = "provider_redirect"
		case response.StatusCode == 429:
			out.Code = "provider_rate_limited"
		case response.StatusCode == 408 || response.StatusCode >= 500:
			out.State, out.Code = "uncertain", "provider_result_unknown"
		default:
			out.Code = "provider_rejected"
		}
		return out
	}
	data, err := io.ReadAll(&boundedBody{ReadCloser: response.Body, remaining: 1024 * 1024})
	if err != nil {
		if errors.Is(err, ErrResponseLimit) {
			out.Code = "response_too_large"
		} else {
			out.State, out.Code = "uncertain", "provider_result_unknown"
		}
		return out
	}
	return readSystemOneResult(data, cfg, question)
}

func validChoiceQuestion(question ChoiceQuestion) bool {
	if !clean(question.Instructions, 512) || question.Instructions == "" || len(question.Criteria) < 2 || len(question.Criteria) > 8 {
		return false
	}
	for label, description := range question.Criteria {
		if label == "" || !clean(label, 64) || description == "" || !clean(description, 512) {
			return false
		}
	}
	return true
}

func readSystemOneResult(data []byte, cfg Config, question ChoiceQuestion) (out Result) {
	out.State, out.Code = "failed", "invalid_response"
	var row systemOneResponse
	if json.Unmarshal(data, &row) != nil {
		return out
	}
	if row.Usage != nil && row.Usage.Input != nil && row.Usage.Output != nil {
		usage := Usage{InputTokens: *row.Usage.Input, OutputTokens: *row.Usage.Output}
		usage.TotalTokens = usage.InputTokens + usage.OutputTokens
		if !usage.Valid() {
			out.Code = "invalid_usage"
			return out
		}
		out.Usage = &usage
	}
	if row.Model != cfg.Model {
		out.Code = "model_revision_mismatch"
		return out
	}
	out.ReturnedModel = row.Model
	answer, ok := row.Answers["decision"]
	if !ok || answer.Type != "choice" || len(row.Answers) != 1 {
		return out
	}
	if answer.LowConfidence || answer.Status == "low_confidence" {
		out.State, out.Code = "refused", "decision_abstained"
		return out
	}
	if _, known := question.Criteria[answer.Choice]; !known || answer.Confidence == nil ||
		math.IsNaN(*answer.Confidence) || *answer.Confidence < 0 || *answer.Confidence > 1 {
		return out
	}
	out.State, out.Code = "succeeded", "completed"
	out.Decision = &Decision{Choice: answer.Choice, Confidence: *answer.Confidence}
	return out
}
