package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

const probeToolName = "verify_transport"

// ProbeTokens 是验证请求的输出上限。带思考的模型会先消耗一部分输出，给得太少会被误判为不可用。
const ProbeTokens = 1024

// Probes 列出除连接与领域评测以外的能力验证。
var Probes = []string{"structured", "tool", "stream", "vision", "search"}

func probeTokens(cfg Config) int64 { return min(cfg.MaxOutputTokens, ProbeTokens) }

func (c Client) Probe(ctx context.Context, cfg Config, purpose string) Result {
	switch purpose {
	case "structured":
		schema := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"ready"},
			"properties": map[string]any{"ready": map[string]any{"type": "boolean"}}}
		result := c.GenerateJSON(ctx, cfg, "以给定结构输出状态。", "设备状态已经确认，ready 为 true。", probeTokens(cfg), "starbeacon_capability", schema)
		if result.State == "succeeded" && !probeAccepted(result.Text, "ready") {
			result.State, result.Code = "failed", "capability_output_mismatch"
		}
		return result
	case "vision":
		return c.probeVision(ctx, cfg)
	case "search":
		return c.probeSearch(ctx, cfg)
	case "tool", "stream":
		if cfg.Kind == KindClaude {
			return c.probeClaude(ctx, cfg, purpose)
		}
		return c.probeTransport(ctx, cfg, purpose)
	default:
		return Result{State: "failed", Code: "invalid_config"}
	}
}

// probeVision 发送一张纯色图片，模型说对颜色才算能识别图片。
func (c Client) probeVision(ctx context.Context, cfg Config) Result {
	canvas := image.NewRGBA(image.Rect(0, 0, 96, 96))
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.RGBA{R: 220, A: 255}), image.Point{}, draw.Src)
	var data bytes.Buffer
	if png.Encode(&data, canvas) != nil {
		return Result{State: "failed", Code: "invalid_config"}
	}
	result := c.Converse(ctx, cfg, Conversation{Instructions: "只回答图片的主要颜色，不解释。", MaxTokens: probeTokens(cfg),
		Messages: []Message{{Role: "user", Text: "这张图片是什么颜色？", Images: []Image{{MediaType: "image/png", Data: data.Bytes()}}}}})
	if result.State == "succeeded" && !strings.Contains(result.Text, "红") && !strings.Contains(strings.ToLower(result.Text), "red") {
		result.State, result.Code = "failed", "capability_output_mismatch"
	}
	return result
}

// probeSearch 要求联网回答。通义千问不返回来源，只能确认接口接受联网参数。
func (c Client) probeSearch(ctx context.Context, cfg Config) Result {
	result := c.Converse(ctx, cfg, Conversation{Instructions: "必须先联网搜索再回答，用一句话说明并给出来源。", MaxTokens: probeTokens(cfg), WebSearch: true,
		Messages: []Message{{Role: "user", Text: "联网搜索 Suricata 官方网站，说明它是什么。"}}})
	if result.State == "succeeded" && len(result.Links) == 0 && cfg.WebSearch != SearchQwen {
		result.State, result.Code = "failed", "search_source_missing"
	}
	return result
}

func (c Client) probeClaude(ctx context.Context, cfg Config, purpose string) Result {
	if purpose == "stream" {
		parts := 0
		result := c.Converse(ctx, cfg, Conversation{Instructions: "简短回复。", MaxTokens: probeTokens(cfg),
			Messages: []Message{{Role: "user", Text: "请回复验证成功。"}}, OnText: func(string) { parts++ }})
		if result.State == "succeeded" && parts == 0 {
			result.State, result.Code = "failed", "capability_output_mismatch"
		}
		return result
	}
	started := time.Now()
	out := Result{State: "failed", Code: "invalid_config"}
	if cfg.Validate(c.Policy) == nil && cfg.Enabled {
		work, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
		out = claudeToolProbe(work, c.httpClient(cfg, minimumResponseBytes), cfg)
	}
	elapsed := time.Since(started).Milliseconds()
	out.DurationMS, out.Cost = &elapsed, cfg.Price.Cost(out.Usage)
	return out
}

func probeAccepted(content, field string) bool {
	var answer map[string]bool
	return json.Unmarshal([]byte(content), &answer) == nil && len(answer) == 1 && answer[field]
}

func (c Client) probeTransport(ctx context.Context, cfg Config, purpose string) (out Result) {
	started := time.Now()
	defer func() {
		elapsed := time.Since(started).Milliseconds()
		out.DurationMS, out.Cost = &elapsed, cfg.Price.Cost(out.Usage)
	}()
	out.State, out.Code = "failed", "invalid_config"
	if cfg.Validate(c.Policy) != nil || cfg.IsDecision() || !cfg.Enabled {
		return out
	}
	stream := purpose == "stream"
	path := "/responses"
	payload := map[string]any{"model": cfg.Model, "input": "请回复验证成功。", "max_output_tokens": probeTokens(cfg), "store": false, "stream": stream}
	function := map[string]any{"name": probeToolName, "description": "填写固定的能力测试结果",
		"parameters": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"ready"},
			"properties": map[string]any{"ready": map[string]any{"type": "boolean"}}}, "strict": true}
	if cfg.Kind == "openai_chat" {
		path = "/chat/completions"
		payload = map[string]any{"model": cfg.Model, "messages": []map[string]string{{"role": "user", "content": "能力测试，ready 为 true。"}}, "stream": stream}
		if cfg.LegacyTokenField {
			payload["max_tokens"] = probeTokens(cfg)
		} else {
			payload["max_completion_tokens"], payload["store"] = probeTokens(cfg), false
		}
		if !stream {
			payload["tools"] = []any{map[string]any{"type": "function", "function": function}}
			payload["tool_choice"] = map[string]any{"type": "function", "function": map[string]string{"name": probeToolName}}
		}
	} else if !stream {
		payload["input"] = "能力测试，调用指定函数，ready 为 true。"
		function["type"] = "function"
		payload["tools"] = []any{function}
		payload["tool_choice"] = map[string]string{"type": "function", "name": probeToolName}
	}
	body, _ := json.Marshal(payload)
	work, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(cfg.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return out
	}
	request.Header.Set("Content-Type", "application/json")
	if stream {
		request.Header.Set("Accept", "text/event-stream")
	}
	if cfg.APIKey != "" {
		request.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	policy := c.Policy
	policy.PrivateOnly = !cfg.AllowExternal
	client := policy.HTTPClient()
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		out.Code = "provider_result_unknown"
		out.State = "uncertain"
		if errors.Is(err, outbound.ErrTarget) {
			out.State, out.Code = "failed", "target_denied"
		}
		return out
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		out.Code, out.HTTPStatus = "provider_rejected", response.StatusCode
		if response.StatusCode >= 500 || response.StatusCode == 408 {
			out.State, out.Code = "uncertain", "provider_result_unknown"
		}
		return out
	}
	bounded := &boundedBody{ReadCloser: response.Body, remaining: 1024 * 1024}
	passed := false
	if stream {
		passed = strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") && probeStream(bounded)
		cancel()
	} else {
		out.ReturnedModel, out.Usage, passed = probeToolResponse(bounded, cfg.Kind)
		if cfg.APIKey != "" && strings.Contains(out.ReturnedModel, cfg.APIKey) {
			out.ReturnedModel, passed = "", false
		}
	}
	out.Code = "capability_output_mismatch"
	if passed {
		out.State, out.Code = "succeeded", "completed"
	}
	return out
}

func probeStream(body io.Reader) bool {
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		data, ok := strings.CutPrefix(scanner.Text(), "data:")
		if !ok {
			continue
		}
		var chunk struct {
			Type    string `json:"type"`
			Delta   string `json:"delta"`
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(data)), &chunk) == nil {
			if chunk.Type == "response.output_text.delta" && chunk.Delta != "" || len(chunk.Choices) == 1 && chunk.Choices[0].Delta.Content != "" {
				return true
			}
		}
	}
	return false
}

func probeToolResponse(body io.Reader, kind string) (string, *Usage, bool) {
	type function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	}
	var response struct {
		Model  string `json:"model"`
		Output []struct {
			Type string `json:"type"`
			function
		} `json:"output"`
		Choices []struct {
			Message struct {
				Tools []struct {
					Type     string   `json:"type"`
					Function function `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			Input      *int64 `json:"input_tokens"`
			Output     *int64 `json:"output_tokens"`
			Prompt     *int64 `json:"prompt_tokens"`
			Completion *int64 `json:"completion_tokens"`
			Total      *int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	decoder := json.NewDecoder(body)
	if decoder.Decode(&response) != nil || decoder.Decode(new(any)) != io.EOF || !clean(response.Model, 128) || response.Model == "" {
		return "", nil, false
	}
	input, output := response.Usage.Input, response.Usage.Output
	var calls []function
	if kind == "openai_chat" {
		input, output = response.Usage.Prompt, response.Usage.Completion
		if len(response.Choices) == 1 && len(response.Choices[0].Message.Tools) == 1 {
			f := response.Choices[0].Message.Tools[0]
			if f.Type == "function" {
				calls = append(calls, f.Function)
			}
		}
	} else {
		for _, item := range response.Output {
			if item.Type == "function_call" {
				calls = append(calls, item.function)
			}
		}
	}
	var usage *Usage
	if input != nil && output != nil && response.Usage.Total != nil {
		if used := (Usage{*input, *output, *response.Usage.Total}); used.Valid() {
			usage = &used
		}
	}
	return response.Model, usage, len(calls) == 1 && calls[0].Name == probeToolName && probeAccepted(calls[0].Arguments, "ready")
}
