package llm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

// ImageTokens 是一张图片在预算中的估算值，图片在上传时已缩小到这一量级。
const ImageTokens = 1600

const minimumResponseBytes = 1024 * 1024

type Image struct {
	MediaType string
	Data      []byte
}

type Message struct {
	Role   string // user 或 assistant
	Text   string
	Images []Image
}

// Conversation 是一次模型调用的全部输入，不包含工具、远程引用或用户给出的协议配置。
type Conversation struct {
	Instructions string
	Messages     []Message
	MaxTokens    int64
	WebSearch    bool
	SchemaName   string
	Schema       map[string]any
	// OnText 接收已生成的全部文本。为空时等待完整响应。
	OnText func(string)
}

// EstimateTokens 按中文一字一个、西文三字符一个估算，结果偏大，用于判断是否放得下。
func EstimateTokens(text string) int64 {
	var narrow, wide int64
	for _, r := range text {
		if r < utf8.RuneSelf {
			narrow++
		} else {
			wide++
		}
	}
	return (narrow+2)/3 + wide
}

// 请求可能已由提供方执行时，不自动重试或推断费用为零。
func (c Client) Generate(ctx context.Context, config Config, instructions, prompt string, maxTokens int64) (out Result) {
	return c.Converse(ctx, config, Conversation{Instructions: instructions, Messages: []Message{{Role: "user", Text: prompt}}, MaxTokens: maxTokens})
}

// GenerateJSON 按配置的写法要求结构化输出。返回内容仍由业务代码逐项校验，不因写法不同而放宽。
// Schema 由业务代码定义，不接收模型返回的工具、远程引用或用户提供的协议配置。
func (c Client) GenerateJSON(ctx context.Context, config Config, instructions, prompt string, maxTokens int64, name string, schema map[string]any) Result {
	if name == "" || schema == nil {
		duration := int64(0)
		return Result{State: "failed", Code: "invalid_config", DurationMS: &duration}
	}
	if config.StructuredOutput != "" {
		raw, err := json.Marshal(schema)
		if err == nil {
			instructions += "\n只返回一个 JSON 对象，不使用 Markdown 代码块，结构须符合以下 JSON Schema：\n" + string(raw)
		}
	}
	out := c.Converse(ctx, config, Conversation{Instructions: instructions, Messages: []Message{{Role: "user", Text: prompt}}, MaxTokens: maxTokens, SchemaName: name, Schema: schema})
	if config.StructuredOutput != "" {
		out.Text = unfence(out.Text)
	}
	return out
}

// unfence 去掉只靠提示词约束时常见的代码块包裹，内部内容不做修补。
func unfence(text string) string {
	body := strings.TrimSpace(text)
	if !strings.HasPrefix(body, "```") || !strings.HasSuffix(body, "```") || len(body) < 6 {
		return body
	}
	body = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSuffix(body, "```"), "```"), "json")
	return strings.TrimSpace(body)
}

func validSchema(name string, schema map[string]any) bool {
	if name == "" && schema == nil {
		return true
	}
	raw, err := json.Marshal(schema)
	return err == nil && schema != nil && name != "" && len(name) <= 64 && strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	}) < 0 && len(raw) <= 8192 && schema["type"] == "object" && schema["additionalProperties"] == false
}

// problem 返回发送前就能确定的问题代码，空值表示可以发送。
func (c Conversation) problem(config Config) string {
	if !utf8.ValidString(c.Instructions) || strings.ContainsRune(c.Instructions, 0) || len(c.Messages) == 0 || c.Messages[len(c.Messages)-1].Role != "user" ||
		c.MaxTokens < 1 || c.MaxTokens > config.MaxOutputTokens || !validSchema(c.SchemaName, c.Schema) || c.WebSearch && (config.WebSearch == "" || c.Schema != nil) {
		return "invalid_config"
	}
	size := EstimateTokens(c.Instructions)
	for _, message := range c.Messages {
		if message.Role != "user" && message.Role != "assistant" || !utf8.ValidString(message.Text) || strings.ContainsRune(message.Text, 0) ||
			len(message.Images) > 0 && (!config.Vision || message.Role != "user") {
			return "invalid_config"
		}
		size += EstimateTokens(message.Text) + int64(len(message.Images))*ImageTokens
	}
	if size+c.MaxTokens > config.Context() {
		return "context_exceeded"
	}
	return ""
}

// Converse 发送一次对话。三种协议共用出站策略、资源上限和结果归类。
func (c Client) Converse(ctx context.Context, config Config, input Conversation) (out Result) {
	started := time.Now()
	out = Result{State: "failed", Code: "invalid_config"}
	defer func() {
		duration := time.Since(started).Milliseconds()
		out.DurationMS = &duration
		out.Cost = config.Price.Cost(out.Usage)
	}()
	if config.IsDecision() || config.Validate(c.Policy) != nil || !config.Enabled {
		return out
	}
	if code := input.problem(config); code != "" {
		out.Code = code
		return out
	}
	work, cancel := context.WithTimeout(ctx, time.Duration(config.TimeoutSeconds)*time.Second)
	defer cancel()
	var sent atomic.Bool
	work = httptrace.WithClientTrace(work, &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) { sent.Store(info.Err == nil) }})
	// 流式响应每个分片都带协议外壳，按输出上限放宽读取量。
	limit := input.MaxTokens * 16
	if input.OnText != nil || config.Kind == KindClaude {
		limit = input.MaxTokens * 1024
	}
	client := c.httpClient(config, max(minimumResponseBytes, limit))
	defer client.CloseIdleConnections()
	var failure error
	var status int
	switch config.Kind {
	case KindResponses:
		out, status, failure = converseResponses(work, client, config, input)
	case KindChat:
		out, status, failure = converseChat(work, client, config, input)
	case KindClaude:
		out, status, failure = converseClaude(work, client, config, input)
	}
	if failure != nil {
		partial := out
		out = classify(failure, status, sent.Load(), work.Err() != nil)
		out.Usage = partial.Usage
		// 主动取消或中断时保留已经收到的文本，由调用处决定是否展示。
		if input.OnText != nil && acceptable(config, partial.Text, input.MaxTokens) {
			out.Text = partial.Text
		}
		return out
	}
	return finish(config, input, out)
}

func (c Client) httpClient(config Config, limit int64) *http.Client {
	client := c.outbound(config).HTTPClient()
	transport := client.Transport.(*http.Transport)
	transport.ResponseHeaderTimeout = time.Duration(config.TimeoutSeconds) * time.Second
	client.Timeout = time.Duration(config.TimeoutSeconds) * time.Second
	bounded := boundedTransport{base: transport, limit: limit}
	if plainHTTP(config.BaseURL) && config.Kind != KindClaude {
		bounded.bearer = config.APIKey
	}
	client.Transport = bounded
	return client
}

func (b boundedTransport) CloseIdleConnections() {
	if closer, ok := b.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// classify 区分没有发出、被拒绝和结果未知，后者不能当作没有计费。
func classify(failure error, status int, sent, cancelled bool) Result {
	out := Result{State: "failed", Code: "provider_unavailable"}
	var redirect redirectError
	var certificate *tls.CertificateVerificationError
	switch {
	case errors.Is(failure, outbound.ErrTarget):
		out.Code = "target_denied"
	case errors.As(failure, &certificate):
		out.Code = "certificate_untrusted"
	case errors.Is(failure, ErrResponseLimit):
		out.Code = "response_too_large"
	case errors.As(failure, &redirect):
		out.Code, out.HTTPStatus = "provider_redirect", redirect.status
	case status != 0:
		out.HTTPStatus = status
		out.Code = "provider_rejected"
		if status >= 500 || status == http.StatusRequestTimeout {
			out.State, out.Code = "uncertain", "provider_result_unknown"
		}
		if status == http.StatusTooManyRequests {
			out.Code = "provider_rate_limited"
		}
	case sent:
		out.State, out.Code = "uncertain", "provider_result_unknown"
	case cancelled:
		out.Code = "request_cancelled"
	}
	return out
}

func acceptable(config Config, text string, maxTokens int64) bool {
	return int64(len(text)) <= max(65536, maxTokens*8) && utf8.ValidString(text) && !strings.ContainsRune(text, 0) &&
		(config.APIKey == "" || !strings.Contains(text, config.APIKey))
}

// finish 核对模型标识、文本与用量。不可信的响应不保留正文。
func finish(config Config, input Conversation, out Result) Result {
	if !clean(out.ReturnedModel, 128) || out.ReturnedModel == "" || !acceptable(config, out.Text, input.MaxTokens) ||
		config.APIKey != "" && strings.Contains(out.ReturnedModel, config.APIKey) {
		out.State, out.Code, out.Text, out.ReturnedModel = "failed", "invalid_response", "", ""
	}
	if out.Usage != nil && !out.Usage.Valid() {
		out.State, out.Code, out.Usage = "failed", "invalid_usage", nil
	}
	if out.State == "succeeded" && strings.TrimSpace(out.Text) == "" {
		out.State, out.Code = "failed", "empty_response"
	}
	// 流式对话达到输出上限时已经展示过内容，保留下来并注明不完整。
	if out.State != "succeeded" && !(out.State == "incomplete" && input.OnText != nil) {
		out.Text = ""
	}
	out.Links = cleanLinks(out.Links)
	return out
}

// cleanLinks 只保留可以直接打开的网页地址，去重后最多二十条。
func cleanLinks(links []Link) []Link {
	var out []Link
	seen := map[string]bool{}
	for _, link := range links {
		target, err := url.Parse(link.URL)
		if err != nil || target.Scheme != "https" && target.Scheme != "http" || target.Host == "" || target.User != nil || len(link.URL) > 2048 || seen[link.URL] || len(out) >= 20 {
			continue
		}
		seen[link.URL] = true
		title := strings.Join(strings.Fields(strings.ToValidUTF8(link.Title, "")), " ")
		if title == "" {
			title = target.Host
		}
		if runes := []rune(title); len(runes) > 200 {
			title = string(runes[:200])
		}
		if !clean(title, 200) || !clean(link.URL, 2048) {
			continue
		}
		out = append(out, Link{Title: title, URL: link.URL})
	}
	return out
}
