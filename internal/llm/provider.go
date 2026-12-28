// Package llm 使用官方 SDK 接入生成式模型，连接验证与安全领域评测分别记录。
package llm

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

var ErrConfig = errors.New("模型提供方配置无效")
var ErrResponseLimit = errors.New("模型响应超过资源限制")

const (
	KindResponses = "openai_responses"
	KindChat      = "openai_chat"
	KindClaude    = "anthropic_messages"

	// MaxTimeout 是单次模型调用的最长等待，队列执行期限据此留出余量。
	MaxTimeout = 10 * time.Minute

	defaultContextTokens = 32768
	minimumContextTokens = 4096
	maximumContextTokens = 4_000_000
	maximumOutputTokens  = 131072
	// contextReserve 为指令和协议开销留出余量，避免输出上限占满整个上下文。
	contextReserve = 2048
)

// 联网搜索由提供方执行，各家的请求写法不同，由配置明确指定，不按地址猜测。
const (
	SearchBuiltin  = "builtin"        // Responses API 与 Claude 的内置搜索工具
	SearchOptions  = "search_options" // Chat Completions 的搜索模型
	SearchQwen     = "qwen"
	SearchZhipu    = "zhipu"
	SearchDeepSeek = "deepseek"
)

const (
	OutputJSONObject = "json_object"
	OutputPrompt     = "prompt"
)

type Config struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	BaseURL         string `json:"base_url"`
	Model           string `json:"model"`
	APIKey          string `json:"api_key"`
	Enabled         bool   `json:"enabled"`
	AllowExternal   bool   `json:"allow_external"`
	SkipTLSVerify   bool   `json:"skip_tls_verify,omitempty"`
	MaxOutputTokens int64  `json:"max_output_tokens"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	DailyRequests   int    `json:"daily_requests"`
	Price           *Price `json:"price,omitempty"`
	TriageJobMicros int64  `json:"triage_job_micros,omitempty"`
	TriageDayMicros int64  `json:"triage_day_micros,omitempty"`
	Capabilities
}

// Capabilities 描述模型能接收什么、按什么写法请求。旧配置没有这些字段，零值等同原有行为。
type Capabilities struct {
	// ContextTokens 是模型的上下文窗口，输入与输出合计不超过它。
	ContextTokens int64 `json:"context_tokens,omitempty"`
	// Vision 表示模型能识别图片。
	Vision bool `json:"vision,omitempty"`
	// WebSearch 是联网搜索的请求写法，空值表示不支持。
	WebSearch string `json:"web_search,omitempty"`
	// SearchByDefault 决定新对话是否默认联网。
	SearchByDefault bool `json:"search_by_default,omitempty"`
	// StructuredOutput 是结构化输出的写法，空值表示严格 JSON Schema。
	StructuredOutput string `json:"structured_output,omitempty"`
	// LegacyTokenField 表示 Chat Completions 接口只接受 max_tokens。
	LegacyTokenField bool `json:"legacy_token_field,omitempty"`
	// Effort 是思考强度，空值使用模型默认。
	Effort string `json:"effort,omitempty"`
}

// Context 返回可用的上下文窗口。旧配置按原有输入上限折算。
func (c Capabilities) Context() int64 {
	if c.ContextTokens == 0 {
		return defaultContextTokens
	}
	return c.ContextTokens
}

func (c Capabilities) valid(kind string, output int64) bool {
	if c.ContextTokens != 0 && (c.ContextTokens < minimumContextTokens || c.ContextTokens > maximumContextTokens) ||
		output+contextReserve > c.Context() || c.SearchByDefault && c.WebSearch == "" ||
		!slices.Contains([]string{"", "low", "medium", "high"}, c.Effort) {
		return false
	}
	search, formats := []string{""}, []string{"", OutputPrompt}
	switch kind {
	case KindResponses:
		search, formats = append(search, SearchBuiltin), append(formats, OutputJSONObject)
	case KindClaude:
		search = append(search, SearchBuiltin)
	case KindChat:
		search = append(search, SearchOptions, SearchQwen, SearchZhipu, SearchDeepSeek)
		formats = append(formats, OutputJSONObject)
	default:
		// 分类接口只接收文本并返回固定选项。
		return !c.Vision && c.WebSearch == "" && c.StructuredOutput == "" && !c.LegacyTokenField && c.Effort == ""
	}
	return slices.Contains(search, c.WebSearch) && slices.Contains(formats, c.StructuredOutput) && (kind == KindChat || !c.LegacyTokenField)
}

func clean(value string, limit int) bool {
	return utf8.ValidString(value) && strings.TrimSpace(value) == value && len([]rune(value)) <= limit && strings.IndexFunc(value, unicode.IsControl) == -1
}

func (c Config) Validate(policy outbound.Policy) error {
	policy.PlainHTTP = true
	u, err := policy.URL(c.BaseURL)
	if err != nil {
		return err
	}
	// 域名在连接时解析后再核对，直接填写的公网 IP 现在就拒绝。
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && u.Scheme == "http" && !ip.Unmap().IsPrivate() && !ip.Unmap().IsLoopback() {
		return outbound.ErrTarget
	}
	if u.RawQuery != "" || u.RawPath != "" || strings.Contains(u.Path, "..") || !clean(c.Name, 128) || c.Name == "" || !clean(c.Model, 128) || c.Model == "" || !clean(c.APIKey, 4096) || c.MaxOutputTokens < 64 || c.MaxOutputTokens > maximumOutputTokens || c.TimeoutSeconds < 5 || c.TimeoutSeconds > int(MaxTimeout/time.Second) || c.DailyRequests < 1 || c.DailyRequests > 10000 {
		return ErrConfig
	}
	if !c.IsDecision() && !slices.Contains([]string{KindResponses, KindChat, KindClaude}, c.Kind) || !c.Capabilities.valid(c.Kind, c.MaxOutputTokens) {
		return ErrConfig
	}
	if c.Price != nil && !c.Price.Valid() || c.TriageJobMicros < 0 || c.TriageDayMicros < 0 ||
		c.TriageDayMicros > maximumBudget || c.TriageJobMicros > maximumBudget ||
		c.Price == nil && (c.TriageJobMicros != 0 || c.TriageDayMicros != 0) ||
		c.TriageDayMicros != 0 && c.TriageJobMicros > c.TriageDayMicros {
		return ErrConfig
	}
	return nil
}

type Provider struct {
	ID              string `json:"id"`
	Revision        int64  `json:"revision"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	BaseURL         string `json:"base_url"`
	Model           string `json:"model"`
	Enabled         bool   `json:"enabled"`
	AllowExternal   bool   `json:"allow_external"`
	SkipTLSVerify   bool   `json:"skip_tls_verify,omitempty"`
	MaxOutputTokens int64  `json:"max_output_tokens"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	DailyRequests   int    `json:"daily_requests"`
	Price           *Price `json:"price,omitempty"`
	TriageJobMicros int64  `json:"triage_job_micros,omitempty"`
	TriageDayMicros int64  `json:"triage_day_micros,omitempty"`
	Capabilities
	HasKey    bool      `json:"has_key"`
	UpdatedAt time.Time `json:"updated_at"`
	Check     *Check    `json:"check"`
	Probes    []Check   `json:"probes,omitempty"`
}

func (c Config) Public() Provider {
	return Provider{Name: c.Name, Kind: c.Kind, BaseURL: c.BaseURL, Model: c.Model, Enabled: c.Enabled,
		AllowExternal: c.AllowExternal, SkipTLSVerify: c.SkipTLSVerify, MaxOutputTokens: c.MaxOutputTokens, TimeoutSeconds: c.TimeoutSeconds,
		DailyRequests: c.DailyRequests, Price: c.Price, TriageJobMicros: c.TriageJobMicros, TriageDayMicros: c.TriageDayMicros, Capabilities: c.Capabilities, HasKey: c.APIKey != ""}
}

type Usage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	TotalTokens  int64 `json:"total_tokens"`
}

type Result struct {
	State         string      `json:"state"`
	Code          string      `json:"code"`
	ReturnedModel string      `json:"returned_model,omitempty"`
	Text          string      `json:"text,omitempty"`
	Usage         *Usage      `json:"usage"`
	Cost          *Cost       `json:"cost,omitempty"`
	Decision      *Decision   `json:"decision,omitempty"`
	Evaluation    *Evaluation `json:"evaluation,omitempty"`
	HTTPStatus    int         `json:"http_status,omitempty"`
	DurationMS    *int64      `json:"duration_ms"`
	// Links 是联网搜索引用的网页，由调用处决定是否保存。
	Links []Link `json:"-"`
}

type Link struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

type Check struct {
	ID               string     `json:"id"`
	ProviderRevision int64      `json:"provider_revision"`
	Purpose          string     `json:"purpose,omitempty"`
	State            string     `json:"state"`
	Result           Result     `json:"result"`
	CreatedAt        time.Time  `json:"created_at"`
	FinishedAt       *time.Time `json:"finished_at"`
}

type Evaluation struct {
	SampleID string `json:"sample_id"`
	SHA256   string `json:"sha256"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
	Matched  bool   `json:"matched"`
}

type boundedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *boundedBody) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	if b.remaining == 0 {
		var extra [1]byte
		n, err := b.ReadCloser.Read(extra[:])
		if n > 0 {
			return 0, ErrResponseLimit
		}
		return 0, err
	}
	if int64(len(buffer)) > b.remaining {
		buffer = buffer[:b.remaining]
	}
	n, err := b.ReadCloser.Read(buffer)
	b.remaining -= int64(n)
	return n, err
}

type boundedTransport struct {
	base  http.RoundTripper
	limit int64
	// bearer 只用于内网 http 地址，见 plainHTTP。
	bearer string
}

type redirectError struct{ status int }

func (redirectError) Error() string { return "模型提供方返回重定向" }

func (b boundedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if b.bearer != "" {
		request = request.Clone(request.Context())
		request.Header.Set("Authorization", "Bearer "+b.bearer)
	}
	response, err := b.base.RoundTrip(request)
	if err == nil {
		if response.StatusCode >= 300 && response.StatusCode < 400 {
			_ = response.Body.Close()
			return nil, redirectError{response.StatusCode}
		}
		response.Body = &boundedBody{ReadCloser: response.Body, remaining: b.limit}
	}
	return response, err
}

type Client struct{ Policy outbound.Policy }

// plainHTTP 判断是否使用明文 http。OpenAI 官方 SDK 拒绝经 http 发送密钥，此时改由本包在发送前附上；
// 目标由 outbound 限定为已授权的内网地址，密钥不会经明文到达公网。
func plainHTTP(baseURL string) bool {
	return !strings.HasPrefix(strings.ToLower(baseURL), "https://")
}

// outbound 返回该模型的连接策略。明文 HTTP 只能到达内网，即使允许连接公网也不例外。
func (c Client) outbound(config Config) outbound.Policy {
	policy := c.Policy
	policy.PrivateOnly = !config.AllowExternal || plainHTTP(config.BaseURL)
	policy.SkipVerify = config.SkipTLSVerify
	return policy
}

func Encode(config Config) ([]byte, error) { return json.Marshal(config) }
