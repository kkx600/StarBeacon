package llm

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// claudePauses 限制服务端工具暂停后的续接次数，避免一次提问无限执行。
const claudePauses = 3

func claudeClient(client *http.Client, config Config) anthropic.Client {
	// 基础地址带不带 /v1 都接受，SDK 会自行补上版本路径。
	base := strings.TrimSuffix(strings.TrimRight(config.BaseURL, "/"), "/v1")
	// 不读取进程环境中的凭据，避免把部署主机的身份用于租户请求。
	options := []option.RequestOption{option.WithoutEnvironmentDefaults(), option.WithAPIKey(config.APIKey), option.WithBaseURL(base + "/"),
		option.WithHTTPClient(client), option.WithMaxRetries(0)}
	// 部分兼容网关只认旧的密钥请求头。
	if config.APIKey != "" && !claudeOfficial(config) {
		options = append(options, option.WithHeader("X-Api-Key", config.APIKey))
	}
	return anthropic.NewClient(options...)
}

func claudeStatus(err error) int {
	var api *anthropic.Error
	if errors.As(err, &api) {
		return api.StatusCode
	}
	return 0
}

func claudeOfficial(config Config) bool {
	target, err := url.Parse(config.BaseURL)
	return err == nil && target.Hostname() == "api.anthropic.com"
}

// claudeFallback 判断能否请求服务端改派。安全分析常被分类器误判，拒答时由提供方改用推荐模型回答。
func claudeFallback(config Config) bool {
	if !claudeOfficial(config) {
		return false
	}
	for _, prefix := range []string{"claude-opus-5", "claude-sonnet-5-5", "claude-sonnet-5-6", "claude-fable-5"} {
		if strings.HasPrefix(config.Model, prefix) {
			return true
		}
	}
	return false
}

// claudeSearch 选择搜索工具版本。新版依赖 4.6 及以后的模型，兼容接口只实现了基础版本。
func claudeSearch(config Config) anthropic.BetaToolUnionParam {
	basic := !claudeOfficial(config)
	for _, old := range []string{"claude-3", "-4-0", "-4-1", "-4-5", "claude-opus-4-2", "claude-sonnet-4-2"} {
		basic = basic || strings.Contains(config.Model, old)
	}
	if basic {
		return anthropic.BetaToolUnionParam{OfWebSearchTool20250305: &anthropic.BetaWebSearchTool20250305Param{MaxUses: anthropic.Int(5)}}
	}
	return anthropic.BetaToolUnionParam{OfWebSearchTool20260318: &anthropic.BetaWebSearchTool20260318Param{MaxUses: anthropic.Int(5)}}
}

// claudeSchema 去掉该接口不接受的数值与长度约束，这些约束由业务代码在收到结果后校验。
func claudeSchema(value any) any {
	switch node := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, child := range node {
			switch key {
			case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "minItems", "maxItems":
				if _, named := child.(map[string]any); !named {
					continue
				}
			}
			out[key] = claudeSchema(child)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, child := range node {
			out[i] = claudeSchema(child)
		}
		return out
	}
	return value
}

func converseClaude(ctx context.Context, transport *http.Client, config Config, input Conversation) (Result, int, error) {
	params := anthropic.BetaMessageNewParams{Model: config.Model, MaxTokens: input.MaxTokens}
	if input.Instructions != "" {
		params.System = []anthropic.BetaTextBlockParam{{Text: input.Instructions}}
	}
	for _, message := range input.Messages {
		blocks := []anthropic.BetaContentBlockParamUnion{}
		for _, image := range message.Images {
			blocks = append(blocks, anthropic.NewBetaImageBlock(anthropic.BetaBase64ImageSourceParam{
				Data: base64.StdEncoding.EncodeToString(image.Data), MediaType: anthropic.BetaBase64ImageSourceMediaType(image.MediaType)}))
		}
		blocks = append(blocks, anthropic.NewBetaTextBlock(message.Text))
		if message.Role == "assistant" {
			params.Messages = append(params.Messages, anthropic.BetaMessageParam{OfAssistant: &anthropic.BetaAssistantMessageParam{Content: blocks}})
		} else {
			params.Messages = append(params.Messages, anthropic.NewBetaUserMessage(blocks...))
		}
	}
	if input.Schema != nil && config.StructuredOutput == "" {
		params.OutputConfig.Format = anthropic.BetaJSONOutputFormatParam{Schema: claudeSchema(input.Schema)}
	}
	if config.Effort != "" {
		params.OutputConfig.Effort = anthropic.BetaOutputConfigEffort(config.Effort)
		params.Thinking = anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &anthropic.BetaThinkingConfigAdaptiveParam{}}
	}
	if input.WebSearch {
		params.Tools = []anthropic.BetaToolUnionParam{claudeSearch(config)}
	}
	if claudeFallback(config) {
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
	}
	client := claudeClient(transport, config)
	var out Result
	var text strings.Builder
	var usage Usage
	for pause := 0; ; pause++ {
		message, err := claudeTurn(ctx, client, params, &text, input.OnText)
		out.ReturnedModel = message.Model
		if message.JSON.Usage.Valid() {
			spent := message.Usage
			usage.InputTokens += spent.InputTokens + spent.CacheCreationInputTokens + spent.CacheReadInputTokens
			usage.OutputTokens += spent.OutputTokens
			usage.TotalTokens = usage.InputTokens + usage.OutputTokens
			total := usage
			out.Usage = &total
		}
		out.Text = text.String()
		if err != nil {
			return out, claudeStatus(err), err
		}
		if input.Schema != nil {
			out.Text = ""
		}
		for _, block := range message.Content {
			if block.Type != "text" {
				continue
			}
			// 结构化结果以最后一个文本块为准。
			if input.Schema != nil {
				out.Text = block.Text
			}
			for _, note := range block.Citations {
				if note.Type == "web_search_result_location" {
					out.Links = append(out.Links, Link{note.Title, note.URL})
				}
			}
		}
		if message.StopReason == anthropic.BetaStopReasonPauseTurn && pause < claudePauses {
			params.Messages = append(params.Messages, message.ToParam())
			continue
		}
		out.State, out.Code = claudeOutcome(message.StopReason)
		return out, 0, nil
	}
}

func claudeTurn(ctx context.Context, client anthropic.Client, params anthropic.BetaMessageNewParams, text *strings.Builder, notify func(string)) (anthropic.BetaMessage, error) {
	message := anthropic.BetaMessage{}
	stream := client.Beta.Messages.NewStreaming(ctx, params)
	defer stream.Close()
	for stream.Next() {
		event := stream.Current()
		if err := message.Accumulate(event); err != nil {
			return message, err
		}
		if event.Type == "content_block_delta" && event.Delta.Type == "text_delta" && event.Delta.Text != "" {
			text.WriteString(event.Delta.Text)
			if notify != nil {
				notify(text.String())
			}
		}
	}
	if err := stream.Err(); err != nil {
		return message, err
	}
	if message.StopReason == "" {
		return message, errStreamEnded
	}
	return message, nil
}

func claudeOutcome(reason anthropic.BetaStopReason) (string, string) {
	switch reason {
	case anthropic.BetaStopReasonEndTurn, anthropic.BetaStopReasonStopSequence:
		return "succeeded", "completed"
	case anthropic.BetaStopReasonMaxTokens, anthropic.BetaStopReasonPauseTurn, anthropic.BetaStopReasonServerTimeout:
		return "incomplete", "incomplete_output"
	case anthropic.BetaStopReasonModelContextWindowExceeded:
		return "failed", "context_exceeded"
	case anthropic.BetaStopReasonRefusal:
		return "refused", "provider_refused"
	case anthropic.BetaStopReasonSchemaEnforcementFailed:
		return "failed", "capability_output_mismatch"
	}
	return "failed", "unexpected_tool_call"
}

// claudeToolProbe 只核对模型能按约定调用函数。新模型不接受强制调用，用提示要求并检查结果。
func claudeToolProbe(ctx context.Context, transport *http.Client, config Config) Result {
	defer transport.CloseIdleConnections()
	client := claudeClient(transport, config)
	schema := anthropic.BetaToolInputSchemaParam{Properties: map[string]any{"ready": map[string]any{"type": "boolean"}}, Required: []string{"ready"}}
	var text strings.Builder
	message, err := claudeTurn(ctx, client, anthropic.BetaMessageNewParams{Model: config.Model, MaxTokens: probeTokens(config),
		Messages: []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock("能力测试：调用 " + probeToolName + "，ready 为 true。必须调用这个工具，不要直接回答。"))},
		Tools:    []anthropic.BetaToolUnionParam{{OfTool: &anthropic.BetaToolParam{Name: probeToolName, Description: anthropic.String("填写固定的能力测试结果"), InputSchema: schema}}},
	}, &text, nil)
	if err != nil {
		return classify(err, claudeStatus(err), true, ctx.Err() != nil)
	}
	out := Result{State: "failed", Code: "capability_output_mismatch", ReturnedModel: message.Model}
	usage := Usage{InputTokens: message.Usage.InputTokens, OutputTokens: message.Usage.OutputTokens, TotalTokens: message.Usage.InputTokens + message.Usage.OutputTokens}
	if message.JSON.Usage.Valid() && usage.Valid() {
		out.Usage = &usage
	}
	if message.StopReason != anthropic.BetaStopReasonToolUse {
		return out
	}
	for _, block := range message.Content {
		if block.Type == "tool_use" && block.Name == probeToolName && probeAccepted(string(block.Input), "ready") {
			out.State, out.Code = "succeeded", "completed"
		}
	}
	return out
}

func claudeModels(ctx context.Context, transport *http.Client, config Config) ([]byte, int, error) {
	client := claudeClient(transport, config)
	page, err := client.Models.List(ctx, anthropic.ModelListParams{Limit: anthropic.Int(maximumCatalog)})
	if err != nil {
		return nil, claudeStatus(err), err
	}
	return []byte(page.RawJSON()), 0, nil
}
