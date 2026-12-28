package llm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/responses"
	"github.com/openai/openai-go/v3/shared"
)

var errStreamEnded = errors.New("模型流式响应没有正常结束")

func openaiClient(client *http.Client, config Config) openai.Client {
	key := config.APIKey
	if plainHTTP(config.BaseURL) {
		key = "" // 由 boundedTransport 附上。
	}
	return openai.NewClient(option.WithAPIKey(key), option.WithOrganization(""), option.WithProject(""),
		option.WithBaseURL(strings.TrimRight(config.BaseURL, "/")+"/"), option.WithHTTPClient(client), option.WithMaxRetries(0))
}

func openaiStatus(err error) int {
	var api *openai.Error
	if errors.As(err, &api) {
		return api.StatusCode
	}
	return 0
}

func dataURL(image Image) string {
	return "data:" + image.MediaType + ";base64," + base64.StdEncoding.EncodeToString(image.Data)
}

func converseResponses(ctx context.Context, transport *http.Client, config Config, input Conversation) (Result, int, error) {
	params := responses.ResponseNewParams{Model: config.Model, Instructions: openai.String(input.Instructions), MaxOutputTokens: openai.Int(input.MaxTokens),
		Store: openai.Bool(false), Truncation: responses.ResponseNewParamsTruncationDisabled}
	if len(input.Messages) == 1 && len(input.Messages[0].Images) == 0 {
		params.Input.OfString = openai.String(input.Messages[0].Text)
	} else {
		for _, message := range input.Messages {
			item := responses.EasyInputMessageParam{Role: responses.EasyInputMessageRole(message.Role)}
			if len(message.Images) == 0 {
				item.Content.OfString = openai.String(message.Text)
			} else {
				for _, image := range message.Images {
					item.Content.OfInputItemContentList = append(item.Content.OfInputItemContentList, responses.ResponseInputContentUnionParam{
						OfInputImage: &responses.ResponseInputImageParam{Detail: responses.ResponseInputImageDetailAuto, ImageURL: openai.String(dataURL(image))}})
				}
				item.Content.OfInputItemContentList = append(item.Content.OfInputItemContentList, responses.ResponseInputContentParamOfInputText(message.Text))
			}
			params.Input.OfInputItemList = append(params.Input.OfInputItemList, responses.ResponseInputItemUnionParam{OfMessage: &item})
		}
	}
	if input.Schema != nil {
		switch config.StructuredOutput {
		case "":
			params.Text.Format.OfJSONSchema = &responses.ResponseFormatTextJSONSchemaConfigParam{Name: input.SchemaName, Schema: input.Schema, Strict: openai.Bool(true)}
		case OutputJSONObject:
			params.Text.Format.OfJSONObject = &shared.ResponseFormatJSONObjectParam{}
		}
	}
	if config.Effort != "" {
		params.Reasoning.Effort = shared.ReasoningEffort(config.Effort)
	}
	if input.WebSearch {
		params.Tools = []responses.ToolUnionParam{{OfWebSearch: &responses.WebSearchToolParam{Type: responses.WebSearchToolTypeWebSearch}}}
	}
	client := openaiClient(transport, config)
	if input.OnText == nil {
		response, err := client.Responses.New(ctx, params)
		if err != nil {
			return Result{}, openaiStatus(err), err
		}
		return responsesResult(response, input.WebSearch), 0, nil
	}
	stream := client.Responses.NewStreaming(ctx, params)
	defer stream.Close()
	var text strings.Builder
	for stream.Next() {
		event := stream.Current()
		switch event.Type {
		case "response.output_text.delta":
			text.WriteString(event.Delta)
			input.OnText(text.String())
		case "response.completed", "response.incomplete", "response.failed":
			return responsesResult(&event.Response, input.WebSearch), 0, nil
		}
	}
	err := stream.Err()
	if err == nil {
		err = errStreamEnded
	}
	return Result{Text: text.String()}, openaiStatus(err), err
}

func responsesResult(response *responses.Response, search bool) Result {
	out := Result{State: "succeeded", Code: "completed", ReturnedModel: response.Model, Text: response.OutputText()}
	usage := response.Usage
	if response.JSON.Usage.Valid() && usage.JSON.InputTokens.Valid() && usage.JSON.OutputTokens.Valid() && usage.JSON.TotalTokens.Valid() {
		out.Usage = &Usage{usage.InputTokens, usage.OutputTokens, usage.TotalTokens}
	}
	switch response.Status {
	case responses.ResponseStatusCompleted:
	case responses.ResponseStatusFailed:
		out.State, out.Code = "failed", "provider_unavailable"
	default:
		out.State, out.Code = "incomplete", "incomplete_output"
	}
	for _, item := range response.Output {
		switch {
		case item.Type == "message":
			for _, part := range item.Content {
				if part.Type == "refusal" {
					out.State, out.Code = "refused", "provider_refused"
				}
				for _, note := range part.Annotations {
					if note.Type == "url_citation" {
						out.Links = append(out.Links, Link{note.Title, note.URL})
					}
				}
			}
		case item.Type == "reasoning", search && item.Type == "web_search_call":
		default:
			out.State, out.Code = "failed", "unexpected_tool_call"
		}
	}
	return out
}

// chatExtras 读取各家在标准字段之外返回的搜索来源。
type chatExtras struct {
	Annotations []struct {
		Type     string `json:"type"`
		Citation Link   `json:"url_citation"`
	} `json:"annotations"`
}

type zhipuSearch struct {
	Results []struct {
		Title string `json:"title"`
		Link  string `json:"link"`
	} `json:"web_search"`
}

func chatLinks(message, body string) []Link {
	var out []Link
	var extras chatExtras
	if json.Unmarshal([]byte(message), &extras) == nil {
		for _, note := range extras.Annotations {
			if note.Type == "url_citation" {
				out = append(out, note.Citation)
			}
		}
	}
	var search zhipuSearch
	if json.Unmarshal([]byte(body), &search) == nil {
		for _, item := range search.Results {
			out = append(out, Link{item.Title, item.Link})
		}
	}
	return out
}

func converseChat(ctx context.Context, transport *http.Client, config Config, input Conversation) (Result, int, error) {
	params := openai.ChatCompletionNewParams{Model: config.Model, Messages: []openai.ChatCompletionMessageParamUnion{openai.SystemMessage(input.Instructions)}}
	for _, message := range input.Messages {
		switch {
		case message.Role == "assistant":
			params.Messages = append(params.Messages, openai.AssistantMessage(message.Text))
		case len(message.Images) == 0:
			params.Messages = append(params.Messages, openai.UserMessage(message.Text))
		default:
			parts := []openai.ChatCompletionContentPartUnionParam{}
			for _, image := range message.Images {
				parts = append(parts, openai.ImageContentPart(openai.ChatCompletionContentPartImageImageURLParam{URL: dataURL(image)}))
			}
			params.Messages = append(params.Messages, openai.UserMessage(append(parts, openai.TextContentPart(message.Text))))
		}
	}
	// 只接受 max_tokens 的兼容接口通常也不认识 store，两者一起按原生与兼容区分。
	if config.LegacyTokenField {
		params.MaxTokens = openai.Int(input.MaxTokens)
	} else {
		params.MaxCompletionTokens, params.Store = openai.Int(input.MaxTokens), openai.Bool(false)
	}
	if config.Effort != "" {
		params.ReasoningEffort = shared.ReasoningEffort(config.Effort)
	}
	if input.Schema != nil {
		switch config.StructuredOutput {
		case "":
			params.ResponseFormat.OfJSONSchema = &shared.ResponseFormatJSONSchemaParam{JSONSchema: shared.ResponseFormatJSONSchemaJSONSchemaParam{Name: input.SchemaName, Schema: input.Schema, Strict: openai.Bool(true)}}
		case OutputJSONObject:
			params.ResponseFormat.OfJSONObject = &shared.ResponseFormatJSONObjectParam{}
		}
	}
	var options []option.RequestOption
	if input.WebSearch {
		switch config.WebSearch {
		case SearchOptions:
			options = append(options, option.WithJSONSet("web_search_options", map[string]any{}))
		case SearchQwen:
			options = append(options, option.WithJSONSet("enable_search", true))
		case SearchZhipu:
			options = append(options, option.WithJSONSet("tools", []any{map[string]any{"type": "web_search",
				"web_search": map[string]any{"enable": true, "search_engine": "search_std", "search_result": true}}}))
		case SearchDeepSeek:
			options = append(options, option.WithJSONSet("tools", []any{map[string]string{"type": "deepseek_web_search"}}))
		}
	}
	client := openaiClient(transport, config)
	if input.OnText == nil {
		response, err := client.Chat.Completions.New(ctx, params, options...)
		if err != nil {
			return Result{}, openaiStatus(err), err
		}
		out := Result{State: "failed", Code: "invalid_response", ReturnedModel: response.Model}
		usage := response.Usage
		if response.JSON.Usage.Valid() && usage.JSON.PromptTokens.Valid() && usage.JSON.CompletionTokens.Valid() && usage.JSON.TotalTokens.Valid() {
			out.Usage = &Usage{usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens}
		}
		if len(response.Choices) == 1 {
			choice := response.Choices[0]
			out.Text = choice.Message.Content
			out.State, out.Code = chatOutcome(choice.FinishReason, choice.Message.Refusal != "", len(choice.Message.ToolCalls) > 0)
			out.Links = chatLinks(choice.Message.RawJSON(), response.RawJSON())
		}
		return out, 0, nil
	}
	params.StreamOptions.IncludeUsage = openai.Bool(true)
	stream := client.Chat.Completions.NewStreaming(ctx, params, options...)
	defer stream.Close()
	var text strings.Builder
	var out Result
	var reason string
	var refused, tools bool
	for stream.Next() {
		chunk := stream.Current()
		if chunk.Model != "" {
			out.ReturnedModel = chunk.Model
		}
		usage := chunk.Usage
		if chunk.JSON.Usage.Valid() && usage.JSON.PromptTokens.Valid() && usage.JSON.CompletionTokens.Valid() && usage.JSON.TotalTokens.Valid() {
			out.Usage = &Usage{usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens}
		}
		delta := ""
		if len(chunk.Choices) > 0 {
			choice := chunk.Choices[0]
			delta = choice.Delta.RawJSON()
			if choice.FinishReason != "" {
				reason = choice.FinishReason
			}
			refused, tools = refused || choice.Delta.Refusal != "", tools || len(choice.Delta.ToolCalls) > 0
			if choice.Delta.Content != "" {
				text.WriteString(choice.Delta.Content)
				input.OnText(text.String())
			}
		}
		out.Links = append(out.Links, chatLinks(delta, chunk.RawJSON())...)
	}
	out.Text = text.String()
	err := stream.Err()
	if err == nil && reason == "" {
		err = errStreamEnded
	}
	if err != nil {
		return out, openaiStatus(err), err
	}
	out.State, out.Code = chatOutcome(reason, refused, tools)
	return out, 0, nil
}

func chatOutcome(reason string, refused, tools bool) (string, string) {
	switch {
	case tools:
		return "failed", "unexpected_tool_call"
	case refused, reason == "content_filter", reason == "sensitive":
		return "refused", "provider_refused"
	case reason == "stop":
		return "succeeded", "completed"
	case reason == "length":
		return "incomplete", "incomplete_output"
	}
	return "failed", "unexpected_tool_call"
}

func openaiModels(ctx context.Context, transport *http.Client, config Config) ([]byte, int, error) {
	client := openaiClient(transport, config)
	page, err := client.Models.List(ctx)
	if err != nil {
		return nil, openaiStatus(err), err
	}
	return []byte(page.RawJSON()), 0, nil
}
