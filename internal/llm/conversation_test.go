package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

type fixtureCall struct {
	path   string
	header http.Header
	body   map[string]any
}

// fixtureServer 记录请求，按给定正文应答。正文以 event: 或 data: 开头时按流式返回。
func fixtureServer(t *testing.T, replies ...string) (*httptest.Server, func() []fixtureCall) {
	t.Helper()
	calls := make(chan fixtureCall, 16)
	sequence := make(chan string, len(replies))
	for _, reply := range replies {
		sequence <- reply
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := fixtureCall{path: r.URL.Path, header: r.Header.Clone()}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&call.body)
		calls <- call
		reply := <-sequence
		if strings.HasPrefix(reply, "event:") || strings.HasPrefix(reply, "data:") {
			w.Header().Set("Content-Type", "text/event-stream")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(server.Close)
	return server, func() []fixtureCall {
		var out []fixtureCall
		for {
			select {
			case call := <-calls:
				out = append(out, call)
			default:
				return out
			}
		}
	}
}

func claudeEvents(stop string, blocks ...string) string {
	var out strings.Builder
	send := func(name, data string) { fmt.Fprintf(&out, "event: %s\ndata: %s\n\n", name, data) }
	send("message_start", `{"type":"message_start","message":{"id":"msg_owned","type":"message","role":"assistant","model":"owned-model","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"cache_read_input_tokens":5,"cache_creation_input_tokens":0,"output_tokens":1}}}`)
	for i, block := range blocks {
		start, deltas, _ := strings.Cut(block, "\n")
		send("content_block_start", fmt.Sprintf(`{"type":"content_block_start","index":%d,"content_block":%s}`, i, start))
		for _, delta := range strings.Split(deltas, "\n") {
			if delta != "" {
				send("content_block_delta", fmt.Sprintf(`{"type":"content_block_delta","index":%d,"delta":%s}`, i, delta))
			}
		}
		send("content_block_stop", fmt.Sprintf(`{"type":"content_block_stop","index":%d}`, i))
	}
	send("message_delta", fmt.Sprintf(`{"type":"message_delta","delta":{"stop_reason":%q,"stop_sequence":null},"usage":{"output_tokens":7}}`, stop))
	send("message_stop", `{"type":"message_stop"}`)
	return out.String()
}

func claudeText(parts ...string) string {
	out := `{"type":"text","text":""}`
	for _, part := range parts {
		raw, _ := json.Marshal(part)
		out += "\n" + `{"type":"text_delta","text":` + string(raw) + `}`
	}
	return out
}

func TestClaudeConversationStreamsTextImagesAndSources(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "must-not-cross-tenant")
	t.Setenv("ANTHROPIC_BASE_URL", "https://127.0.0.1:1")
	cited := claudeText("端口 443", " 正常。") + "\n" + `{"type":"citations_delta","citation":{"type":"web_search_result_location","url":"https://suricata.io/","title":"Suricata","cited_text":"IDS","encrypted_index":"x"}}`
	server, calls := fixtureServer(t, claudeEvents("end_turn", `{"type":"server_tool_use","id":"srv_1","name":"web_search","input":{}}`, cited))
	cfg := fixtureConfig(KindClaude, server.URL)
	cfg.Vision, cfg.WebSearch, cfg.Effort = true, SearchBuiltin, "low"
	var seen []string
	result := (Client{Policy: fixturePolicy(server)}).Converse(t.Context(), cfg, Conversation{Instructions: "分析", MaxTokens: 200, WebSearch: true, OnText: func(text string) { seen = append(seen, text) },
		Messages: []Message{{Role: "user", Text: "上一问"}, {Role: "assistant", Text: "上一答"}, {Role: "user", Text: "看图", Images: []Image{{"image/png", []byte("png")}}}}})
	if result.State != "succeeded" || result.Text != "端口 443 正常。" || result.Usage == nil || *result.Usage != (Usage{15, 7, 22}) || len(result.Links) != 1 || result.Links[0].URL != "https://suricata.io/" {
		t.Fatalf("Claude 流式结果错误：%+v", result)
	}
	if !slices.Equal(seen, []string{"端口 443", "端口 443 正常。"}) {
		t.Fatal("没有逐段交付文本", seen)
	}
	call := calls()[0]
	if call.path != "/v1/messages" || call.header.Get("X-Api-Key") != fixtureKey || call.header.Get("Authorization") != "Bearer "+fixtureKey || call.body["stream"] != true || call.body["max_tokens"] != float64(200) {
		t.Fatal("Claude 请求身份或参数错误", call.path, call.body)
	}
	messages := call.body["messages"].([]any)
	last := messages[2].(map[string]any)["content"].([]any)
	if len(messages) != 3 || messages[1].(map[string]any)["role"] != "assistant" || last[0].(map[string]any)["type"] != "image" || last[1].(map[string]any)["text"] != "看图" {
		t.Fatal("多轮消息或图片顺序错误", messages)
	}
	// 非官方地址使用基础版搜索工具，也不请求提供方改派。
	if tool := call.body["tools"].([]any)[0].(map[string]any); tool["type"] != "web_search_20250305" || call.body["fallbacks"] != nil || call.body["output_config"].(map[string]any)["effort"] != "low" {
		t.Fatal("搜索工具版本或思考强度错误", call.body)
	}
}

func TestClaudeOfficialEndpointSelectsCurrentToolsAndFallback(t *testing.T) {
	for model, want := range map[string]struct {
		tool     string
		fallback bool
	}{
		"claude-opus-5-6":  {"web_search_20260318", true},
		"claude-haiku-5-5": {"web_search_20260318", false},
		"claude-haiku-4-5": {"web_search_20250305", false},
	} {
		cfg := Config{BaseURL: "https://api.anthropic.com", Model: model}
		raw, err := json.Marshal(claudeSearch(cfg))
		if err != nil || !strings.Contains(string(raw), want.tool) || claudeFallback(cfg) != want.fallback {
			t.Fatal("模型与搜索工具或改派设置不匹配", model, string(raw), err)
		}
	}
}

func TestClaudeResumesPausedToolsAndClassifiesStops(t *testing.T) {
	server, calls := fixtureServer(t, claudeEvents("pause_turn", claudeText("前半")), claudeEvents("end_turn", claudeText("后半")))
	cfg := fixtureConfig(KindClaude, server.URL+"/v1")
	cfg.BaseURL = server.URL + "/v1"
	cfg.WebSearch = SearchBuiltin
	result := (Client{Policy: fixturePolicy(server)}).Converse(t.Context(), cfg, Conversation{Instructions: "分析", MaxTokens: 200, WebSearch: true, Messages: []Message{{Role: "user", Text: "继续"}}})
	made := calls()
	if result.State != "succeeded" || result.Text != "前半后半" || *result.Usage != (Usage{30, 14, 44}) || len(made) != 2 || made[1].path != "/v1/messages" || len(made[1].body["messages"].([]any)) != 2 {
		t.Fatalf("暂停后没有续接：%+v", result)
	}
	for stop, want := range map[string][2]string{"max_tokens": {"incomplete", "incomplete_output"}, "refusal": {"refused", "provider_refused"}, "tool_use": {"failed", "unexpected_tool_call"},
		"model_context_window_exceeded": {"failed", "context_exceeded"}, "schema_enforcement_failed": {"failed", "capability_output_mismatch"}} {
		server, _ := fixtureServer(t, claudeEvents(stop, claudeText("片段")))
		result := (Client{Policy: fixturePolicy(server)}).Generate(t.Context(), fixtureConfig(KindClaude, server.URL), "分析", "问题", 64)
		if result.State != want[0] || result.Code != want[1] || result.Text != "" {
			t.Fatal("停止原因归类错误", stop, result)
		}
	}
}

func TestClaudeStructuredOutputDropsUnsupportedKeywords(t *testing.T) {
	schema := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"score"}, "properties": map[string]any{
		"score": map[string]any{"type": "number", "minimum": 0, "maximum": 1}, "minimum": map[string]any{"type": "array", "maxItems": 3, "items": map[string]any{"type": "string"}}}}
	server, calls := fixtureServer(t, claudeEvents("end_turn", claudeText(`{"score":1}`)))
	result := (Client{Policy: fixturePolicy(server)}).GenerateJSON(t.Context(), fixtureConfig(KindClaude, server.URL), "输出", "材料", 64, "owned", schema)
	if result.State != "succeeded" || result.Text != `{"score":1}` {
		t.Fatal(result)
	}
	raw, _ := json.Marshal(calls()[0].body["output_config"])
	if strings.Contains(string(raw), "maxItems") || strings.Contains(string(raw), `"maximum"`) || !strings.Contains(string(raw), `"minimum":{`) || !strings.Contains(string(raw), `"json_schema"`) {
		t.Fatal("结构约束转换错误", string(raw))
	}
}

func chatChunks(parts ...string) string {
	var out strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&out, "data: %s\n\n", part)
	}
	return out.String() + "data: [DONE]\n\n"
}

func TestChatDialectsAndStreaming(t *testing.T) {
	reply := chatChunks(`{"model":"owned-model","choices":[{"index":0,"delta":{"role":"assistant","content":"来自"}}]}`,
		`{"model":"owned-model","web_search":[{"title":"公告","link":"https://example.com/a"},{"title":"脚本","link":"javascript:alert(1)"}],"choices":[{"index":0,"delta":{"content":"搜索"},"finish_reason":"stop"}]}`,
		`{"model":"owned-model","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}`)
	for style, check := range map[string]func(map[string]any) bool{
		SearchQwen:    func(body map[string]any) bool { return body["enable_search"] == true },
		SearchOptions: func(body map[string]any) bool { return body["web_search_options"] != nil },
		SearchZhipu: func(body map[string]any) bool {
			return body["tools"].([]any)[0].(map[string]any)["type"] == "web_search"
		},
		SearchDeepSeek: func(body map[string]any) bool {
			return body["tools"].([]any)[0].(map[string]any)["type"] == "deepseek_web_search"
		},
	} {
		server, calls := fixtureServer(t, reply)
		cfg := fixtureConfig(KindChat, server.URL)
		cfg.WebSearch, cfg.LegacyTokenField, cfg.Vision, cfg.Effort = style, true, true, "high"
		parts := 0
		result := (Client{Policy: fixturePolicy(server)}).Converse(t.Context(), cfg, Conversation{Instructions: "分析", MaxTokens: 128, WebSearch: true, OnText: func(string) { parts++ },
			Messages: []Message{{Role: "user", Text: "问"}, {Role: "assistant", Text: "答"}, {Role: "user", Text: "看图", Images: []Image{{"image/png", []byte("png")}}}}})
		if result.State != "succeeded" || result.Text != "来自搜索" || parts != 2 || result.Usage == nil || result.Usage.TotalTokens != 7 || len(result.Links) != 1 || result.Links[0].Title != "公告" {
			t.Fatalf("兼容接口流式结果错误 %s：%+v", style, result)
		}
		body := calls()[0].body
		if !check(body) || body["max_tokens"] != float64(128) || body["max_completion_tokens"] != nil || body["store"] != nil || body["reasoning_effort"] != "high" {
			t.Fatal("兼容接口参数错误", style, body)
		}
		content := body["messages"].([]any)[3].(map[string]any)["content"].([]any)
		if content[0].(map[string]any)["image_url"].(map[string]any)["url"] != "data:image/png;base64,cG5n" {
			t.Fatal("图片没有按数据地址发送", content)
		}
	}
}

func TestResponsesStreamingSearchAndImages(t *testing.T) {
	final := fixtureResponse(KindResponses)
	final["output"] = []any{map[string]any{"type": "web_search_call", "id": "ws", "status": "completed"}, map[string]any{"type": "message", "role": "assistant", "id": "m", "status": "completed",
		"content": []any{map[string]any{"type": "output_text", "text": "完整回答", "annotations": []any{map[string]any{"type": "url_citation", "url": "https://example.com/", "title": "", "start_index": 0, "end_index": 1}}}}}}
	raw, _ := json.Marshal(final)
	reply := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"完整\"}\n\ndata: {\"type\":\"response.completed\",\"response\":" + string(raw) + "}\n\n"
	server, calls := fixtureServer(t, reply)
	cfg := fixtureConfig(KindResponses, server.URL)
	cfg.Vision, cfg.WebSearch, cfg.Effort = true, SearchBuiltin, "medium"
	partial := ""
	result := (Client{Policy: fixturePolicy(server)}).Converse(t.Context(), cfg, Conversation{Instructions: "分析", MaxTokens: 128, WebSearch: true, OnText: func(text string) { partial = text },
		Messages: []Message{{Role: "user", Text: "看图", Images: []Image{{"image/jpeg", []byte("jpg")}}}}})
	if result.State != "succeeded" || result.Text != "完整回答" || partial != "完整" || len(result.Links) != 1 || result.Links[0].Title != "example.com" {
		t.Fatalf("Responses 流式结果错误：%+v", result)
	}
	body := calls()[0].body
	content := body["input"].([]any)[0].(map[string]any)["content"].([]any)
	if content[0].(map[string]any)["type"] != "input_image" || content[1].(map[string]any)["text"] != "看图" || body["tools"].([]any)[0].(map[string]any)["type"] != "web_search" || body["reasoning"].(map[string]any)["effort"] != "medium" {
		t.Fatal("Responses 图片、搜索或思考参数错误", body)
	}
}

func TestInterruptedStreamKeepsPartialTextAsUncertain(t *testing.T) {
	for kind, reply := range map[string]string{
		KindResponses: "data: {\"type\":\"response.output_text.delta\",\"delta\":\"半句\"}\n\n",
		KindChat:      "data: {\"model\":\"owned-model\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"半句\"}}]}\n\n",
		KindClaude:    strings.Split(claudeEvents("end_turn", claudeText("半句")), "event: content_block_stop")[0],
	} {
		server, _ := fixtureServer(t, reply, reply)
		client := Client{Policy: fixturePolicy(server)}
		input := Conversation{Instructions: "分析", MaxTokens: 64, Messages: []Message{{Role: "user", Text: "问"}}, OnText: func(string) {}}
		if result := client.Converse(t.Context(), fixtureConfig(kind, server.URL), input); result.State != "uncertain" || result.Text != "半句" {
			t.Fatalf("中断的流式响应处理错误 %s：%+v", kind, result)
		}
	}
}

func TestStructuredOutputModesForCompatibleProviders(t *testing.T) {
	for _, mode := range []string{OutputJSONObject, OutputPrompt} {
		for _, kind := range []string{KindResponses, KindChat} {
			value := fixtureResponse(kind)
			raw, _ := json.Marshal(value)
			fenced, _ := json.Marshal("```json\n{\"ready\":true}\n```")
			server, calls := fixtureServer(t, strings.ReplaceAll(string(raw), `"连接成功。"`, string(fenced)))
			cfg := fixtureConfig(kind, server.URL)
			cfg.StructuredOutput = mode
			result := (Client{Policy: fixturePolicy(server)}).Probe(t.Context(), cfg, "structured")
			if result.State != "succeeded" {
				t.Fatal("兼容写法的结构化输出未通过", mode, kind, result)
			}
			body, _ := json.Marshal(calls()[0].body)
			if strings.Contains(string(body), "json_schema") || strings.Contains(string(body), OutputJSONObject) != (mode == OutputJSONObject) || !strings.Contains(string(body), "JSON Schema") {
				t.Fatal("结构化输出写法错误", mode, string(body))
			}
		}
	}
	for text, want := range map[string]string{"```\n{}\n```": "{}", "{}": "{}", "``````": "", "```json {}": "```json {}"} {
		if got := unfence(text); got != want {
			t.Fatal("代码块去除错误", text, got)
		}
	}
}

func TestCapabilitiesValidationAndContextBudget(t *testing.T) {
	config := fixtureConfig(KindChat, "https://models.example")
	for name, change := range map[string]func(*Config){
		"过小上下文":        func(c *Config) { c.ContextTokens = 4095 },
		"输出占满上下文":      func(c *Config) { c.ContextTokens, c.MaxOutputTokens = 8192, 8000 },
		"未知搜索":         func(c *Config) { c.WebSearch = "owned" },
		"协议与搜索不符":      func(c *Config) { c.WebSearch = SearchBuiltin },
		"没有搜索却默认联网":    func(c *Config) { c.SearchByDefault = true },
		"未知思考强度":       func(c *Config) { c.Effort = "extreme" },
		"未知结构化写法":      func(c *Config) { c.StructuredOutput = "xml" },
		"Claude 用对象模式": func(c *Config) { c.Kind, c.StructuredOutput = KindClaude, OutputJSONObject },
		"旧字段用于其他协议":    func(c *Config) { c.Kind, c.LegacyTokenField = KindResponses, true },
		"分类接口识别图片":     func(c *Config) { c.Kind, c.Vision = "jev", true },
	} {
		invalid := config
		change(&invalid)
		if invalid.Validate(outbound.Policy{}) == nil {
			t.Fatal("无效能力配置被接受", name)
		}
	}
	client := Client{}
	ask := func(cfg Config, input Conversation) string {
		return client.Converse(context.Background(), cfg, input).Code
	}
	user := []Message{{Role: "user", Text: "问"}}
	for name, input := range map[string]Conversation{
		"没有消息":     {MaxTokens: 64},
		"以回答结尾":    {MaxTokens: 64, Messages: []Message{{Role: "assistant", Text: "答"}}},
		"未知角色":     {MaxTokens: 64, Messages: []Message{{Role: "system", Text: "x"}, user[0]}},
		"不支持图片":    {MaxTokens: 64, Messages: []Message{{Role: "user", Text: "图", Images: []Image{{"image/png", nil}}}}},
		"不支持联网":    {MaxTokens: 64, Messages: user, WebSearch: true},
		"指令含空字符":   {MaxTokens: 64, Messages: user, Instructions: "a\x00"},
		"只有名称没有结构": {MaxTokens: 64, Messages: user, SchemaName: "owned"},
	} {
		if code := ask(config, input); code != "invalid_config" {
			t.Fatal("无效输入未在发送前拒绝", name, code)
		}
	}
	if code := ask(config, Conversation{MaxTokens: 64, Messages: []Message{{Role: "user", Text: strings.Repeat("字", 32768)}}}); code != "context_exceeded" {
		t.Fatal("超出上下文未提示", code)
	}
	if EstimateTokens("") != 0 || EstimateTokens("abcd") != 2 || EstimateTokens("中文ab") != 3 {
		t.Fatal("估算规则改变")
	}
}

func TestCatalogReadsOptionalCapabilities(t *testing.T) {
	server, calls := fixtureServer(t,
		`{"object":"list","data":[{"id":"b","context_length":131072,"supports_image_in":true},{"id":"a","name":"模型甲","max_model_len":32768,"architecture":{"input_modalities":["text"]}},{"id":"bad\n"},{"id":"c"}]}`,
		`{"data":[{"id":"claude-opus-5-6","type":"model","display_name":"Claude Opus 5.6","max_input_tokens":1000000,"max_tokens":128000,"capabilities":{"image_input":{"supported":true}}}],"has_more":false}`,
		`{"object":"list"}`)
	client := Client{Policy: fixturePolicy(server)}
	models, result := client.Catalog(t.Context(), fixtureConfig(KindChat, server.URL))
	if result.State != "succeeded" || len(models) != 3 || models[0].ID != "a" || models[0].Name != "模型甲" || models[0].ContextTokens != 32768 || *models[0].Vision || !*models[1].Vision || models[2].Vision != nil {
		t.Fatalf("模型列表解析错误：%+v %+v", models, result)
	}
	models, result = client.Catalog(t.Context(), fixtureConfig(KindClaude, server.URL))
	if result.State != "succeeded" || len(models) != 1 || models[0].ContextTokens != 1000000 || models[0].MaxOutputTokens != 128000 || !*models[0].Vision || models[0].Name != "Claude Opus 5.6" {
		t.Fatalf("Claude 模型列表解析错误：%+v %+v", models, result)
	}
	if _, result = client.Catalog(t.Context(), fixtureConfig(KindResponses, server.URL)); result.Code != "invalid_response" {
		t.Fatal("缺少列表的响应被接受", result)
	}
	if made := calls(); made[0].path != "/v1/models" || made[0].header.Get("Authorization") != "Bearer "+fixtureKey || made[1].path != "/v1/models" || made[1].header.Get("X-Api-Key") != fixtureKey {
		t.Fatal("模型列表请求身份或路径错误")
	}
	if _, result = client.Catalog(t.Context(), fixtureConfig("jev", server.URL)); result.Code != "invalid_config" {
		t.Fatal("分类接口没有模型列表", result)
	}
}

func TestVisionSearchAndClaudeProbes(t *testing.T) {
	answer := func(kind, text string) string {
		raw, _ := json.Marshal(fixtureResponse(kind))
		return strings.ReplaceAll(string(raw), "连接成功。", text)
	}
	server, _ := fixtureServer(t, answer(KindChat, "红色"), answer(KindChat, "蓝色"), answer(KindChat, "没有来源"), answer(KindChat, "接口已接受"))
	client, cfg := Client{Policy: fixturePolicy(server)}, fixtureConfig(KindChat, server.URL)
	cfg.Vision, cfg.WebSearch = true, SearchDeepSeek
	if result := client.Probe(t.Context(), cfg, "vision"); result.State != "succeeded" {
		t.Fatal("图片识别验证未通过", result)
	}
	if result := client.Probe(t.Context(), cfg, "vision"); result.Code != "capability_output_mismatch" {
		t.Fatal("答错颜色仍判定通过", result)
	}
	if result := client.Probe(t.Context(), cfg, "search"); result.Code != "search_source_missing" {
		t.Fatal("没有来源仍判定联网成功", result)
	}
	cfg.WebSearch = SearchQwen
	if result := client.Probe(t.Context(), cfg, "search"); result.State != "succeeded" {
		t.Fatal(result)
	}
	tool := `{"type":"tool_use","id":"t1","name":"verify_transport","input":{}}` + "\n" + `{"type":"input_json_delta","partial_json":"{\"ready\":true}"}`
	server, _ = fixtureServer(t, claudeEvents("end_turn", claudeText("验证成功")), claudeEvents("tool_use", tool), claudeEvents("end_turn", claudeText("没有调用")))
	client, cfg = Client{Policy: fixturePolicy(server)}, fixtureConfig(KindClaude, server.URL)
	if result := client.Probe(t.Context(), cfg, "stream"); result.State != "succeeded" {
		t.Fatal("流式验证未通过", result)
	}
	if result := client.Probe(t.Context(), cfg, "tool"); result.State != "succeeded" || result.Usage == nil {
		t.Fatal("工具验证未通过", result)
	}
	if result := client.Probe(t.Context(), cfg, "tool"); result.Code != "capability_output_mismatch" {
		t.Fatal("没有调用工具仍判定通过", result)
	}
}
