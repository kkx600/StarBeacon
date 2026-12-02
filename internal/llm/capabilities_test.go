package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestModelCapabilityChecksToolShapeAndStreamCancellation(t *testing.T) {
	cancelled := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.URL.Path != "/v1/responses" || r.Header.Get("Authorization") != "Bearer "+fixtureKey || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("能力验证没有使用配置的协议及认证")
			w.WriteHeader(400)
			return
		}
		if body["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"验证\"}\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				cancelled <- struct{}{}
			case <-time.After(3 * time.Second):
			}
			return
		}
		choice, ok := body["tool_choice"].(map[string]any)
		if !ok || choice["name"] != probeToolName || body["store"] != false {
			t.Error("工具能力验证须请求固定函数")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"owned-model","output":[{"type":"reasoning"},{"type":"function_call","name":"verify_transport","arguments":"{\"ready\":true}"}],"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}}`)
	}))
	defer server.Close()
	client, cfg := Client{Policy: fixturePolicy(server)}, fixtureConfig("openai_responses", server.URL)
	cfg.Price = &Price{Currency: "CNY", InputMicros: 1_000_000, OutputMicros: 2_000_000}
	if result := client.Probe(t.Context(), cfg, "tool"); result.State != "succeeded" || result.Text != "" || result.ReturnedModel != cfg.Model ||
		result.Cost == nil || *result.Cost != (Cost{"CNY", 7}) {
		t.Fatal("没有核对工具调用形状", result)
	}
	if result := client.Probe(t.Context(), cfg, "stream"); result.State != "succeeded" || result.Text != "" {
		t.Fatal("没有实际读取流式事件", result)
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("收到流式事件后未取消提供方请求")
	}
}
