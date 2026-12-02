package llm

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSystemOneDecisionUsesPinnedModelAndMeteredChoice(t *testing.T) {
	for _, kind := range []string{"jev", "laya"} {
		t.Run(kind, func(t *testing.T) {
			question := ChoiceQuestion{Instructions: "选择设备状态。", Criteria: map[string]string{"online": "在线", "offline": "离线"}}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/systemone" || r.Header.Get("Authorization") != "Bearer "+fixtureKey {
					t.Error("分类请求的目标或认证不正确")
				}
				var body struct {
					Model     string `json:"model"`
					State     string `json:"state"`
					Questions map[string]struct {
						Type string `json:"type"`
						ChoiceQuestion
					} `json:"questions"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Model != "owned-model" || body.State != "设备在线" ||
					len(body.Questions) != 1 || body.Questions["decision"].Type != "choice" || body.Questions["decision"].Criteria["online"] != "在线" {
					t.Error("未发送固定状态与选择问题", err, body)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, `{"model":"owned-model","answers":{"decision":{"type":"choice","choice":"online","confidence":0.87}},"usage":{"input_tokens":3,"output_tokens":4}}`)
			}))
			defer server.Close()
			cfg := fixtureConfig(kind, server.URL)
			cfg.Price = &Price{Currency: "USD", InputMicros: 1_000_000, OutputMicros: 2_000_000}
			result := (Client{Policy: fixturePolicy(server)}).Decide(t.Context(), cfg, "设备在线", question)
			if result.State != "succeeded" || result.Decision == nil || *result.Decision != (Decision{"online", .87}) ||
				result.Cost == nil || *result.Cost != (Cost{"USD", 11}) || result.Usage == nil || result.Usage.TotalTokens != 7 {
				t.Fatal("分类或实际用量未核对", result)
			}
		})
	}
}

func TestSystemOneDecisionRejectsUnexpectedChoicesAndReportsAbstention(t *testing.T) {
	question := ChoiceQuestion{Instructions: "选择设备状态。", Criteria: map[string]string{"online": "在线", "offline": "离线"}}
	cfg := Config{Model: "owned-model"}
	for _, tt := range []struct{ model, answer, state, code string }{
		{"wrong-model", `{"type":"choice","choice":"online","confidence":1}`, "failed", "model_revision_mismatch"},
		{"owned-model", `{"type":"choice","choice":"unsupported","confidence":1}`, "failed", "invalid_response"},
		{"owned-model", `{"type":"choice","choice":"online","confidence":1.1}`, "failed", "invalid_response"},
		{"owned-model", `{"type":"choice","choice":"online","confidence":0.1,"low_confidence":true}`, "refused", "decision_abstained"},
	} {
		body := fmt.Sprintf(`{"model":%q,"answers":{"decision":%s}}`, tt.model, tt.answer)
		result := readSystemOneResult([]byte(body), cfg, question)
		if result.State != tt.state || result.Code != tt.code || result.Decision != nil || result.Usage != nil {
			t.Errorf("错误或拒答的状态不正确：%+v", result)
		}
	}
}

func TestModelPricingKeepsUnknownUsageAndExactMicroUnits(t *testing.T) {
	price := &Price{Currency: "CNY", InputMicros: 1_500_000, OutputMicros: 2_000_000}
	if expected := (Cost{Currency: "CNY", Micros: 4}); price.Cost(&Usage{1, 1, 2}) == nil || *price.Cost(&Usage{1, 1, 2}) != expected ||
		price.Cost(nil) != nil || price.Cost(&Usage{1, 1, 1}) != nil || price.Cost(&Usage{1, -1, 0}) != nil {
		t.Fatal("费用计量没有按实际完整用量舍入")
	}
	if cost := (*Price)(nil).Cost(&Usage{1, 1, 2}); cost != nil {
		t.Fatal("没有价格的旧配置不应产生费用记录")
	}
}
