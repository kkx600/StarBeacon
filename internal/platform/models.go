package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/triage"
)

func (a *API) registerModels(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/models/providers", a.Auth.Require(true, a.modelProviders))
	m.HandleFunc("POST /api/v1/models/providers", a.Auth.Require(true, a.saveModelProvider))
	m.HandleFunc("POST /api/v1/models/routes", a.Auth.Require(true, a.saveModelRoute))
	capacity := make(chan struct{}, 4)
	m.HandleFunc("POST /api/v1/models/providers/{id}/test", a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		select {
		case capacity <- struct{}{}:
			defer func() { <-capacity }()
			a.testModelProvider(w, r)
		default:
			httpapi.Fail(w, r, 429, "model_capacity_exceeded", "模型连接验证正在处理其他请求，请稍后重试")
		}
	}))
}
func modelFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		httpapi.Fail(w, r, 404, "not_found", "模型提供方不存在或不可访问")
	case errors.Is(err, store.ErrConflict):
		httpapi.Fail(w, r, 409, "conflict", "模型配置修订或验证状态已变化，请刷新后核对")
	case errors.Is(err, store.ErrModelQuota):
		httpapi.Fail(w, r, 429, "model_quota_exceeded", "模型请求额度或并发名额不足，请核对用量与执行记录")
	case errors.Is(err, llm.ErrConfig), errors.Is(err, outbound.ErrTarget):
		httpapi.Fail(w, r, 400, "invalid_model_config", "模型配置或连接目标无效；改变目标时需要重新配置凭据")
	case errors.Is(err, secrets.ErrUnavailable):
		httpapi.Fail(w, r, 503, "credentials_unavailable", "模型凭据密钥未配置或凭据校验失败")
	default:
		httpapi.Fail(w, r, 503, "storage_unavailable", "模型配置服务异常，请稍后重试")
	}
}
func (a *API) modelProviders(w http.ResponseWriter, r *http.Request) {
	tenant := httpapi.Principal(r).TenantID
	items, err := a.DB.ModelProviders(r.Context(), tenant)
	if err != nil {
		modelFailure(w, r, err)
		return
	}
	routes, err := a.DB.ModelRoutes(r.Context(), tenant)
	if err != nil {
		modelFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"items": items, "routes": routes, "available": a.Vault != nil, "limit": 50})
}

func (a *API) saveModelRoute(w http.ResponseWriter, r *http.Request) {
	var input store.ModelRouteChange
	if httpapi.Decode(w, r, &input) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "模型路由参数无效")
		return
	}
	result, err := a.DB.SaveModelRoute(r.Context(), httpapi.Principal(r), input, httpapi.RequestID(r))
	if err != nil {
		modelFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, result)
}
func (a *API) saveModelProvider(w http.ResponseWriter, r *http.Request) {
	var input store.ModelChange
	if httpapi.Decode(w, r, &input) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "模型提供方参数无效")
		return
	}
	item, err := a.DB.SaveModelProvider(r.Context(), httpapi.Principal(r), input, a.Vault, a.Outbound, httpapi.RequestID(r))
	if err != nil {
		modelFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, item)
}

type modelEvaluationInput struct {
	SampleID     string `json:"sample_id"`
	Observation  string `json:"observation"`
	Expected     string `json:"expected"`
	AllowContext bool   `json:"allow_context"`
}

func (a *API) testModelProvider(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Revision   int64                 `json:"expected_revision"`
		Purpose    string                `json:"purpose,omitempty"`
		Evaluation *modelEvaluationInput `json:"evaluation,omitempty"`
	}
	if httpapi.Decode(w, r, &input) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "需要提供模型配置修订")
		return
	}
	if input.Purpose == "" {
		input.Purpose = "connection"
	}
	inputHash := ""
	if input.Purpose == "domain" {
		if input.Evaluation == nil || !input.Evaluation.valid() {
			httpapi.Fail(w, r, 400, "invalid_evaluation", "请填写样本编号、观测和已核验标签，确认材料可用于评测")
			return
		}
		raw, _ := json.Marshal(input.Evaluation)
		inputHash = store.Hash(string(raw))
	} else if input.Evaluation != nil {
		httpapi.Fail(w, r, 400, "invalid_evaluation", "请选择领域评测")
		return
	}
	user := httpapi.Principal(r)
	lease, err := a.DB.StartModelProbe(r.Context(), user, r.PathValue("id"), r.Header.Get("Idempotency-Key"), input.Revision,
		input.Purpose, inputHash, a.Vault, httpapi.RequestID(r))
	if err != nil {
		modelFailure(w, r, err)
		return
	}
	if !lease.Execute {
		httpapi.JSON(w, 200, lease.Check)
		return
	}
	work, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	client := llm.Client{Policy: a.Outbound}
	var result llm.Result
	switch input.Purpose {
	case "connection":
		if lease.Config.IsDecision() {
			result = client.Decide(work, lease.Config, "业务设备的健康状态为在线。", llm.ChoiceQuestion{
				Instructions: "选择材料明示的健康状态。", Criteria: map[string]string{"online": "在线", "offline": "离线"},
			})
			if result.Decision != nil && result.Decision.Choice != "online" {
				result.State, result.Code = "failed", "capability_output_mismatch"
			}
		} else {
			result = client.Generate(work, lease.Config, "你正在执行模型连接验证。请简短回复，不调用工具。", "请回复：连接成功。", 64)
		}
	case "domain":
		result = input.Evaluation.run(work, client, lease.Config, inputHash)
	default:
		result = client.Probe(work, lease.Config, input.Purpose)
	}
	cancel()
	finish, finishStop := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer finishStop()
	check, err := a.DB.FinishModelCheck(finish, user.TenantID, lease, result)
	if err != nil {
		modelFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, check)
}

func (input modelEvaluationInput) valid() bool {
	_, expected := triage.DecisionQuestion().Criteria[input.Expected]
	return contract.ValidID(input.SampleID) && incident.Text(input.Observation, 4000, true) && input.Observation != "" && expected && input.AllowContext
}

func (input modelEvaluationInput) run(ctx context.Context, client llm.Client, cfg llm.Config, digest string) llm.Result {
	question := triage.DecisionQuestion()
	var result llm.Result
	if cfg.IsDecision() {
		result = client.Decide(ctx, cfg, input.Observation, question)
	} else {
		schema := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"choice", "confidence"}, "properties": map[string]any{
			"choice":     map[string]any{"type": "string", "enum": []string{"investigate", "routine", "insufficient"}},
			"confidence": map[string]any{"type": "number", "minimum": 0, "maximum": 1},
		}}
		instructions := question.Instructions + "选项含义：investigate 为待调查，routine 为可能的日常活动，insufficient 为证据不足。"
		result = client.GenerateJSON(ctx, cfg, instructions, input.Observation, min(cfg.MaxOutputTokens, 512), "starbeacon_domain_evaluation", schema)
		if result.State == "succeeded" {
			var answer struct {
				Choice     string   `json:"choice"`
				Confidence *float64 `json:"confidence"`
			}
			err := contract.JSONFields(result.Text, []string{"choice", "confidence"}, 1024)
			if err == nil {
				err = json.Unmarshal([]byte(result.Text), &answer)
			}
			_, known := question.Criteria[answer.Choice]
			if err != nil || !known || answer.Confidence == nil || *answer.Confidence < 0 || *answer.Confidence > 1 {
				result.State, result.Code = "failed", "capability_output_mismatch"
			} else {
				result.Decision = &llm.Decision{Choice: answer.Choice, Confidence: *answer.Confidence}
			}
		}
	}
	report := &llm.Evaluation{SampleID: input.SampleID, SHA256: digest, Expected: input.Expected}
	if result.Decision != nil {
		report.Observed = result.Decision.Choice
		report.Matched = report.Observed == report.Expected
		if !report.Matched && result.State == "succeeded" {
			result.State, result.Code = "failed", "evaluation_label_mismatch"
		}
	}
	result.Evaluation = report
	return result
}
