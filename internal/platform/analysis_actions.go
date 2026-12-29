package platform

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
)

// actionInput 是用户确认时补充的内容：封禁使用的设备，以及报告的时区。
type actionInput struct {
	SensorID     string `json:"sensor_id"`
	ConnectorID  string `json:"connector_id"`
	ConfigSHA256 string `json:"config_sha256"`
	Timezone     string `json:"timezone"`
}

// executeAnalysisAction 以当前账号的身份执行一条操作建议，权限、审批和校验与在对应页面手动操作相同。
func (a *API) executeAnalysisAction(w http.ResponseWriter, r *http.Request) {
	var input actionInput
	ordinal, err := strconv.Atoi(r.PathValue("ordinal"))
	if err != nil || httpapi.Decode(w, r, &input) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "操作建议或设备参数无效")
		return
	}
	user := httpapi.Principal(r)
	job, err := a.DB.AnalysisJob(r.Context(), user, r.PathValue("id"))
	if err == nil && (job.Answer == nil || ordinal < 0 || ordinal >= len(job.Answer.Actions)) {
		err = pgx.ErrNoRows
	}
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	if at := slices.IndexFunc(job.Executed, func(v assistant.ActionResult) bool { return v.Ordinal == ordinal }); at >= 0 {
		httpapi.JSON(w, 200, job.Executed[at])
		return
	}
	if job.FinishedAt == nil || time.Since(*job.FinishedAt) > assistant.ActionLifetime {
		httpapi.Fail(w, r, 409, "action_expired", "这条建议已经超过 24 小时，请重新提问")
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 20*time.Second)
	defer stop()
	kind, object, failure, err := a.runAction(ctx, user, job, ordinal, input, httpapi.RequestID(r))
	if err != nil {
		failure(w, r, err)
		return
	}
	result, err := a.DB.RecordAnalysisAction(ctx, user, job.ID, ordinal, kind, object)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, result)
}

type failureWriter func(http.ResponseWriter, *http.Request, error)

func (a *API) runAction(ctx context.Context, user model.Principal, job assistant.Job, ordinal int, input actionInput, request string) (string, string, failureWriter, error) {
	action := job.Answer.Actions[ordinal]
	// 固定的请求键使重复确认只执行一次。
	key := "assistant_" + store.Hash(job.ID + "/" + strconv.Itoa(ordinal))[:40]
	switch action.Kind {
	case assistant.AssessAlert:
		id, err := a.assessFromAssistant(ctx, user, job, action, key, request)
		return "assessment", id, assessmentFailure, err
	case assistant.CreateIncident:
		reference, err := a.alertOf(ctx, user, action.Record)
		if err != nil {
			return "", "", incidentFailure, err
		}
		create := incident.Create{Spec: incident.Spec{Title: action.Title, Category: "network_intrusion", Severity: action.Severity, Status: "open", Summary: action.Reason, OwnerID: user.ID},
			Alerts: []incident.AlertRef{{EventID: reference.ID, SHA256: reference.SHA256}}}
		record, err := a.openIncident(ctx, user, key, create, request)
		return "incident", record.ID, incidentFailure, err
	case assistant.BlockIP:
		if len(a.Signer) == 0 {
			return "", "", responseFailure, problem{status: 503, code: "signer_unavailable", message: "平台任务签名密钥未配置"}
		}
		id, err := a.DB.CreateResponseTask(ctx, user, input.SensorID, key, response.Request{Kind: "response.block", Intent: response.Intent{
			ConnectorID: input.ConnectorID, ConfigSHA256: input.ConfigSHA256, TargetIP: action.TargetIP, TTLSeconds: action.Minutes * 60, Reason: action.Reason}}, a.Signer)
		if err == nil && a.Wakeup != nil {
			a.Wakeup.Notify(user.TenantID, input.SensorID)
		}
		kind, _, _ := strings.Cut(id, "_")
		return kind, id, responseFailure, err
	case assistant.CreateReport:
		provider, err := a.DB.ModelProvider(ctx, user.TenantID, job.Request.ProviderID)
		if err != nil {
			return "", "", analysisFailure, err
		}
		report := assistant.Request{Kind: action.Period, Period: action.Date, Timezone: input.Timezone, ProviderID: provider.ID, ProviderRevision: provider.Revision, AllowContext: true}
		report, err = report.Normalize(time.Now())
		if err != nil {
			return "", "", analysisFailure, problem{status: 400, code: "invalid_period", message: "报告周期无效或还没有结束，请重新提问并说明周期"}
		}
		created, _, err := a.submitAnalysis(ctx, user, report, key, request)
		return "report", created.ID, analysisFailure, err
	}
	return "", "", analysisFailure, assistant.ErrInput
}

func (a *API) alertOf(ctx context.Context, user model.Principal, record string) (store.Reference, error) {
	item, err := a.DB.Attachment(ctx, user, record)
	if err != nil {
		return store.Reference{}, err
	}
	if item.Reference == nil || item.Reference.Kind != "alert" {
		return store.Reference{}, problem{status: 409, code: "record_not_alert", message: "建议引用的记录不是告警，请引用告警后重新提问"}
	}
	return *item.Reference, nil
}

// assessFromAssistant 在现有研判的基础上登记结论。误报结案，其余转为调查中。
func (a *API) assessFromAssistant(ctx context.Context, user model.Principal, job assistant.Job, action assistant.Action, key, request string) (string, error) {
	reference, err := a.alertOf(ctx, user, action.Record)
	if err != nil {
		return "", err
	}
	source, err := a.ES.ReadAlertEvidence(ctx, user.TenantID, reference.ID, reference.SHA256)
	if err != nil {
		return "", err
	}
	current, err := a.DB.AlertAssessment(ctx, user, reference.ID, reference.SHA256)
	if err != nil {
		return "", err
	}
	spec := assessment.Spec{Status: "investigating", Verdict: action.Verdict, Outcome: "unknown", Note: action.Reason, Evidence: []string{"智能对话 " + job.ID}}
	if action.Verdict == "false_positive" {
		spec.Status = "closed"
	}
	_, err = a.DB.SaveVerifiedAlertAssessment(ctx, user, source, key, assessment.Change{ExpectedRevision: current.Revision, Spec: spec}, request)
	return reference.ID, err
}
