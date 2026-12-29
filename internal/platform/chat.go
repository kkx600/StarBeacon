package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/attachment"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerChat(m *http.ServeMux) {
	// 解析附件占用内存，限制同时处理的数量。
	capacity := make(chan struct{}, 4)
	m.HandleFunc("POST /api/v1/analysis/attachments", a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		select {
		case capacity <- struct{}{}:
			defer func() { <-capacity }()
			a.uploadAttachment(w, r)
		default:
			httpapi.Fail(w, r, 429, "attachment_busy", "正在处理其他附件，请稍后重试")
		}
	}))
	m.HandleFunc("POST /api/v1/analysis/references", a.Auth.Require(true, a.attachReference))
	m.HandleFunc("GET /api/v1/analysis/attachments/{id}", a.Auth.Require(true, a.readAttachment))
	m.HandleFunc("DELETE /api/v1/analysis/attachments/{id}", a.Auth.Require(true, a.deleteAttachment))
	m.HandleFunc("PATCH /api/v1/analysis/threads/{id}", a.Auth.Require(true, a.renameThread))
	m.HandleFunc("DELETE /api/v1/analysis/threads/{id}", a.Auth.Require(true, a.deleteThread))
}

// composeChat 读取模型参数和附件，按上下文大小组织提问，并把实际带入的内容记入作业。
func (a *API) composeChat(ctx context.Context, user model.Principal, input assistant.Request, evidence *assistant.Evidence, history []assistant.Turn) (string, error) {
	provider, err := a.DB.ModelProvider(ctx, user.TenantID, input.ProviderID)
	if err != nil {
		return "", err
	}
	if provider.Revision != input.ProviderRevision {
		return "", store.ErrConflict
	}
	files, err := a.DB.PendingAttachments(ctx, user, input.Attachments)
	if err != nil {
		return "", err
	}
	prompt, info, err := assistant.ComposeChat(*evidence, input, files, history, assistant.ChatModel{ContextTokens: provider.Context(), OutputTokens: provider.MaxOutputTokens,
		Vision: provider.Vision, Search: provider.WebSearch != ""})
	if err != nil {
		return "", err
	}
	evidence.Chat = &info
	return prompt, nil
}

func (a *API) uploadAttachment(w http.ResponseWriter, r *http.Request) {
	name, err := url.PathUnescape(r.Header.Get("X-Filename"))
	if err == nil {
		name, err = replay.Filename(name)
	}
	if err != nil || r.Header.Get("Content-Type") != "application/octet-stream" {
		httpapi.Fail(w, r, 400, "invalid_attachment", "文件名无效")
		return
	}
	if r.ContentLength < 1 || r.ContentLength > attachment.MaxBytes {
		httpapi.Fail(w, r, 413, "attachment_too_large", "单个文件不能为空，也不能超过 20 MB")
		return
	}
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(2 * time.Minute))
	_ = control.SetWriteDeadline(time.Now().Add(3 * time.Minute))
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, attachment.MaxBytes))
	if err != nil {
		httpapi.Fail(w, r, 400, "invalid_attachment", "文件没有完整上传，请重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	file, err := attachment.Read(ctx, name, data)
	if err != nil {
		httpapi.Fail(w, r, 422, "attachment_unreadable", err.Error())
		return
	}
	a.saveAttachment(w, r, store.NewAttachment{Attachment: assistant.Attachment{Kind: file.Kind, Name: name, Size: int64(len(data)), Truncated: file.Truncated, Text: file.Text},
		MediaType: file.MediaType, Image: file.Image})
}

func (a *API) saveAttachment(w http.ResponseWriter, r *http.Request, item store.NewAttachment) {
	saved, err := a.DB.SaveAttachment(r.Context(), httpapi.Principal(r), item)
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 201, saved)
}

// readAttachment 返回将要发送给模型的内容，供发送前核对和在对话中查看。
func (a *API) readAttachment(w http.ResponseWriter, r *http.Request) {
	item, err := a.DB.Attachment(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		analysisFailure(w, r, err)
		return
	}
	out := struct {
		assistant.Attachment
		MediaType string `json:"media_type"`
		Text      string `json:"text,omitempty"`
		Image     string `json:"image,omitempty"`
	}{Attachment: item.Attachment, MediaType: item.MediaType, Text: item.Text}
	if item.Kind == assistant.AttachmentImage {
		out.Image = base64.StdEncoding.EncodeToString(item.Image)
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) deleteAttachment(w http.ResponseWriter, r *http.Request) {
	if err := a.DB.DeleteAttachment(r.Context(), httpapi.Principal(r), r.PathValue("id")); err != nil {
		analysisFailure(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) renameThread(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Title string `json:"title"`
	}
	if httpapi.Decode(w, r, &input) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "请填写对话名称")
		return
	}
	if err := a.DB.RenameAnalysisThread(r.Context(), httpapi.Principal(r), r.PathValue("id"), input.Title); err != nil {
		if errors.Is(err, assistant.ErrInput) {
			httpapi.Fail(w, r, 400, "invalid_request", "对话名称不能为空，最长 80 个字符")
			return
		}
		analysisFailure(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteThread(w http.ResponseWriter, r *http.Request) {
	if err := a.DB.DeleteAnalysisThread(r.Context(), httpapi.Principal(r), r.PathValue("id"), httpapi.RequestID(r)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			httpapi.Fail(w, r, 409, "analysis_active", "正在回答，请先停止再删除")
			return
		}
		analysisFailure(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type referenceInput struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	SHA256 string `json:"sha256,omitempty"`
}

// attachReference 按当前账号的权限读取平台记录，冻结成附件。之后记录变化不影响已附加的内容。
func (a *API) attachReference(w http.ResponseWriter, r *http.Request) {
	var input referenceInput
	if httpapi.Decode(w, r, &input) != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "引用的记录无效")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(45 * time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	var name, text string
	var err error
	switch input.Kind {
	case "alert":
		name, text, err = a.alertReference(ctx, user, input, httpapi.RequestID(r))
	case "incident":
		name, text, err = a.incidentReference(ctx, user, input.ID)
	case "asset":
		name, text, err = a.assetReference(ctx, user, input.ID)
	case "rule":
		name, text, err = a.ruleReference(ctx, user, input.ID)
	default:
		httpapi.Fail(w, r, 400, "invalid_request", "可以引用告警、事件、资产和规则")
		return
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, store.ErrAlertIdentity):
		httpapi.Fail(w, r, 404, "not_found", "记录不存在、已过期或内容已变化")
		return
	case err != nil:
		operationError(w, r, err)
		return
	}
	text = attachment.Clean(strings.ToValidUTF8(text, "�"))
	truncated := false
	if len(text) > attachment.MaxText {
		text, truncated = strings.ToValidUTF8(text[:attachment.MaxText], ""), true
	}
	if runes := []rune(name); len(runes) > 120 {
		name = string(runes[:120])
	}
	a.saveAttachment(w, r, store.NewAttachment{Attachment: assistant.Attachment{Kind: assistant.AttachmentPlatform, Name: name, Size: int64(len(text)), Truncated: truncated, Text: text}, MediaType: "text/plain",
		Reference: &store.Reference{Kind: input.Kind, ID: input.ID, SHA256: input.SHA256}})
}

type referenceText struct{ strings.Builder }

func (t *referenceText) line(label, value string) {
	if value = strings.Join(strings.Fields(value), " "); value != "" {
		t.WriteString(label + "：" + value + "\n")
	}
}

func endpointText(e model.Endpoint) string {
	if e.Port == 0 {
		return e.IP
	}
	return e.IP + " 端口 " + strconv.Itoa(int(e.Port))
}

func (a *API) alertReference(ctx context.Context, user model.Principal, input referenceInput, request string) (string, string, error) {
	event, err := a.ES.ReadEventSource(ctx, user.TenantID, "alerts", input.ID, input.SHA256)
	if err != nil {
		return "", "", err
	}
	var out referenceText
	out.line("告警", event.Rule.Name)
	out.line("规则编号", event.Rule.ID+" 修订 "+event.Rule.Revision)
	out.line("级别", event.Severity)
	out.line("发生时间", event.Timestamp.UTC().Format(time.RFC3339))
	out.line("探针", event.SensorID)
	out.line("源", endpointText(event.Source))
	out.line("目的", endpointText(event.Destination))
	out.line("协议", strings.Trim(event.Network.Transport+" / "+event.Network.Protocol, " /"))
	out.line("引擎动作", event.Suricata.Action)
	out.line("HTTP", strings.TrimSpace(event.HTTP.Method+" "+event.HTTP.Hostname+event.HTTP.Path))
	if sid, err := strconv.ParseUint(event.Rule.ID, 10, 32); err == nil {
		revision, _ := strconv.ParseUint(event.Rule.Revision, 10, 32)
		if rule, err := a.findRule(ctx, user.TenantID, sid, revision); err == nil && rule != nil && !rule.Builtin {
			out.WriteString("\n命中的规则原文：\n" + rule.Rule.Text + "\n")
		}
	}
	out.WriteString("\n" + a.alertConversation(ctx, user, input, request))
	return "告警 " + event.Rule.Name, out.String(), nil
}

// alertConversation 附上告警所在会话的双向内容。还原失败不影响引用，只说明原因。
func (a *API) alertConversation(ctx context.Context, user model.Principal, input referenceInput, request string) string {
	const missing = "通信内容：没有可用的原包或载荷。\n"
	if a.PacketBrowser == nil {
		return missing
	}
	browse, event, err := a.eventBrowseInput(ctx, user, "alert", input.ID, input.SHA256)
	if err != nil {
		return missing
	}
	work, cancel := context.WithTimeout(context.WithValue(ctx, eventKey{}, event), 25*time.Second)
	defer cancel()
	key := "/api/v1/packet-files/alert/" + url.PathEscape(input.ID) + "/conversation?sha256=" + input.SHA256 + "&reference"
	value, err := a.PacketBrowser.Query(work, browse, key, func(ctx context.Context, s *packetanalysis.BrowseSession) (any, error) {
		return s.Conversation(ctx, browsedEvent(ctx).At)
	})
	if err != nil {
		return "通信内容：暂时没有还原出来，可以稍后重新引用。\n"
	}
	raw, err := json.Marshal(value)
	var talk packetanalysis.Conversation
	if err != nil || json.Unmarshal(raw, &talk) != nil || len(talk.Segments) == 0 {
		return missing
	}
	if err := a.DB.AuditPacketFile(ctx, user, "pcap.conversation", "alert/"+input.ID, request); err != nil {
		return missing
	}
	var out strings.Builder
	fmt.Fprintf(&out, "通信内容（%s）：\n", strings.Join(talk.Protocols, "、"))
	for _, segment := range talk.Segments {
		side := "客户端发送"
		if segment.Server {
			side = "服务端返回"
		}
		out.WriteString("--- " + side + " ---\n")
		if message := segment.HTTP; message != nil && message.Head <= len(segment.Bytes) {
			// 头部与正文分开判断是否可读，正文是二进制时仍能看到头部。
			out.WriteString(attachment.Payload(segment.Bytes[:message.Head]))
			if body := segment.Bytes[message.Head:]; len(body) > 0 {
				out.WriteString(attachment.Payload(body))
			}
		} else {
			out.WriteString(attachment.Payload(segment.Bytes))
		}
		out.WriteString("\n")
		if out.Len() > attachment.MaxText/2 {
			out.WriteString("（其余内容过长，没有附上）\n")
			break
		}
	}
	return out.String()
}

func (a *API) incidentReference(ctx context.Context, user model.Principal, id string) (string, string, error) {
	record, err := a.DB.Incident(ctx, user, id)
	if err != nil {
		return "", "", err
	}
	var out referenceText
	out.line("事件", record.Spec.Title)
	out.line("状态", record.Spec.Status)
	out.line("级别", record.Spec.Severity)
	out.line("分类", record.Spec.Category)
	out.line("负责人", record.OwnerName)
	out.line("创建时间", record.CreatedAt.UTC().Format(time.RFC3339))
	out.WriteString("摘要：\n" + record.Spec.Summary + "\n最近说明：\n" + record.Note + "\n")
	if closure := record.Spec.Closure; closure != nil {
		out.line("结案原因", closure.Reason)
		out.line("根因", closure.RootCause)
		out.line("影响", closure.Impact)
		out.line("处置", closure.Remediation)
		out.line("验证", closure.Verification)
	}
	fmt.Fprintf(&out, "关联告警 %d 条\n", len(record.Alerts))
	for i, alert := range record.Alerts {
		if i >= 20 {
			out.WriteString("（其余告警没有列出）\n")
			break
		}
		event, err := a.ES.ReadEventSource(ctx, user.TenantID, "alerts", alert.EventID, alert.SHA256)
		if err != nil {
			fmt.Fprintf(&out, "- %s 探针 %s（告警内容已过期或无法读取）\n", alert.EventTime.UTC().Format(time.RFC3339), alert.SensorID)
			continue
		}
		fmt.Fprintf(&out, "- %s [%s] %s，%s → %s\n", event.Timestamp.UTC().Format(time.RFC3339), event.Severity, event.Rule.Name, endpointText(event.Source), endpointText(event.Destination))
	}
	return "事件 " + record.Spec.Title, out.String(), nil
}

func (a *API) assetReference(ctx context.Context, user model.Principal, id string) (string, string, error) {
	record, err := a.DB.InventoryObjectScoped(ctx, user.TenantID, "assets", id, user.AssetScope())
	if err != nil {
		return "", "", err
	}
	var fields map[string]any
	if err := json.Unmarshal(record.Data, &fields); err != nil {
		return "", "", err
	}
	raw, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return "", "", err
	}
	name, _ := fields["name"].(string)
	return "资产 " + name, "资产登记信息，更新时间 " + record.UpdatedAt.UTC().Format(time.RFC3339) + "：\n" + string(raw) + "\n", nil
}

func (a *API) ruleReference(ctx context.Context, user model.Principal, id string) (string, string, error) {
	sid, err := strconv.ParseUint(id, 10, 32)
	if err != nil || sid == 0 {
		return "", "", pgx.ErrNoRows
	}
	rule, err := a.findRule(ctx, user.TenantID, sid, 0)
	if err != nil {
		return "", "", err
	}
	if rule == nil {
		return "", "", pgx.ErrNoRows
	}
	if rule.Builtin {
		return "规则 " + rule.Rule.Message, fmt.Sprintf("规则包：%s 修订 %d\n平台内置规则，不提供原文。\n", rule.PackageName, rule.PackageRevision), nil
	}
	return "规则 " + rule.Rule.Message, fmt.Sprintf("规则包：%s 修订 %d\n规则原文：\n%s\n", rule.PackageName, rule.PackageRevision, rule.Rule.Text), nil
}
