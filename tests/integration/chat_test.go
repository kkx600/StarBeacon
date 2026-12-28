//go:build integration

package integration

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/store"
)

// verifyChatAttachments 核对附件从上传、发送、追问到删除的完整过程，以及账号之间的隔离。
func verifyChatAttachments(t *testing.T, a, other, viewer *liveHTTP, saved llm.Provider, config llm.Config, input assistant.Request,
	wait func(string) assistant.Job, started chan struct{}, requests *atomic.Value) {
	t.Helper()
	var note store.AttachmentRecord
	a.request("POST", "/analysis/attachments", "", []byte("防火墙日志：拒绝 192.0.2.9 访问 443 端口\n"), &note, 201)
	if note.Kind != assistant.AttachmentText || note.Tokens < 10 || note.Name != "capture.pcap" {
		t.Fatal("文本附件解析错误", note)
	}
	var picture bytes.Buffer
	require(t, png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 8, 8))))
	var photo store.AttachmentRecord
	a.request("POST", "/analysis/attachments", "", picture.Bytes(), &photo, 201)
	if photo.Kind != assistant.AttachmentImage || photo.MediaType != "image/png" {
		t.Fatal("图片附件解析错误", photo)
	}
	a.request("POST", "/analysis/attachments", "", []byte("%PDF-1.7 owned"), nil, 422)
	a.request("POST", "/analysis/attachments", "", []byte{0, 1, 2, 3, 0, 0, 9, 8}, nil, 422)
	viewer.request("POST", "/analysis/attachments", "", []byte("只读账号"), nil, 403)
	var content struct {
		Text  string `json:"text"`
		Image string `json:"image"`
	}
	a.request("GET", "/analysis/attachments/"+note.ID, "", nil, &content, 200)
	if !strings.Contains(content.Text, "192.0.2.9") {
		t.Fatal("附件正文不能核对", content)
	}
	other.request("GET", "/analysis/attachments/"+note.ID, "", nil, nil, 404)
	other.request("DELETE", "/analysis/attachments/"+note.ID, "", nil, nil, 404)

	question := input
	question.ThreadID, question.ParentID, question.Question = "", "", "分析这份日志"
	question.Attachments = []string{note.ID, photo.ID}
	a.request("POST", "/analysis/jobs", "vision_missing", question, nil, 400)
	question.Attachments = []string{note.ID}
	question.WebSearch = true
	a.request("POST", "/analysis/jobs", "search_missing", question, nil, 400)
	question.WebSearch = false
	other.request("POST", "/analysis/jobs", "foreign_attachment", question, nil, 409)
	var job assistant.Job
	a.request("POST", "/analysis/jobs", "attachment_chat", question, &job, 202)
	job = wait(job.ID)
	if job.State != "succeeded" || len(job.Evidence.Chat.Attachments) != 1 || job.Evidence.Chat.Attachments[0].Sent != note.Tokens || !strings.Contains(requests.Load().(string), "拒绝 192.0.2.9") {
		t.Fatal("附件没有随问题发送", job.Evidence.Chat, job.Result)
	}
	// 同一附件不能用于另一次提问，已发送后也不能单独删除。
	a.request("POST", "/analysis/jobs", "attachment_reused", question, nil, 409)
	a.request("DELETE", "/analysis/attachments/"+note.ID, "", nil, nil, 404)
	follow := input
	follow.ThreadID, follow.ParentID, follow.Question = job.Request.ThreadID, job.ID, "再说明一下"
	a.request("POST", "/analysis/jobs", "attachment_follow", follow, &job, 202)
	job = wait(job.ID)
	if job.State != "succeeded" || !strings.Contains(requests.Load().(string), "拒绝 192.0.2.9") {
		t.Fatal("追问没有带上此前的附件", job.Evidence.Chat)
	}

	// 停止生成时保留已经显示的内容。
	stop := input
	stop.ThreadID, stop.ParentID, stop.Question = "", "", "中途停止"
	var stopped assistant.Job
	a.request("POST", "/analysis/jobs", "partial_stop", stop, &stopped, 202)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("流式请求没有开始")
	}
	a.request("POST", "/analysis/jobs/"+stopped.ID+"/cancel", "", struct{}{}, nil, 200)
	stopped = wait(stopped.ID)
	if stopped.State != "uncertain" || stopped.Answer == nil || !strings.Contains(stopped.Answer.Text, "443 端口") {
		t.Fatal("停止后丢失已生成的内容", stopped.State, stopped.Answer)
	}

	path := "/analysis/threads/" + job.Request.ThreadID
	other.request("PATCH", path, "", map[string]string{"title": "越权"}, nil, 404)
	a.request("PATCH", path, "", map[string]string{"title": "  "}, nil, 400)
	a.request("PATCH", path, "", map[string]string{"title": "防火墙  日志"}, nil, 204)
	var talk store.AnalysisConversation
	a.request("GET", path, "", nil, &talk, 200)
	if talk.Title != "防火墙 日志" || len(talk.Jobs) != 2 {
		t.Fatal("对话改名或内容错误", talk.Title, len(talk.Jobs))
	}
	other.request("DELETE", path, "", nil, nil, 404)
	a.request("DELETE", path, "", nil, nil, 204)
	a.request("GET", path, "", nil, nil, 404)
	a.request("GET", "/analysis/jobs/"+job.ID, "", nil, nil, 404)
	a.request("GET", "/analysis/attachments/"+note.ID, "", nil, nil, 404)
	a.request("DELETE", "/analysis/attachments/"+photo.ID, "", nil, nil, 204)

	a.request("POST", "/analysis/references", "", map[string]string{"kind": "rule", "id": "4294967295"}, nil, 404)
	a.request("POST", "/analysis/references", "", map[string]string{"kind": "asset", "id": "missing"}, nil, 404)
	a.request("POST", "/analysis/references", "", map[string]string{"kind": "incident", "id": "missing"}, nil, 404)
	a.request("POST", "/analysis/references", "", map[string]string{"kind": "user", "id": "missing"}, nil, 400)
	viewer.request("POST", "/analysis/references", "", map[string]string{"kind": "rule", "id": "1"}, nil, 403)

	// 图片识别需要在模型配置中开启，开启后图片以数据地址发送。
	vision := config
	vision.Vision, vision.APIKey = true, "owned-analysis-key"
	var provider llm.Provider
	a.request("POST", "/models/providers", "", store.ModelChange{ID: "provider_vision", Config: vision, ReplaceKey: true}, &provider, 200)
	if !provider.Vision || provider.Context() != 32768 {
		t.Fatal("模型能力没有保存", provider)
	}
	a.request("POST", "/analysis/attachments", "", picture.Bytes(), &photo, 201)
	look := input
	look.ProviderID, look.ProviderRevision = provider.ID, provider.Revision
	look.ThreadID, look.ParentID, look.Question, look.Attachments = "", "", "看图", []string{photo.ID}
	a.request("POST", "/analysis/jobs", "vision_chat", look, &job, 202)
	job = wait(job.ID)
	if job.State != "succeeded" || !strings.Contains(requests.Load().(string), "data:image/png;base64,"+base64.StdEncoding.EncodeToString([]byte("\x89PNG"))[:5]) {
		t.Fatal("图片没有发送给模型", job.Result)
	}
	// 移除后不再列出，也不能提问；历史对话仍可查看，编号不能重新使用。
	path = "/models/providers/" + provider.ID
	a.request("DELETE", path+"?revision=2", "", nil, nil, 409)
	other.request("DELETE", "/models/providers/provider_missing?revision=1", "", nil, nil, 404)
	a.request("POST", "/models/routes", "", store.ModelRouteChange{Purpose: "chat", ProviderID: provider.ID}, nil, 200)
	a.request("DELETE", path+"?revision=1", "", nil, nil, 204)
	a.request("DELETE", path+"?revision=2", "", nil, nil, 404)
	var remaining struct {
		Items  []llm.Provider     `json:"items"`
		Routes []store.ModelRoute `json:"routes"`
	}
	a.request("GET", "/models/providers", "", nil, &remaining, 200)
	if len(remaining.Items) != 1 || remaining.Items[0].ID != saved.ID || len(remaining.Routes) != 1 || remaining.Routes[0].ProviderID != "" {
		t.Fatal("移除后仍可选用模型", remaining)
	}
	a.request("GET", "/analysis/jobs/"+job.ID, "", nil, nil, 200)
	a.request("POST", "/models/providers", "", store.ModelChange{ID: provider.ID, ExpectedRevision: 2, Config: vision, ReplaceKey: true}, nil, 409)
	a.request("POST", "/models/catalog", "", map[string]any{"provider_id": saved.ID, "kind": config.Kind, "base_url": "https://other.example/v1"}, nil, 400)
	a.request("POST", "/models/catalog", "", map[string]any{"provider_id": saved.ID, "kind": config.Kind, "base_url": config.BaseURL}, nil, 422)
}
