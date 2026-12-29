package assistant

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/llm"
)

func chatEvidence(t *testing.T) Evidence {
	t.Helper()
	w := analytics.Window{Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC()}
	e, err := Freeze(w, []analytics.Snapshot{sample(w)})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestChatRequestAcceptsAttachmentsOnlyForConversations(t *testing.T) {
	now := time.Now()
	base := Request{Kind: "chat", ProviderID: "provider_owned", ProviderRevision: 1, AllowContext: true, Question: strings.Repeat("日志", 5000),
		Window: analytics.Window{Start: now.Add(-time.Hour), End: now}, Attachments: []string{"file_a", "file_b"}, WebSearch: true}
	if got, err := base.Normalize(now); err != nil || got.Template() != ChatTemplate || got.Instructions() != chatInstructions {
		t.Fatal("对话附件未被接受", err)
	}
	for name, change := range map[string]func(*Request){
		"重复附件":  func(r *Request) { r.Attachments = []string{"file_a", "file_a"} },
		"无效编号":  func(r *Request) { r.Attachments = []string{"../a"} },
		"附件过多":  func(r *Request) { r.Attachments = strings.Split(strings.Repeat("a,", 11)+"b", ",") },
		"草稿带附件": func(r *Request) { r.Purpose, r.Question = PlaybookDraft, "草稿" },
		"问题过长":  func(r *Request) { r.Question = strings.Repeat("字", MaxQuestion+1) },
	} {
		bad := base
		change(&bad)
		if _, err := bad.Normalize(now); !errors.Is(err, ErrInput) {
			t.Fatal("无效对话输入被接受", name)
		}
	}
	report := Request{Kind: "daily", Period: now.AddDate(0, 0, -2).Format("2006-01-02"), WebSearch: true}
	if _, err := report.Normalize(now); !errors.Is(err, ErrInput) {
		t.Fatal("报告不能联网")
	}
	name, schema := report.Schema()
	if name != "starbeacon_report" || schema["additionalProperties"] != false {
		t.Fatal("报告没有结构约定")
	}
	if name, _ = (Request{Purpose: PlaybookDraft}).Schema(); name != "starbeacon_playbook_draft" {
		t.Fatal("草稿没有结构约定")
	}
}

func TestComposeChatKeepsQuestionAndReportsWhatWasSent(t *testing.T) {
	e := chatEvidence(t)
	model := ChatModel{ContextTokens: 6000, OutputTokens: 1000, Vision: true, Search: true}
	small, large := strings.Repeat("小", 200), strings.Repeat("大", 20000)
	history := []Turn{{Question: "最早的问题", Summary: strings.Repeat("长", 6000)}, {Question: "上一个问题", Summary: "上一个回答", Attachments: []Attachment{{ID: "file_old", Kind: AttachmentText, Name: "旧日志", Text: strings.Repeat("旧", 9000)}, {ID: "file_photo", Kind: AttachmentImage}}}}
	files := []Attachment{{ID: "file_large", Kind: AttachmentText, Name: "大.log", Text: large}, {ID: "file_small", Kind: AttachmentPlatform, Name: "告警\n甲", Text: small}, {ID: "file_image", Kind: AttachmentImage, Name: "截图"}}
	raw, info, err := ComposeChat(e, Request{Kind: "chat", Question: "分析附件", WebSearch: true}, files, history, model)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := ParseChat(raw)
	last := messages[len(messages)-1]
	if err != nil || !strings.HasSuffix(last.Text, "用户问题：\n分析附件") || !strings.Contains(last.Text, "alerts.total | ") || !strings.Contains(last.Text, small) || strings.Contains(last.Text, large) ||
		!strings.Contains(last.Text, "只包含开头部分") || !strings.Contains(last.Text, "平台记录开始 file_small：告警 甲") || len(last.Images) != 1 {
		t.Fatal("问题、统计或附件组织错误", err)
	}
	if !info.WebSearch || info.InputTokens > model.ContextTokens-model.OutputTokens || info.Attachments[0].Sent >= info.Attachments[0].Tokens || info.Attachments[1].Sent != info.Attachments[1].Tokens || info.DroppedTurns == 0 {
		t.Fatalf("没有如实说明发送内容：%+v", info)
	}
	// 上下文足够时带入全部历史，此前的附件和图片一并发送。
	model.ContextTokens = 200000
	raw, info, err = ComposeChat(e, Request{Kind: "chat", Question: "继续"}, nil, history, model)
	messages, _ = ParseChat(raw)
	if err != nil || info.Turns != 2 || info.DroppedTurns != 0 || len(messages) != 5 || messages[0].Text != "最早的问题" || messages[1].Role != "assistant" || len(messages[2].Images) != 1 || !strings.Contains(messages[2].Text, "旧旧旧") {
		t.Fatalf("历史没有完整带入：%+v %d", info, len(messages))
	}
	history[1].Attachments[0].Omitted = true
	raw, _, _ = ComposeChat(e, Request{Kind: "chat", Question: "继续"}, nil, history, model)
	if messages, _ = ParseChat(raw); !strings.Contains(messages[2].Text, "旧日志 未再次发送") {
		t.Fatal("没有说明未再次发送的附件")
	}
	model.Vision, model.Search = false, false
	if _, _, err = ComposeChat(e, Request{Question: "看图"}, files, nil, model); !errors.Is(err, ErrVision) {
		t.Fatal("不支持图片的模型没有提示", err)
	}
	if _, _, err = ComposeChat(e, Request{Question: "搜索", WebSearch: true}, nil, nil, model); !errors.Is(err, ErrSearch) {
		t.Fatal("不支持联网的模型没有提示", err)
	}
	model.ContextTokens = 4096
	if _, _, err = ComposeChat(e, Request{Question: strings.Repeat("长", 4000)}, nil, nil, model); !errors.Is(err, ErrContext) {
		t.Fatal("超出上下文没有提示", err)
	}
	if _, err := ParseChat("{}"); err == nil {
		t.Fatal("空消息被接受")
	}
	if got := share([]int64{10, 1000, 1000}, 1010); got[0] != 10 || got[1] != 500 || got[2] != 500 {
		t.Fatal("附件预算分配错误", got)
	}
}

func TestDecodeChatKeepsKnownCitationsOnly(t *testing.T) {
	e := chatEvidence(t)
	links := []llm.Link{{Title: "公告", URL: "https://example.com/"}}
	answer, err := DecodeChat("共 3 条 [[alerts.total]]。\x1b[31m未知 [[foreign.id]]。\n```\nHTTP/1.1 200\n```", links, e, "")
	if err != nil || answer.Text != "共 3 条 [[alerts.total]]。[31m未知。\n```\nHTTP/1.1 200\n```" || answer.Unverified != 1 || len(answer.Links) != 1 || answer.Observations == nil {
		t.Fatalf("回答核对错误：%+v %v", answer, err)
	}
	for _, text := range []string{"", "  \n", "[[foreign.id]]"} {
		if _, err := DecodeChat(text, nil, e, ""); !errors.Is(err, ErrAnswer) {
			t.Fatal("空回答被接受", text)
		}
	}
}
