package assistant

import (
	"strings"
	"testing"
)

func actionText(blocks ...string) string {
	text := "先核对这条告警。"
	for _, block := range blocks {
		text += "\n\n```starbeacon-action\n" + block + "\n```"
	}
	return text
}

func TestChatActionsKeepOnlyVerifiableSuggestions(t *testing.T) {
	const material = "===== 平台记录开始 file_alert：告警 扫描 =====\n源：192.0.2.10 端口 40000\n目的：[2001:db8::10]:443，网关 198.51.100.77。\n"
	const block = `{"kind":"block_ip","target_ip":"192.0.2.10","minutes":30,"reason":"持续扫描业务系统"}`
	text, actions, rejected := takeActions(actionText(
		`{"kind":"assess_alert","record":"file_alert","verdict":"confirmed","reason":"请求中包含注入语句"}`, block, block,
		`{"kind":"create_incident","record":"file_alert","title":"外部扫描","severity":"high","reason":"需要跟进"}`,
	), material)
	if text != "先核对这条告警。" || len(actions) != 3 || rejected != 1 || actions[1].TargetIP != "192.0.2.10" {
		t.Fatal("建议没有完整取出或重复建议没有去掉", text, actions, rejected)
	}
	for name, invalid := range map[string]string{
		"材料中没有的地址":  `{"kind":"block_ip","target_ip":"192.0.2.1","minutes":30,"reason":"依据"}`,
		"时长超出范围":    `{"kind":"block_ip","target_ip":"192.0.2.10","minutes":600,"reason":"依据"}`,
		"没有引用过的记录":  `{"kind":"assess_alert","record":"file_other","verdict":"confirmed","reason":"依据"}`,
		"未知结论":      `{"kind":"assess_alert","record":"file_alert","verdict":"hacked","reason":"依据"}`,
		"没有依据":      `{"kind":"block_ip","target_ip":"192.0.2.10","minutes":30,"reason":" "}`,
		"夹带其他类型的字段": `{"kind":"block_ip","target_ip":"192.0.2.10","minutes":30,"record":"file_alert","reason":"依据"}`,
		"未知操作":      `{"kind":"run_command","reason":"依据"}`,
		"未知字段":      `{"kind":"block_ip","target_ip":"192.0.2.10","minutes":30,"reason":"依据","confirmed":true}`,
		"不是 JSON":   `请封禁`,
		"周期无效":      `{"kind":"create_report","period":"yearly","date":"2026-12-01","reason":"依据"}`,
	} {
		if _, actions, rejected := takeActions(actionText(invalid), material); len(actions) != 0 || rejected != 1 {
			t.Error("接受了无效建议：", name, actions)
		}
	}
	for _, ip := range []string{"2001:db8::10", "198.51.100.77"} {
		if !mentioned(material, ip) {
			t.Error("没有识别材料中的地址", ip)
		}
	}
	if text, _, rejected := takeActions("说明。\n```starbeacon-action\n{\"kind\":\"block", material); text != "说明。" || rejected != 1 {
		t.Error("没有结束的建议残留在回答中", text)
	}
	if text, actions, rejected := takeActions("```json\n{}\n```", material); !strings.Contains(text, "json") || actions != nil || rejected != 0 {
		t.Error("普通代码块被当作建议", text)
	}
}

func TestChatActionsUseOnlyUserMaterial(t *testing.T) {
	material := Material([]ChatMessage{{Role: "user", Text: "分析 192.0.2.10"}, {Role: "assistant", Text: "还应封禁 192.0.2.66"}})
	if !mentioned(material, "192.0.2.10") || mentioned(material, "192.0.2.66") {
		t.Fatal("模型自己给出的地址被当作材料")
	}
	answer, err := DecodeChat(actionText(`{"kind":"block_ip","target_ip":"192.0.2.10","minutes":10,"reason":"用户要求"}`), nil, Evidence{}, material)
	if err != nil || len(answer.Actions) != 1 || answer.Text != "先核对这条告警。" {
		t.Fatal(answer, err)
	}
}
