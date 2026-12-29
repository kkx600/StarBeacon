package assistant

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

// 助手可以建议的操作。平台只校验和展示，由用户确认后以本人身份执行。
const (
	AssessAlert    = "assess_alert"
	CreateIncident = "create_incident"
	BlockIP        = "block_ip"
	CreateReport   = "create_report"

	maxActions  = 3
	actionFence = "starbeacon-action"
	// ActionLifetime 之后证据可能已经变化，不再允许按原建议执行。
	ActionLifetime = 24 * time.Hour
)

const actionInstructions = `
需要在平台上执行操作时，在回答末尾附上操作建议，由用户核对后确认执行。你自己不能执行，也不要声称已经执行。只在用户要求处理，或证据充分、确有必要时提出，最多三条。每条建议单独写成一个代码块，语言标记为 starbeacon-action，内容是一个 JSON 对象，reason 用一两句话说明依据：
- 登记告警结论：{"kind":"assess_alert","record":"平台记录编号","verdict":"confirmed、false_positive 或 suspicious","reason":"依据"}
- 用告警创建事件：{"kind":"create_incident","record":"平台记录编号","title":"事件名称","severity":"critical、high、medium 或 low","reason":"事件说明"}
- 限时封禁地址：{"kind":"block_ip","target_ip":"地址","minutes":1 到 60 的整数,"reason":"依据"}
- 生成报告：{"kind":"create_report","period":"daily、weekly 或 monthly","date":"周期内的任意一天，格式 2006-01-02","reason":"用途"}
record 只能使用本次材料中“平台记录开始”后面的编号，并且必须是告警；target_ip 必须在材料中出现过。没有合适的材料时不提建议，说明需要用户先引用哪条告警。`

// Action 是一条操作建议。
type Action struct {
	Kind     string `json:"kind"`
	Record   string `json:"record,omitempty"`
	Verdict  string `json:"verdict,omitempty"`
	Title    string `json:"title,omitempty"`
	Severity string `json:"severity,omitempty"`
	TargetIP string `json:"target_ip,omitempty"`
	Minutes  int    `json:"minutes,omitempty"`
	Period   string `json:"period,omitempty"`
	Date     string `json:"date,omitempty"`
	Reason   string `json:"reason"`
}

// ActionResult 记录建议已经执行，Object 是生成的任务、申请、事件或报告编号。
type ActionResult struct {
	Ordinal int       `json:"ordinal"`
	Kind    string    `json:"kind"`
	Object  string    `json:"object"`
	At      time.Time `json:"at"`
}

var actionBlock = regexp.MustCompile("(?s)\n?```" + actionFence + "[ \t]*\n(.*?)\n?```")

// takeActions 从回答中取出操作建议。不完整、超出范围或引用了材料以外对象的建议去掉，并返回数量。
func takeActions(text, material string) (string, []Action, int) {
	var actions []Action
	rejected := 0
	text = actionBlock.ReplaceAllStringFunc(text, func(match string) string {
		var action Action
		decoder := json.NewDecoder(strings.NewReader(actionBlock.FindStringSubmatch(match)[1]))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&action) != nil || !action.valid(material) || len(actions) == maxActions || slices.Contains(actions, action) {
			rejected++
			return ""
		}
		actions = append(actions, action)
		return ""
	})
	// 达到输出上限时，最后一个代码块可能没有结束。
	if at := strings.Index(text, "```"+actionFence); at >= 0 {
		text = text[:at]
		rejected++
	}
	return strings.TrimSpace(text), actions, rejected
}

func (a Action) valid(material string) bool {
	if strings.TrimSpace(a.Reason) == "" || !cleanText(a.Reason, 500, false) || strings.ContainsAny(a.Reason, "\n\t") {
		return false
	}
	rest := a
	rest.Kind, rest.Reason = "", ""
	switch a.Kind {
	case AssessAlert:
		rest.Record, rest.Verdict = "", ""
		return rest == (Action{}) && recorded(material, a.Record) && slices.Contains([]string{"confirmed", "false_positive", "suspicious"}, a.Verdict)
	case CreateIncident:
		rest.Record, rest.Title, rest.Severity = "", "", ""
		return rest == (Action{}) && recorded(material, a.Record) && a.Title != "" && cleanText(a.Title, 120, false) && !strings.ContainsAny(a.Title, "\n\t") &&
			slices.Contains([]string{"critical", "high", "medium", "low"}, a.Severity)
	case BlockIP:
		rest.TargetIP, rest.Minutes = "", 0
		return rest == (Action{}) && responseapi.ValidTarget(a.TargetIP) && mentioned(material, a.TargetIP) && a.Minutes >= 1 && a.Minutes <= responseapi.MaxTTLSeconds/60
	case CreateReport:
		rest.Period, rest.Date = "", ""
		_, err := time.Parse(time.DateOnly, a.Date)
		return rest == (Action{}) && err == nil && slices.Contains([]string{"daily", "weekly", "monthly"}, a.Period)
	}
	return false
}

func recorded(material, id string) bool {
	return contract.ValidID(id) && strings.Contains(material, "平台记录开始 "+id+"：")
}

// mentioned 判断地址是否完整出现在材料中，避免模型给出材料里没有的地址，或只匹配到更长地址的一部分。
func mentioned(material, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(strings.FieldsFunc(material, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '.' || r == ':')
	}), func(word string) bool {
		if value, err := netip.ParseAddr(strings.Trim(word, ".:")); err == nil {
			return value == addr
		}
		value, err := netip.ParseAddrPort(strings.Trim(word, ".:"))
		return err == nil && value.Addr() == addr
	})
}
