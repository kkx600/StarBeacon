// Package notify 以脱敏摘要投递通知，接收确认与最终送达分别记录。
package notify

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
)

var ErrConfig = errors.New("通知渠道配置无效")
var ErrBatch = errors.New("通知批次无效")

type Config struct {
	Name              string     `json:"name"`
	Kind              string     `json:"kind"`
	Streams           []string   `json:"streams,omitempty"`
	Enabled           bool       `json:"enabled"`
	Severities        []string   `json:"severities"`
	Endpoint          string     `json:"endpoint"`
	Secret            string     `json:"secret"`
	Token             string     `json:"token"`
	SMTPHost          string     `json:"smtp_host"`
	SMTPPort          int        `json:"smtp_port"`
	SMTPUser          string     `json:"smtp_user"`
	SMTPPass          string     `json:"smtp_password"`
	From              string     `json:"from"`
	Recipients        []string   `json:"recipients"`
	ImplicitTLS       bool       `json:"implicit_tls"`
	MutedUntil        *time.Time `json:"muted_until"`
	EscalationSeconds int        `json:"escalation_seconds,omitempty"`
	NotifyRecurrence  bool       `json:"notify_recurrence,omitempty"`
}

type Channel struct {
	ID                string     `json:"id"`
	Revision          int64      `json:"revision"`
	Name              string     `json:"name"`
	Kind              string     `json:"kind"`
	Streams           []string   `json:"streams"`
	Enabled           bool       `json:"enabled"`
	Severities        []string   `json:"severities"`
	Target            string     `json:"target"`
	HasSecret         bool       `json:"has_secret"`
	MutedUntil        *time.Time `json:"muted_until"`
	UpdatedAt         time.Time  `json:"updated_at"`
	EscalationSeconds int        `json:"escalation_seconds,omitempty"`
	NotifyRecurrence  bool       `json:"notify_recurrence,omitempty"`
}

func plain(value string, maximum int) bool {
	return utf8.ValidString(value) && len([]rune(value)) <= maximum && strings.IndexFunc(value, unicode.IsControl) < 0
}

func invalid(reason string) error { return fmt.Errorf("%w：%s", ErrConfig, reason) }

func (c Config) Validate(policy outbound.Policy) error {
	switch {
	case strings.TrimSpace(c.Name) != c.Name || c.Name == "" || !plain(c.Name, 128):
		return invalid("渠道名称须为 1–128 个字符，首尾不能有空格")
	case !ValidStreams(c.Kind, c.LogStreams()):
		return invalid("所选订阅内容不适用于此渠道类型")
	case c.EscalationSeconds != 0 && (c.EscalationSeconds < 60 || c.EscalationSeconds > 86400):
		return invalid("升级时限须为 0 或 60–86400 秒")
	case (c.EscalationSeconds != 0 || c.NotifyRecurrence) && !c.Accepts("alerts"):
		return invalid("升级时限和复发通知须订阅安全告警")
	case c.Accepts("alerts") && len(c.Severities) == 0:
		return invalid("请至少选择一个告警级别")
	}
	if len(c.Severities) > 5 || !plain(c.Secret, 1024) || !plain(c.Token, 4096) || !plain(c.SMTPUser, 320) || !plain(c.SMTPPass, 1024) {
		return ErrConfig
	}
	seen := map[string]bool{}
	for _, severity := range c.Severities {
		if seen[severity] || !validSeverity(severity) {
			return ErrConfig
		}
		seen[severity] = true
	}
	if c.MutedUntil != nil && (c.MutedUntil.IsZero() || c.MutedUntil.After(time.Now().Add(365*24*time.Hour))) {
		return invalid("静默截止时间最长为一年")
	}
	switch c.Kind {
	case "email":
		if c.SMTPHost == "" || !plain(c.SMTPHost, 253) || strings.ContainsAny(c.SMTPHost, "/@ ") || c.SMTPPort < 1 || c.SMTPPort > 65535 || c.Endpoint != "" {
			return invalid("SMTP 服务器或端口无效")
		}
		if len(c.Recipients) == 0 || len(c.Recipients) > 100 {
			return invalid("收件人须为 1–100 个")
		}
		if strings.Contains(c.SMTPHost, ":") && net.ParseIP(c.SMTPHost) == nil {
			return invalid("SMTP 服务器无效，端口请单独填写")
		}
		from, err := mail.ParseAddress(c.From)
		if err != nil || from.Address != c.From || !plain(c.From, 320) {
			return invalid("发件人须为完整的邮箱地址")
		}
		seen := map[string]bool{}
		for _, recipient := range c.Recipients {
			address, err := mail.ParseAddress(recipient)
			if err != nil || address.Address != recipient || !plain(recipient, 320) || seen[recipient] {
				return invalid("收件人须为不重复的完整邮箱地址")
			}
			seen[recipient] = true
		}
	case "webhook", "wecom", "dingtalk", "feishu":
		if _, err := policy.URL(c.Endpoint); err != nil {
			return err
		}
		if c.SMTPHost != "" || len(c.Recipients) != 0 {
			return ErrConfig
		}
	case "syslog_tls", "syslog_tcp":
		host, port, err := net.SplitHostPort(c.Endpoint)
		number, portError := strconv.Atoi(port)
		if err != nil || portError != nil || number < 1 || number > 65535 || host == "" || !plain(c.Endpoint, 320) || strings.ContainsAny(host, "/@ ") {
			return invalid("Syslog 地址须为“主机:端口”")
		}
		if c.Kind == "syslog_tcp" && !policy.Development {
			return invalid("正式环境只支持 TLS 加密的 Syslog")
		}
		if c.Token != "" || c.Secret != "" || c.SMTPHost != "" || len(c.Recipients) != 0 {
			return ErrConfig
		}
	default:
		return ErrConfig
	}
	return nil
}

func (c Config) Public() Channel {
	target := c.SMTPHost
	if c.Kind != "email" {
		if strings.HasPrefix(c.Kind, "syslog_") {
			target = c.Endpoint
		} else if u, err := (outbound.Policy{Development: true}).URL(c.Endpoint); err == nil {
			target = u.Scheme + "://" + u.Host
		}
	}
	return Channel{Name: c.Name, Kind: c.Kind, Streams: c.LogStreams(), Enabled: c.Enabled, Severities: append([]string{}, c.Severities...), Target: target, HasSecret: c.Endpoint != "" || c.Secret != "" || c.Token != "" || c.SMTPPass != "", MutedUntil: c.MutedUntil, EscalationSeconds: c.EscalationSeconds, NotifyRecurrence: c.NotifyRecurrence}
}

type Summary struct {
	ID          string    `json:"id"`
	SensorID    string    `json:"sensor_id"`
	Timestamp   time.Time `json:"timestamp"`
	Severity    string    `json:"severity"`
	RuleID      string    `json:"rule_id"`
	RuleName    string    `json:"rule_name"`
	Correlation string    `json:"correlation,omitempty"`
}

func ValidateBatch(tenant, batch string, alerts []Summary) error {
	if !contract.ValidID(tenant) || !contract.ValidID(batch) || len(alerts) > contract.MaxBatchRecords {
		return ErrBatch
	}
	seen := map[string]bool{}
	for _, alert := range alerts {
		if !contract.ValidID(alert.ID) || seen[alert.ID] || !contract.ValidID(alert.SensorID) || !plain(alert.RuleID, 64) || !plain(alert.RuleName, 256) || alert.Timestamp.Year() < 1970 || alert.Timestamp.Year() > 2262 || !validAlertCorrelation(alert.Correlation) {
			return ErrBatch
		}
		if !validSeverity(alert.Severity) {
			return ErrBatch
		}
		seen[alert.ID] = true
	}
	return nil
}

func validSeverity(severity string) bool {
	return severity == "critical" || severity == "high" || severity == "medium" || severity == "low" || severity == "unknown"
}

func Summaries(alerts []model.Alert) []Summary {
	out := make([]Summary, 0, len(alerts))
	for _, alert := range alerts {
		if alert.Event.Kind != "alert" {
			continue
		}
		// 通知不携带正文、URL、载荷或 IP；详情由具有当前授权的用户在平台内查看。
		name := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, alert.Rule.Name)
		out = append(out, Summary{ID: alert.EventID, SensorID: alert.SensorID, Timestamp: alert.Timestamp, Severity: alert.Severity, RuleID: alert.Rule.ID, RuleName: string([]rune(name)[:min(256, len([]rune(name)))]), Correlation: AlertCorrelation(alert)})
	}
	return out
}

type Message struct {
	ID              string           `json:"delivery_id"`
	TenantID        string           `json:"tenant_id"`
	BatchID         string           `json:"batch_id"`
	CreatedAt       time.Time        `json:"created_at"`
	Alerts          []Summary        `json:"alerts"`
	Logs            []AuditLog       `json:"logs,omitempty"`
	Quality         []QualitySummary `json:"quality,omitempty"`
	Gateway         *GatewaySummary  `json:"gateway,omitempty"`
	DecisionTimeout *DecisionTimeout `json:"decision_timeout,omitempty"`
	Response        *ResponseEvent   `json:"response,omitempty"`
	Report          *ReportSummary   `json:"report,omitempty"`
	AlertPhase      *AlertPhase      `json:"alert_phase,omitempty"`
	Recipient       string           `json:"-"`
	Test            bool             `json:"test"`
}

func (m Message) Text() string {
	if m.Test {
		return "星烽 StarBeacon 通知渠道测试。该消息用于验证渠道受理情况。"
	}
	if m.Report != nil {
		return "星烽 StarBeacon 报告发布\n" + m.Report.Title + "\nPDF 下载：" + m.Report.DownloadURL + "\n投递标识：" + m.ID
	}
	if m.Response != nil {
		return m.Response.text(m.ID)
	}
	if m.DecisionTimeout != nil {
		return "星烽 StarBeacon 处置方案超时\n" + m.DecisionTimeout.PlanID + " 已超过确认时限，未签发任务。\n请在 AI 值守核对处置流水。\n投递标识：" + m.ID
	}
	if m.Gateway != nil {
		status := "出侧仍有流量"
		if m.Gateway.Reconnected {
			status = "检测到重连"
		}
		return "星烽 StarBeacon 网关观察\n" + status + " · " + m.Gateway.SensorID + " · " + m.Gateway.RequestID +
			"\n请在响应中心核对连接记录。\n投递标识：" + m.ID
	}
	var output strings.Builder
	if len(m.Quality) > 0 {
		output.WriteString("星烽 StarBeacon 探针检测质量\n")
		for _, q := range m.Quality {
			output.WriteString(q.Title + " · " + q.SensorID)
			if q.Site != "" {
				output.WriteString(" · " + q.Site)
			}
			output.WriteString(" · " + q.ID + "\n")
		}
		output.WriteString("本消息反映冻结区间的观测，不表示单流覆盖、攻击结果或完整恢复。\n投递标识：" + m.ID)
		return output.String()
	}
	if m.AlertPhase != nil {
		output.WriteString("星烽 StarBeacon " + m.AlertPhase.Title() + "\n阶段编号：" + m.AlertPhase.EpisodeID + "\n")
	} else {
		output.WriteString("星烽 StarBeacon 安全告警\n")
	}
	writeAlerts(&output, m.Alerts)
	output.WriteString("投递标识：" + m.ID)
	return output.String()
}

// severityNames 按处理先后排列。
var severityNames = []struct{ key, name string }{{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"}, {"unknown", "未知"}}

func severityRank(severity string) int {
	for i, item := range severityNames {
		if item.key == severity {
			return i
		}
	}
	return len(severityNames) - 1
}

// SortAlerts 将合并后的告警按级别从高到低、时间从新到旧排列。
func SortAlerts(alerts []Summary) {
	slices.SortStableFunc(alerts, func(a, b Summary) int {
		return cmp.Or(cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)), b.Timestamp.Compare(a.Timestamp))
	})
}

const maxAlertLines = 10

// writeAlerts 在告警较少时逐条列出，较多时按规则汇总，避免同一规则占满正文。
func writeAlerts(output *strings.Builder, alerts []Summary) {
	name := func(a Summary) string { return severityNames[severityRank(a.Severity)].name + " · " + a.RuleName }
	if len(alerts) <= maxAlertLines {
		for _, alert := range alerts {
			output.WriteString(name(alert) + " · " + alert.ID + "\n")
		}
		return
	}
	counts := map[string]int{}
	order := []string{}
	for _, alert := range alerts {
		key := name(alert)
		if counts[key] == 0 {
			order = append(order, key)
		}
		counts[key]++
	}
	output.WriteString("共 " + strconv.Itoa(len(alerts)) + " 条告警，按规则汇总：\n")
	for _, key := range order[:min(maxAlertLines, len(order))] {
		output.WriteString(key + " · " + strconv.Itoa(counts[key]) + " 条\n")
	}
	output.WriteString("明细和其他告警请在平台告警中心查看。\n")
}

func Encode(config Config) ([]byte, error) { return json.Marshal(config) }
