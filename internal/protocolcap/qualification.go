package protocolcap

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kkx600/StarBeacon/internal/contract"
)

var ErrQualification = errors.New("协议场景或对应的重放证据无效")

type ReplayObservation struct {
	Packets      int      `json:"packets"`
	Flows        int      `json:"flows"`
	Transactions int      `json:"transactions"`
	Alerts       int      `json:"alerts"`
	Anomalies    int      `json:"anomalies"`
	ServerPorts  []uint16 `json:"server_ports,omitempty"`
	Versions     []string `json:"versions,omitempty"`
}

type ReplayObservations map[string]ReplayObservation

// ReplayLoggers 只选择检测模板显式启用、且当前版本提供 EVE 事务输出的协议。
// 最小旧模板仍仅使用基础输出，避免引用该引擎配置没有注册的输出模块。
func ReplayLoggers(raw []byte) []string {
	config, err := Configuration(raw)
	if err != nil {
		return nil
	}
	names := []string{"http", "http2", "dns", "mdns", "tls", "quic", "smtp", "ftp", "ssh", "websocket", "doh2", "pop3",
		"ntp", "bittorrent-dht", "smb", "dcerpc", "nfs", "rdp", "rfb", "dhcp", "snmp", "sip", "mqtt", "ldap",
		"krb5", "ike", "tftp", "pgsql", "modbus", "dnp3", "enip"}
	loggers := make([]string, 0, len(names))
	for _, name := range names {
		protocol, _ := at(config, "app-layer", "protocols", name).(map[string]any)
		if mode(at(protocol, "enabled")) == "yes" || mode(at(protocol, "tcp", "enabled")) == "yes" ||
			mode(at(protocol, "udp", "enabled")) == "yes" {
			loggers = append(loggers, name)
		}
	}
	return loggers
}

func (observations ReplayObservations) Add(event map[string]any) {
	kind, _ := event["event_type"].(string)
	protocol, _ := event["app_proto"].(string)
	if kind != "flow" && kind != "anomaly" && kind != "alert" {
		protocol = strings.ReplaceAll(kind, "_", "-")
	}
	if !known(protocol) && kind == "anomaly" {
		transport, _ := event["proto"].(string)
		protocol = strings.ToLower(transport)
	}
	if !known(protocol) {
		return
	}
	o := observations[protocol]
	switch kind {
	case "flow":
		o.Flows++
	case "alert":
		o.Alerts++
	case "anomaly":
		o.Anomalies++
	default:
		details, ok := event[kind].(map[string]any)
		if !ok {
			return
		}
		o.Transactions++
		version, _ := details["version"].(string)
		if number, ok := details["version"].(json.Number); ok && kind == "quic" && number != "0" {
			version = number.String()
		}
		if version == "" && kind == "http" {
			version, _ = details["protocol"].(string)
		}
		if version != "" && len(version) <= 64 && strings.IndexFunc(version, unicode.IsControl) < 0 && !slices.Contains(o.Versions, version) && len(o.Versions) < 8 {
			o.Versions = append(o.Versions, version)
		}
	}
	direction, _ := event["direction"].(string)
	field := ""
	switch {
	case kind == "flow" || direction == "to_server":
		field = "dest_port"
	case direction == "to_client":
		field = "src_port"
	}
	if field != "" {
		value, _ := event[field].(json.Number)
		port, err := strconv.ParseUint(value.String(), 10, 16)
		if err == nil && port > 0 && len(o.ServerPorts) < 16 && !slices.Contains(o.ServerPorts, uint16(port)) {
			o.ServerPorts = append(o.ServerPorts, uint16(port))
		}
	}
	observations[protocol] = o
}

// ValidName 只核对格式。引擎目录中可能有本表没有登记的协议。
func ValidName(protocol string) bool { return protocolName.MatchString(protocol) }

func known(protocol string) bool {
	return slices.ContainsFunc(definitions, func(d definition) bool { return d.id == protocol })
}

// 原生解码计数仅证实该层报文被处理，不能代表应用事务或规则有效。
func (observations ReplayObservations) AddDecoder(decoder map[string]any) {
	for _, key := range []string{"ethernet", "vlan", "arp", "ipv4", "ipv6", "tcp", "udp", "icmp", "icmpv6"} {
		value, _ := decoder[key].(json.Number)
		n, err := strconv.ParseUint(value.String(), 10, 30)
		if err != nil || n == 0 {
			continue
		}
		o := observations[key]
		o.Packets = int(n)
		observations[key] = o
	}
}

func (o ReplayObservation) Valid() bool {
	for _, n := range []int{o.Packets, o.Flows, o.Transactions, o.Alerts, o.Anomalies} {
		if n < 0 || n > 1<<30 {
			return false
		}
	}
	if len(o.ServerPorts) > 16 || len(o.Versions) > 8 || slices.Contains(o.ServerPorts, 0) {
		return false
	}
	for _, version := range o.Versions {
		if version == "" || len(version) > 64 || strings.IndexFunc(version, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

var standardPorts = map[string][]uint16{
	"http": {80, 8080}, "http2": {80, 443, 8080}, "websocket": {80, 443, 8080}, "doh2": {443},
	"tls": {443, 465, 636, 853, 993, 995, 5061, 8443}, "quic": {443}, "dns": {53}, "mdns": {5353},
	"ftp": {21}, "ftp-data": {20}, "smtp": {25, 465, 587}, "imap": {143, 993}, "pop3": {110, 995},
	"ssh": {22}, "smb": {139, 445}, "dcerpc": {135}, "nfs": {2049}, "rdp": {3389}, "rfb": {5900},
	"telnet": {23}, "dhcp": {67, 68, 546, 547}, "ntp": {123}, "snmp": {161, 162}, "sip": {5060, 5061},
	"mqtt": {1883, 8883}, "ldap": {389, 636}, "krb5": {88}, "ike": {500, 4500}, "tftp": {69},
	"pgsql": {5432}, "modbus": {502}, "dnp3": {20000}, "enip": {2222, 44818},
}

type Check struct {
	TaskID          string `json:"task_id"`
	Protocol        string `json:"protocol"`
	Scenario        string `json:"scenario"`
	ExpectedPort    uint16 `json:"expected_port,omitempty"`
	ExpectedVersion string `json:"expected_version,omitempty"`
	Expectation     string `json:"expectation,omitempty"`
}

func (c Check) Validate() error {
	if !contract.ValidID(c.TaskID) || !known(c.Protocol) ||
		!slices.Contains([]string{"normal", "anomaly", "nonstandard_port", "version", "encrypted"}, c.Scenario) ||
		c.Expectation != "" && c.Expectation != "observed" && c.Expectation != "not_observed" ||
		(c.Scenario == "nonstandard_port") != (c.ExpectedPort != 0) || (c.Scenario == "version") != (c.ExpectedVersion != "") ||
		len(c.ExpectedVersion) > 64 || strings.IndexFunc(c.ExpectedVersion, unicode.IsControl) >= 0 ||
		c.ExpectedPort != 0 && (c.ExpectedPort < 1024 || slices.Contains(standardPorts[c.Protocol], c.ExpectedPort)) {
		return ErrQualification
	}
	return nil
}

func (c Check) Result(o ReplayObservation) string {
	passed := false
	switch c.Scenario {
	case "normal":
		passed = o.Transactions > 0 || o.Flows > 0 || o.Packets > 0
	case "anomaly":
		passed = o.Anomalies > 0
	case "nonstandard_port":
		passed = (o.Transactions > 0 || o.Flows > 0) && slices.Contains(o.ServerPorts, c.ExpectedPort)
	case "version":
		passed = slices.Contains(o.Versions, c.ExpectedVersion)
	case "encrypted":
		passed = o.Transactions > 0 && (c.Protocol == "tls" || c.Protocol == "quic")
	}
	if passed {
		return "observed"
	}
	return "not_observed"
}

type Qualification struct {
	Check
	Version       string            `json:"engine_version"`
	EngineSHA256  string            `json:"engine_sha256"`
	ConfigSHA256  string            `json:"config_sha256"`
	ProfileSHA256 string            `json:"profile_sha256"`
	SampleSHA256  string            `json:"sample_sha256"`
	RulesSHA256   string            `json:"rules_sha256"`
	ReceiptSHA256 string            `json:"receipt_sha256"`
	State         string            `json:"state"`
	Observation   ReplayObservation `json:"observation"`
	RecordedAt    time.Time         `json:"recorded_at"`
}

type Revision struct {
	EngineSHA256  string `json:"engine_sha256"`
	ConfigSHA256  string `json:"config_sha256"`
	ProfileSHA256 string `json:"profile_sha256"`
}

func (r Revision) Valid() bool {
	return digest.MatchString(r.EngineSHA256) && digest.MatchString(r.ConfigSHA256) && digest.MatchString(r.ProfileSHA256)
}
