// Package normalize 保留原始 EVE，并以显式字段映射生成检索文档。
package normalize

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

// ProtocolEvents 是采集、规范化和流量检索共用的协议事务类型。
// POP3 日志含口令和邮件正文，WebSocket 逐帧记录，mDNS、NTP 与 BT-DHT 数量大且会话摘要已能反映，均不采集。
var ProtocolEvents = []string{"http", "http2", "dns", "tls", "quic", "ssh", "smtp", "ftp", "ftp_data", "smb", "nfs", "dhcp", "rdp",
	"krb5", "ldap", "snmp", "sip", "ike", "mqtt", "rfb", "tftp", "dcerpc", "pgsql", "modbus", "dnp3", "enip"}

type Eve struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	DestIP    string `json:"dest_ip"`
	SrcPort   uint16 `json:"src_port"`
	DestPort  uint16 `json:"dest_port"`
	Proto     string `json:"proto"`
	AppProto  string `json:"app_proto"`
	// 两个方向识别结果不同时，引擎另外给出各方向的值。
	AppProtoClient string      `json:"app_proto_ts"`
	AppProtoServer string      `json:"app_proto_tc"`
	FlowID         json.Number `json:"flow_id"`
	Ether          struct {
		Src  string `json:"src_mac"`
		Dest string `json:"dest_mac"`
	} `json:"ether"`
	Alert struct {
		SignatureID json.Number `json:"signature_id"`
		Rev         json.Number `json:"rev"`
		Signature   string      `json:"signature"`
		Severity    int         `json:"severity"`
		Action      string      `json:"action"`
	} `json:"alert"`
	HTTP struct {
		Method   string `json:"http_method"`
		URL      string `json:"url"`
		Hostname string `json:"hostname"`
	} `json:"http"`
}

// AppProtocol 返回引擎识别出的应用协议。总体结果缺失或失败时，采用任一方向已识别的结果，
// 例如中途接入的连接只有返回方向可以辨认。failed 和 unknown 表示没有识别，按缺测处理。
func AppProtocol(values ...string) string {
	for _, value := range values {
		if value = strings.ToLower(value); value != "" && value != "failed" && value != "unknown" {
			return value
		}
	}
	return ""
}

func Decode(raw []byte) (Eve, error) {
	var v Eve
	if !utf8.Valid(raw) {
		return v, fmt.Errorf("EVE 不是有效的 UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	e := d.Decode(&v)
	if e != nil {
		return v, e
	}
	if d.Decode(new(any)) == io.EOF {
		return v, nil
	}
	return v, fmt.Errorf("EVE 包含额外文档")
}
func Normalize(tenant, sensor, registration string, r *sensorv1.EventRecord, received time.Time) (model.Alert, error) {
	if r.PayloadSchema == contract.DeviceAlertSchema {
		return normalizeDeviceAlert(tenant, sensor, registration, r, received)
	}
	var out model.Alert
	v, e := Decode(r.Payload)
	if e != nil {
		return out, e
	}
	if v.EventType == "" {
		return out, fmt.Errorf("缺少事件类型")
	}
	ts, e := ParseTimestamp(v.Timestamp)
	if e != nil {
		return out, fmt.Errorf("EVE 时间不合法")
	}
	out.SchemaVersion = "1.0"
	out.EventID = r.EventId
	out.TenantID = tenant
	out.SensorID = sensor
	out.RegistrationID = registration
	out.SourceGenerationID = r.SourceGenerationId
	out.SourceOffset = strconv.FormatUint(r.SourceOffset, 10)
	out.Sequence = strconv.FormatUint(r.Sequence, 10)
	out.RawSHA256 = hex.EncodeToString(r.RawSha256)
	out.Timestamp = ts.UTC()
	out.ObservedAt = r.ObservedAt.AsTime()
	out.ReceivedAt = received
	out.Event.Kind = v.EventType
	out.Event.Dataset = "suricata.eve"
	out.Event.Original = string(r.Payload)
	for _, p := range []struct {
		raw    string
		target *model.Endpoint
	}{{v.SrcIP, &out.Source}, {v.DestIP, &out.Destination}} {
		if p.raw != "" {
			ip, e := netip.ParseAddr(p.raw)
			if e != nil || ip.Zone() != "" {
				return out, fmt.Errorf("IP 地址不合法")
			}
			p.target.IP = ip.Unmap().String()
		}
	}
	out.Source.Port = v.SrcPort
	out.Destination.Port = v.DestPort
	for _, p := range []struct {
		raw    string
		target *string
	}{{v.Ether.Src, &out.Source.MAC}, {v.Ether.Dest, &out.Destination.MAC}} {
		if p.raw != "" {
			mac, e := net.ParseMAC(p.raw)
			if e != nil || len(mac) != 6 {
				return out, fmt.Errorf("Ethernet MAC 地址必须为 6 字节")
			}
			*p.target = mac.String()
		}
	}
	out.Network.Transport = strings.ToLower(v.Proto)
	out.Network.Protocol = AppProtocol(v.AppProto, v.AppProtoClient, v.AppProtoServer)
	if out.Network.Protocol == "" {
		// 协议事务日志可省略 app_proto；白名单事件类型本身来自对应协议解析器。
		// flow、alert、文件与统计事件不具有这种语义，保持缺测。
		if slices.Contains(ProtocolEvents, v.EventType) {
			out.Network.Protocol = strings.ReplaceAll(v.EventType, "_", "-")
		}
	}
	out.Rule.ID = v.Alert.SignatureID.String()
	out.Rule.Revision = v.Alert.Rev.String()
	out.Rule.Name = v.Alert.Signature
	out.HTTP.Method = strings.ToUpper(v.HTTP.Method)
	out.HTTP.Path = v.HTTP.URL
	out.HTTP.Hostname = v.HTTP.Hostname
	out.Suricata.FlowID = v.FlowID.String()
	out.Suricata.Action = v.Alert.Action
	out.Severity = "unknown"
	if v.EventType == "alert" {
		switch v.Alert.Severity {
		case 1:
			out.Severity = "high"
		case 2:
			out.Severity = "medium"
		case 3:
			out.Severity = "low"
		}
	}
	out.EvidenceStatus = "not_linked"
	return out, nil
}

func normalizeDeviceAlert(tenant, sensor, registration string, r *sensorv1.EventRecord, received time.Time) (model.Alert, error) {
	var out model.Alert
	record, err := contract.ReadDeviceAlertRecord(r.Payload)
	if err != nil {
		return out, err
	}
	out.SchemaVersion, out.EventID, out.TenantID = "1.0", r.EventId, tenant
	out.SensorID, out.RegistrationID, out.SourceGenerationID = sensor, registration, record.PluginID
	out.SourceOffset, out.Sequence, out.RawSHA256 = "0", strconv.FormatUint(r.Sequence, 10), hex.EncodeToString(r.RawSha256)
	out.Timestamp, out.ObservedAt, out.ReceivedAt = record.Alert.Time, r.ObservedAt.AsTime(), received
	out.Event.Kind, out.Event.Dataset, out.Event.Original = "alert", "设备告警 · "+record.PluginName, string(r.Payload)
	out.Source.IP, out.Destination.IP = record.Alert.SourceIP, record.Alert.DestinationIP
	out.Rule.ID, out.Rule.Name = record.Alert.ID, record.Alert.Name
	out.Severity, out.EvidenceStatus = record.Alert.Severity, "not_linked"
	return out, nil
}
