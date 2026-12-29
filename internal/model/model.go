// Package model 定义跨进程使用的领域数据，SDK 类型不进入 HTTP 数据契约。
package model

import (
	"encoding/json"
	"time"

	"github.com/kkx600/StarBeacon/internal/application"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/hostmetrics"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
)

type Principal struct {
	ID                   string         `json:"id"`
	TenantID             string         `json:"tenant_id"`
	Username             string         `json:"username"`
	Role                 string         `json:"role"`
	CSRF                 string         `json:"csrf_token"`
	DecisionPolicyAccess bool           `json:"decision_policy_access,omitempty"`
	IncidentAccess       bool           `json:"incident_access,omitempty"`
	GovernanceRole       string         `json:"governance_role,omitempty"`
	Federated            bool           `json:"federated,omitempty"`
	Access               *AccessProfile `json:"access,omitempty"`
	// 登录验证绑定账号修订，权限或密码变化后不能凭旧验证结果创建会话。
	CredentialRevision int64 `json:"-"`
}

func (u Principal) CanManageDecisionPolicies() bool {
	return u.Role == "admin" || u.Role == "viewer" && u.DecisionPolicyAccess
}

func (u Principal) CanInvestigateIncidents() bool {
	return u.Role == "admin" || u.Role == "viewer" && u.IncidentAccess
}

type Sensor struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	RegistrationID    string          `json:"registration_id"`
	Active            bool            `json:"active"`
	CreatedAt         time.Time       `json:"created_at"`
	LastSeen          *time.Time      `json:"last_seen"`
	Health            json.RawMessage `json:"health"`
	Status            string          `json:"status"`
	LifecycleState    string          `json:"lifecycle_state,omitempty"`
	MetadataRevision  int64           `json:"metadata_revision"`
	GroupID           string          `json:"group_id"`
	GroupName         string          `json:"group_name"`
	Site              string          `json:"site"`
	Description       string          `json:"description"`
	MetadataUpdatedAt time.Time       `json:"metadata_updated_at"`
}
type HostHealth struct {
	EngineHealth             *enginehealth.Report     `json:"engine_health,omitempty"`
	ProtocolCapabilities     *protocolcap.Report      `json:"protocol_capabilities,omitempty"`
	ApplicationRules         json.RawMessage          `json:"application_rules,omitempty"`
	ResponseConnectors       []response.Health        `json:"response_connectors,omitempty"`
	PluginBindings           []response.PluginBinding `json:"plugin_bindings,omitempty"`
	ResponseManaged          *response.ManagedStatus  `json:"response_managed,omitempty"`
	GatewayBlock             *gatewayblock.Health     `json:"gateway_block,omitempty"`
	SyslogSources            []syslogdata.Health      `json:"syslog_sources,omitempty"`
	RegisteredRulesAvailable bool                     `json:"registered_rules_available"`
	RegisteredRulesSHA256    string                   `json:"registered_rules_sha256,omitempty"`
	TaskCapabilities         []string                 `json:"task_capabilities,omitempty"`
	CommandSignerSHA256      string                   `json:"command_signer_sha256,omitempty"`
	Version                  string                   `json:"version"`
	Hostname                 string                   `json:"hostname"`
	ObservedAt               time.Time                `json:"observed_at"`
	CPUPercent               *float64                 `json:"cpu_percent"`
	MemoryPercent            *float64                 `json:"memory_percent"`
	DiskPercent              *float64                 `json:"disk_percent"`
	RXBytes                  string                   `json:"rx_bytes"`
	TXBytes                  string                   `json:"tx_bytes"`
	WALPending               uint64                   `json:"wal_pending"`
	WALBytes                 int64                    `json:"wal_bytes"`
	// WALOldestAt 是最早一条还没有送达平台的记录的时间，没有积压时为空。
	WALOldestAt       *time.Time                `json:"wal_oldest_at,omitempty"`
	Errors            []string                  `json:"errors"`
	CaptureStatus     string                    `json:"capture_status"`
	Capture           json.RawMessage           `json:"capture,omitempty"`
	PacketArchive     json.RawMessage           `json:"packet_archive,omitempty"`
	PacketRetention   json.RawMessage           `json:"packet_retention,omitempty"`
	NetworkInterfaces []NetworkInterface        `json:"network_interfaces,omitempty"`
	ProbeDrain        *control.ProbeDrainStatus `json:"probe_drain,omitempty"`
	// Metrics 是最近一次区间样本。MetricHistory 只在传输中出现，平台单独入库。
	Metrics       *hostmetrics.Sample  `json:"metrics,omitempty"`
	MetricHistory []hostmetrics.Sample `json:"metric_history,omitempty"`
}
type NetworkInterface struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Carrier   *bool    `json:"carrier,omitempty"`
	RXPackets *string  `json:"rx_packets,omitempty"`
	RXDropped *string  `json:"rx_dropped,omitempty"`
	RXMissed  *string  `json:"rx_missed_errors,omitempty"`
	Loopback  bool     `json:"loopback"`
	Addresses []string `json:"addresses"`
}
type Endpoint struct {
	IP   string `json:"ip,omitempty"`
	Port uint16 `json:"port,omitempty"`
	MAC  string `json:"mac,omitempty"`
}
type Alert struct {
	Workflow           *AlertWorkflow           `json:"workflow,omitempty"`
	DeviceEndpoint     *contract.DeviceEndpoint `json:"-"`
	Application        *application.Attribution `json:"application,omitempty"`
	SchemaVersion      string                   `json:"schema_version"`
	EventID            string                   `json:"event_id"`
	TenantID           string                   `json:"tenant_id"`
	SensorID           string                   `json:"sensor_id"`
	RegistrationID     string                   `json:"sensor_registration_id"`
	SourceGenerationID string                   `json:"source_generation_id"`
	SourceOffset       string                   `json:"source_offset"`
	Sequence           string                   `json:"sequence"`
	RawSHA256          string                   `json:"raw_sha256"`
	Timestamp          time.Time                `json:"@timestamp"`
	ObservedAt         time.Time                `json:"observed_at"`
	ReceivedAt         time.Time                `json:"received_at"`
	Event              struct {
		Kind     string `json:"kind"`
		Dataset  string `json:"dataset"`
		Original string `json:"original"`
	} `json:"event"`
	Source      Endpoint `json:"source"`
	Destination Endpoint `json:"destination"`
	Network     struct {
		Transport string `json:"transport,omitempty"`
		Protocol  string `json:"protocol,omitempty"`
	} `json:"network"`
	Rule struct {
		ID       string `json:"id,omitempty"`
		Name     string `json:"name,omitempty"`
		Revision string `json:"revision,omitempty"`
	} `json:"rule"`
	HTTP struct {
		Method   string `json:"method,omitempty"`
		Hostname string `json:"hostname,omitempty"`
		Path     string `json:"path,omitempty"`
	} `json:"http"`
	Suricata struct {
		FlowID string `json:"flow_id,omitempty"`
		Action string `json:"action,omitempty"`
	} `json:"suricata"`
	Severity       string `json:"severity"`
	EvidenceStatus string `json:"evidence_status"`
}
type SearchRequest struct {
	Start             time.Time               `json:"start"`
	End               time.Time               `json:"end"`
	Page              int                     `json:"page"`
	PageSize          int                     `json:"page_size"`
	Keyword           string                  `json:"keyword"`
	SourceIP          string                  `json:"source_ip"`
	DestinationIP     string                  `json:"destination_ip"`
	Protocol          string                  `json:"protocol"`
	Method            string                  `json:"method"`
	Path              string                  `json:"path"`
	Severity          string                  `json:"severity"`
	Filter            string                  `json:"filter"`
	AssessmentStatus  string                  `json:"assessment_status,omitempty"`
	AssessmentVerdict string                  `json:"assessment_verdict,omitempty"`
	IncludeWorkflow   bool                    `json:"include_workflow,omitempty"`
	WorkflowSelection *AlertWorkflowSelection `json:"-"`
}

func (q SearchRequest) FiltersWorkflow() bool {
	return q.AssessmentStatus != "" || q.AssessmentVerdict != ""
}

type AlertWorkflow struct {
	Status     string `json:"status"`
	Verdict    string `json:"verdict"`
	OwnerID    string `json:"owner_id,omitempty"`
	OwnerName  string `json:"owner_name,omitempty"`
	Revision   int64  `json:"revision"`
	IncidentID string `json:"incident_id,omitempty"`
}

type AlertWorkflowSelection struct {
	EventIDs []string
	Digests  map[string]string
	Exclude  bool
}

type AlertGroup struct {
	Window   time.Time `json:"window"`
	SensorID string    `json:"sensor_id"`
	RuleID   string    `json:"rule_id"`
	Count    int64     `json:"count"`
}

type AlertGroupPage struct {
	Items []AlertGroup `json:"items"`
	Total int64        `json:"total_alerts"`
	Next  string       `json:"next_cursor"`
}
type SearchResult struct {
	Items    []Alert `json:"items"`
	Total    int64   `json:"total"`
	Page     int     `json:"page"`
	PageSize int     `json:"page_size"`
	// Protocols 只供流量检索使用，由平台接口单独输出。
	Protocols []ProtocolCount `json:"-"`
}

// ProtocolCount 的 Protocol 为空表示没有识别出应用协议。
type ProtocolCount struct {
	Protocol string `json:"protocol"`
	Count    int64  `json:"count"`
}

type TrafficSearchRequest struct {
	SearchRequest
	WithProtocols  bool   `json:"with_protocols,omitempty"`
	EventKind      string `json:"event_kind"`
	SensorID       string `json:"sensor_id"`
	RegistrationID string `json:"sensor_registration_id"`
	GenerationID   string `json:"source_generation_id"`
	FlowID         string `json:"flow_id"`
	EndpointA      string `json:"endpoint_a,omitempty"`
	EndpointB      string `json:"endpoint_b,omitempty"`
	Retention      string `json:"session_retention,omitempty"`
}
