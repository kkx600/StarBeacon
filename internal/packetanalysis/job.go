package packetanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

const (
	Queue   = "packet_analysis"
	Profile = "tshark-4.6.9-offline-v1"
	// 协议树用完预算后，其余报文只保留摘要。
	MaxTreeBytes      = 100 << 20
	MaxRowBytes       = 256 << 20
	MaxCaptureBytes   = 100 << 20
	MaxExportMapBytes = 64 << 20
	// 制品包含压缩后的逐包结果、匹配原包和对照表。
	MaxArtifactBytes = 300 << 20
)

var ErrJobInput = errors.New("请选择一个获准读取的原包归档或样本，并使用有效的显示过滤器")
var ErrJobLimit = errors.New("数据包分析任务或输入超过预算")

type Input struct {
	ArchiveID           string `json:"archive_id,omitempty"`
	SampleID            string `json:"sample_id,omitempty"`
	Filter              string `json:"filter"`
	IncludeDependencies bool   `json:"include_dependencies,omitempty"`
}

func (r Input) Validate() error {
	if (r.ArchiveID == "") == (r.SampleID == "") ||
		(r.ArchiveID != "" && !contract.ValidID(r.ArchiveID)) ||
		(r.SampleID != "" && !contract.ValidID(r.SampleID)) {
		return ErrJobInput
	}
	_, err := NativeArguments(r.Filter)
	return err
}

func (r Input) Fingerprint() string {
	r.Filter = strings.TrimSpace(r.Filter)
	data, _ := json.Marshal(r)
	return digest(data)
}

type Source struct {
	ID             string     `json:"id"`
	Kind           string     `json:"kind"`
	Format         string     `json:"format"`
	Version        string     `json:"version,omitempty"`
	ManifestSHA256 string     `json:"manifest_sha256,omitempty"`
	RawSHA256      string     `json:"raw_sha256"`
	RawBytes       int64      `json:"raw_bytes"`
	PacketCount    uint64     `json:"packets,omitempty"`
	AvailableUntil time.Time  `json:"available_until"`
	CaptureStart   *time.Time `json:"capture_start,omitempty"`
	CaptureEnd     *time.Time `json:"capture_end,omitempty"`
	Retention      string     `json:"retention,omitempty"`
}

// Limit 记录结果因预算停在哪个输入序号。其后的报文没有检查，不代表没有匹配。
type Limit struct {
	Reason  string `json:"reason"`
	Through uint32 `json:"through_ordinal"`
}

type Job struct {
	ID                  string                          `json:"id"`
	State               string                          `json:"state"`
	Code                string                          `json:"code,omitempty"`
	Profile             string                          `json:"profile"`
	Source              Source                          `json:"source"`
	Hits                int                             `json:"hits"`
	IncludeDependencies bool                            `json:"include_dependencies"`
	Timing              []DirectionWindow               `json:"direction_timing,omitempty"`
	Session             *packetarchive.TCPQualification `json:"session_qualification,omitempty"`
	Limit               *Limit                          `json:"limit,omitempty"`
	Artifact            *Artifact                       `json:"artifact,omitempty"`
	HoldUntil           time.Time                       `json:"hold_until,omitzero"`
	CreatedAt           time.Time                       `json:"created_at"`
	ExpiresAt           time.Time                       `json:"expires_at"`
	ResultUntil         time.Time                       `json:"result_until"`
}

type Args struct {
	TenantID string `json:"tenant_id"`
	ID       string `json:"id"`
}

func (Args) Kind() string { return Queue }

func JobID(tenant, owner, key string) string {
	return "pcap_" + digest([]byte(tenant + "\x00" + owner + "\x00" + key))[:48]
}

type Artifact struct {
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
	Version string `json:"-"`
}

type ResultPacket struct {
	Frame
	Protocols        []string           `json:"protocols"`
	ProtocolEvidence []ProtocolEvidence `json:"protocol_evidence,omitempty"`
	Flows            []ProtocolFlow     `json:"observed_flows,omitempty"`
	DependsOn        []uint32           `json:"depends_on,omitempty"`
	Layers           []ProtocolNode     `json:"layers,omitempty"`
	FieldsLimited    bool               `json:"fields_limited,omitempty"`
	LayersOmitted    bool               `json:"layers_omitted,omitempty"`
}

type Page struct {
	Items []ResultPacket `json:"items"`
	Next  uint32         `json:"next,omitempty"`
	Hits  int            `json:"hits"`
}

func digest(data []byte) string {
	value := sha256.Sum256(data)
	return hex.EncodeToString(value[:])
}
