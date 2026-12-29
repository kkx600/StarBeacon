package packetarchive

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/packetpolicy"
	bolt "go.etcd.io/bbolt"
)

const (
	RetentionSmart     = packetpolicy.Smart
	RetentionFull      = packetpolicy.Full
	RetentionAlertOnly = packetpolicy.AlertOnly

	retainAll       = "retained"
	retainPrefix    = "policy_truncated"
	retainMetadata  = "metadata_only"
	skipClustering  = "packet_seal_skip_clustering"
	skipCompression = "packet_seal_skip_compression"
	keepRaw         = "packet_seal_raw_fallback"
	invalidPolicy   = "packet_seal_policy_unavailable"
	alertGap        = "packet_seal_alert_window_unavailable"
	sessionBudget   = "packet_seal_session_budget"

	// 清单列出的会话明细数。其余会话同样按策略处理，只合并计数。
	maxSessionRecords = 1024
	// 封段时在内存中跟踪的会话数，最多约占 100 MiB。超出后新出现的会话原样保留。
	maxTrackedSessions = 1 << 16
	maxPolicyBytes     = packetpolicy.MaxBytes
)

var retentionPolicies = []byte("packet_retention_policies")

type RetentionPolicy = packetpolicy.Policy

// EnsureRetentionFile 在首次启动时建立默认策略，即智能留存。已有的文件保持不变，修改由页面或平台提交。
func EnsureRetentionFile(path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = file.WriteString(`{"network_domain":"default","revision":1}` + "\n")
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		_ = os.Remove(path)
	}
	return err
}

func readRetentionPolicy(path string) (RetentionPolicy, error) {
	policy := RetentionPolicy{Mode: RetentionSmart, PlainBytes: 1 << 20}
	encrypted, dedup := 16<<10, 50
	policy.EncryptedBytes, policy.DedupMillis = &encrypted, &dedup
	file, err := openFile(path, maxPolicyBytes)
	if err != nil {
		return policy, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxPolicyBytes+1))
	if err != nil {
		return policy, err
	}
	fields := []string{"network_domain", "revision", "mode", "encrypted_bytes", "plain_bytes", "dedup_millis", "protect", "observe", "rules", "networks", "ports", "protocols", "keep", "bytes"}
	if contract.JSONFields(string(raw), fields, maxPolicyBytes) != nil || json.Unmarshal(raw, &policy) != nil || !policy.Valid() {
		return policy, ErrIntegrity
	}
	return policy, nil
}

// 保留摘要只描述成功写入热段的字节。网卡截断和丢包仍由原捕获字段说明。
type RetentionSummary struct {
	NetworkDomain             string `json:"network_domain"`
	PolicyRevision            uint64 `json:"policy_revision"`
	Mode                      string `json:"mode"`
	OriginalPackets           uint64 `json:"original_packets"`
	OriginalBytes             uint64 `json:"original_bytes"`
	RetainedBytes             uint64 `json:"retained_bytes"`
	UnclassifiedBytes         uint64 `json:"unclassified_bytes"`
	UnclassifiedRetainedBytes uint64 `json:"unclassified_retained_bytes"`
	DuplicateBytes            uint64 `json:"duplicate_bytes"`
	OmittedSessions           uint64 `json:"omitted_sessions,omitempty"`
	Degradation               string `json:"degradation,omitempty"`
	// Rules 是参与裁剪的自定义规则数。
	Rules int `json:"rules,omitempty"`
}

type RetentionSession struct {
	flowKey
	FirstPacket    uint64    `json:"first_packet"`
	StartedAt      time.Time `json:"started_at"`
	EndedAt        time.Time `json:"ended_at"`
	Protocol       string    `json:"protocol"`
	State          string    `json:"state"`
	OriginalBytes  uint64    `json:"original_bytes"`
	RetainedBytes  uint64    `json:"retained_bytes"`
	PolicyRevision uint64    `json:"policy_revision"`
}

func retentionState(original, retained uint64) string {
	switch {
	case retained == original:
		return retainAll
	case retained == 0:
		return retainMetadata
	default:
		return retainPrefix
	}
}

func (r RetentionSummary) valid(c Capture) bool {
	switch r.Degradation {
	case "", skipClustering, skipCompression, sessionBudget:
	case keepRaw, invalidPolicy, alertGap:
		if r.Mode != RetentionFull {
			return false
		}
	default:
		return false
	}
	if r.PolicyRevision == 0 {
		if r.NetworkDomain != "" || r.Degradation != invalidPolicy {
			return false
		}
	} else if r.PolicyRevision > packetpolicy.MaxRevision || !contract.ValidID(r.NetworkDomain) {
		return false
	}
	return packetpolicy.ValidMode(r.Mode) && r.OriginalPackets >= c.Packets && r.OriginalPackets <= MaxCapturePackets &&
		r.OriginalBytes >= r.OriginalPackets && r.OriginalBytes <= uint64(MaxSegmentBytes) && r.OriginalBytes >= r.RetainedBytes &&
		r.RetainedBytes == c.PacketBytes && r.DuplicateBytes <= r.OriginalBytes-r.RetainedBytes &&
		r.UnclassifiedBytes <= r.OriginalBytes && r.UnclassifiedRetainedBytes <= r.UnclassifiedBytes &&
		r.UnclassifiedRetainedBytes <= r.RetainedBytes && r.OmittedSessions <= r.UnclassifiedBytes &&
		r.Rules >= 0 && (r.Mode != RetentionFull || r.Rules > 0 || r.OriginalPackets == c.Packets && r.OriginalBytes == r.RetainedBytes)
}

func (m Manifest) validRetention() bool {
	r := m.Capture.Retention
	if r == nil {
		return len(m.Sessions) == 0
	}
	if len(m.Sessions) > maxSessionRecords {
		return false
	}
	original, retained := r.UnclassifiedBytes, r.UnclassifiedRetainedBytes
	var previous uint64
	for _, flow := range m.Sessions {
		switch flow.Protocol {
		case "tcp", "http", "tls", "ssh", "smb", "ftp-data":
			if flow.Transport != "tcp" {
				return false
			}
		case "udp", "quic":
			if flow.Transport != "udp" {
				return false
			}
		case "nfs":
			// NFS 的 ONC RPC 请求和回执都可以用 TCP 或 UDP 承载。
		default:
			return false
		}
		if !flow.flowKey.valid() || flow.PolicyRevision != r.PolicyRevision || flow.FirstPacket <= previous || flow.FirstPacket > r.OriginalPackets ||
			flow.StartedAt.IsZero() || flow.EndedAt.Before(flow.StartedAt) || flow.OriginalBytes == 0 || flow.RetainedBytes > flow.OriginalBytes ||
			flow.OriginalBytes > r.OriginalBytes-original || flow.RetainedBytes > r.RetainedBytes-retained || flow.State != retentionState(flow.OriginalBytes, flow.RetainedBytes) {
			return false
		}
		original += flow.OriginalBytes
		retained += flow.RetainedBytes
		previous = flow.FirstPacket
	}
	return original == r.OriginalBytes && retained == r.RetainedBytes
}

type sealPlan struct {
	Policy      RetentionPolicy `json:"policy"`
	AlertCutoff uint64          `json:"alert_cutoff"`
	Degradation string          `json:"degradation,omitempty"`
}

// freezeRetention 冻结本段的留存策略。waiting 是已封存但还没有轮到压缩的段数，压缩跟不上时才降级；
// 上传缓慢时继续充分压缩，改传原件只会更慢。
func freezeRetention(tx *bolt.Tx, policy RetentionPolicy, failed bool, waiting int) (*sealPlan, error) {
	plan := &sealPlan{Policy: policy, AlertCutoff: uint64(tx.ID())}
	if failed {
		if !policy.Valid() {
			plan.Policy = RetentionPolicy{Mode: RetentionFull}
		}
		plan.Degradation = invalidPolicy
		return plan, nil
	}
	bucket, err := tx.CreateBucketIfNotExists(retentionPolicies)
	if err != nil {
		return nil, err
	}
	key := []byte(policy.NetworkDomain)
	var previous RetentionPolicy
	if raw := bucket.Get(key); raw != nil {
		if json.Unmarshal(raw, &previous) != nil || !previous.Valid() {
			return nil, ErrIntegrity
		}
	}
	if policy.Revision < previous.Revision || policy.Revision == previous.Revision && !previous.Equal(policy) {
		plan.Policy, plan.Degradation = previous, invalidPolicy
		return plan, nil
	}
	if policy.Revision > previous.Revision {
		raw, err := json.Marshal(policy)
		if err != nil {
			return nil, err
		}
		if err = bucket.Put(key, raw); err != nil {
			return nil, err
		}
	}
	switch {
	case waiting >= 8:
		plan.Degradation = keepRaw
	case waiting >= 5:
		plan.Degradation = skipCompression
	case waiting >= 2:
		plan.Degradation = skipClustering
	}
	return plan, nil
}

func (p sealPlan) rawFallback() bool {
	return p.Degradation == keepRaw || p.Degradation == invalidPolicy
}

func (p sealPlan) summary(c Capture) RetentionSummary {
	mode, rules := p.Policy.Mode, len(p.Policy.Rules)
	if p.rawFallback() {
		mode, rules = RetentionFull, 0
	}
	return RetentionSummary{NetworkDomain: p.Policy.NetworkDomain, PolicyRevision: p.Policy.Revision, Mode: mode,
		OriginalPackets: c.Packets, OriginalBytes: c.PacketBytes, RetainedBytes: c.PacketBytes, Degradation: p.Degradation, Rules: rules}
}
