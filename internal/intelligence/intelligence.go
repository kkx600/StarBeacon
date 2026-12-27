// Package intelligence 维护威胁情报来源、版本与观察命中契约。
package intelligence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/outbound"
)

const (
	STIX             = "stix_2_1"
	MISP             = "misp_json"
	Active           = "active"
	Paused           = "paused"
	Withdrawn        = "withdrawn"
	MaxBytes         = 1536 * 1024
	MaxItems         = 2000
	MaxSources       = 64
	MaxCurrent       = 1_000_000
	MaxVersions      = 5 * MaxCurrent
	MaxHistoryEvents = 5000
	MaxHistoryHits   = 5000
	Queue            = "intelligence"
)

var (
	ErrInput    = errors.New("威胁情报参数、文档或来源版本无效")
	ErrLimit    = errors.New("威胁情报已达数量、体积或扫描上限")
	ErrUpstream = errors.New("情报来源响应不可用或分页不完整")
)

type SourceSpec struct {
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	License   string `json:"license"`
	Sharing   string `json:"sharing"`
	Residency string `json:"residency"`
	Trust     string `json:"trust"`
	Format    string `json:"format"`
	Endpoint  string `json:"endpoint,omitempty"`
	Method    string `json:"method,omitempty"`
	Auth      string `json:"auth,omitempty"`
	Username  string `json:"username,omitempty"`
}

// Invalid 说明哪一项输入不符合要求，供接口直接展示。
func Invalid(reason string) error { return fmt.Errorf("%w：%s", ErrInput, reason) }

func (s *SourceSpec) Validate(policy outbound.Policy, secret string) error {
	s.Name, s.Owner, s.License, s.Residency = strings.TrimSpace(s.Name), strings.TrimSpace(s.Owner), strings.TrimSpace(s.License), strings.TrimSpace(s.Residency)
	for _, field := range []struct {
		label, value string
		limit        int
	}{{"名称", s.Name, 120}, {"维护人", s.Owner, 120}, {"使用授权", s.License, 512}, {"数据驻留位置", s.Residency, 120}} {
		if !textValid(field.value, field.limit) {
			return Invalid(fmt.Sprintf("%s须为 1–%d 字节，不能包含控制字符", field.label, field.limit))
		}
	}
	if (s.Format != STIX && s.Format != MISP) || (s.Sharing != "tenant" && s.Sharing != "restricted") ||
		!slices.Contains([]string{"unverified", "trusted"}, s.Trust) {
		return ErrInput
	}
	if s.Endpoint == "" {
		if s.Method != "" || s.Auth != "" || s.Username != "" || secret != "" {
			return Invalid("离线导入的情报源不能填写认证信息")
		}
		return nil
	}
	u, err := policy.URL(s.Endpoint)
	switch {
	case err != nil:
		return Invalid("同步地址无效，或不在部署管理员允许的范围内")
	case u.RawQuery != "" || u.ForceQuery || u.String() != s.Endpoint:
		return Invalid("同步地址不能包含查询参数")
	case s.Format == STIX && !strings.HasSuffix(u.Path, "/objects/"):
		return Invalid("TAXII 2.1 同步地址须以 /objects/ 结尾")
	case s.Method == "search" && !strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/attributes/restSearch"):
		return Invalid("MISP 检索接口地址须以 /attributes/restSearch 结尾")
	case s.Format == STIX && s.Method != "get", s.Format == MISP && !slices.Contains([]string{"get", "search"}, s.Method):
		return ErrInput
	}
	switch s.Auth {
	case "none":
		if s.Username == "" && secret == "" {
			return nil
		}
	case "basic":
		if s.Format == STIX && textValid(s.Username, 120) && !strings.Contains(s.Username, ":") && textValid(secret, 2048) {
			return nil
		}
	case "token":
		if s.Username == "" && textValid(secret, 2048) && !strings.ContainsAny(secret, " \t") {
			return nil
		}
	}
	return Invalid("认证方式与填写的账号或凭据不一致")
}

func textValid(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) == -1
}

type NewSource struct {
	SourceSpec
	Secret string `json:"secret,omitempty"`
}

type Source struct {
	SourceSpec
	ID            string    `json:"id"`
	Revision      int64     `json:"revision"`
	State         string    `json:"state"`
	UpdatedAt     time.Time `json:"updated_at"`
	HasCredential bool      `json:"has_credential"`
}

type Version struct {
	UpstreamID string     `json:"upstream_id"`
	Version    string     `json:"version"`
	Kind       string     `json:"kind"`
	Value      string     `json:"value"`
	Direction  string     `json:"direction,omitempty"`
	ValidFrom  time.Time  `json:"valid_from"`
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	State      string     `json:"state"`
}

type Indicator struct {
	Version
	SourceID     string    `json:"source_id"`
	CurrentState string    `json:"current_state,omitempty"`
	AdmittedAt   time.Time `json:"-"`
}

type Preview struct {
	Supported int       `json:"supported"`
	Skipped   int       `json:"skipped"`
	Withdrawn int       `json:"withdrawn"`
	Items     []Version `json:"items"`
}

type Feed struct {
	Versions []Version
	Skipped  int
	Pages    [][]byte
	Cursor   string
	More     bool
}

func (f Feed) Preview() Preview {
	out := Preview{Skipped: f.Skipped, Items: []Version{}}
	for _, v := range f.Versions {
		switch v.State {
		case Active:
			out.Supported++
		case Withdrawn:
			out.Withdrawn++
		default:
			out.Skipped++
			continue
		}
		if len(out.Items) < 20 {
			out.Items = append(out.Items, v)
		}
	}
	return out
}

type Import struct {
	ExpectedRevision int64           `json:"expected_revision"`
	Mode             string          `json:"mode"`
	Document         json.RawMessage `json:"document,omitempty"`
}

func (c Import) Validate() error {
	if c.ExpectedRevision < 1 || (c.Mode != "incremental" && c.Mode != "full") {
		return ErrInput
	}
	if len(c.Document) > 0 {
		_, err := DocumentBytes(c.Document)
		return err
	}
	return nil
}

func DocumentBytes(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, ErrInput
	}
	if trimmed[0] == '"' {
		var value string
		if err := json.Unmarshal(trimmed, &value); err != nil {
			return nil, ErrInput
		}
		raw = []byte(value)
	}
	if len(raw) == 0 || len(raw) > MaxBytes {
		return nil, ErrLimit
	}
	return raw, nil
}

func (c Import) Fingerprint() string {
	return Hash([]any{c.ExpectedRevision, c.Mode, RawHash(c.Document)})
}

type Sync struct {
	ID             string    `json:"id"`
	SourceID       string    `json:"source_id"`
	Revision       int64     `json:"revision"`
	Mode           string    `json:"mode"`
	State          string    `json:"state"`
	Code           string    `json:"code,omitempty"`
	EvidenceSHA256 string    `json:"evidence_sha256,omitempty"`
	Supported      int       `json:"supported"`
	Skipped        int       `json:"skipped"`
	Withdrawn      int       `json:"withdrawn"`
	CreatedAt      time.Time `json:"created_at"`
}

type StateChange struct {
	ExpectedRevision int64  `json:"expected_revision"`
	State            string `json:"state"`
}

type Page[T any] struct {
	Items []T   `json:"items"`
	Total int64 `json:"total"`
}

type Query struct {
	SourceID string
	JobID    string
	Limit    int
	Offset   int
}

func (q Query) Valid() bool {
	return (q.SourceID == "" || contract.ValidID(q.SourceID)) && (q.JobID == "" || contract.ValidID(q.JobID)) && q.Limit >= 1 && q.Limit <= 100 && q.Offset >= 0 && q.Offset <= 100000
}

type HistoryInput struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Dataset  string    `json:"dataset"`
	SourceID string    `json:"source_id,omitempty"`
	SensorID string    `json:"sensor_id,omitempty"`
}

func (h HistoryInput) Valid(now time.Time) bool {
	return !h.Start.IsZero() && h.End.After(h.Start) && h.End.Sub(h.Start) <= 7*24*time.Hour && !h.End.After(now) &&
		(h.Dataset == "alerts" || h.Dataset == "context") && (h.SensorID == "" || h.Dataset == "context" && contract.ValidID(h.SensorID)) &&
		(h.SourceID == "" || contract.ValidID(h.SourceID))
}

type Args struct {
	TenantID string `json:"tenant_id"`
	ID       string `json:"id"`
}

func (Args) Kind() string { return "intelligence_history" }

type HistoryJob struct {
	HistoryInput
	ID         string         `json:"id"`
	State      string         `json:"state"`
	Code       string         `json:"code,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Scanned    int            `json:"scanned"`
	Hits       int            `json:"hits"`
	Coverage   map[string]int `json:"coverage"`
}

func Hash(value any) string {
	b, _ := json.Marshal(value)
	return RawHash(b)
}

func ID(prefix string, parts ...string) string { return prefix + Hash(parts)[:48] }

func RawHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
