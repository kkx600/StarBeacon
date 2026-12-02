// Package rulesource 校验签名规则渠道和上游制品的边界。
package rulesource

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

const (
	MaxRootBytes     = 64 << 10
	MaxTargetBytes   = 2 << 20
	MaxArchiveBytes  = 16 << 20
	MaxRulesBytes    = 900 << 10
	MaxMetadataBytes = 512 << 10
	MaxRoles         = 48
)

var (
	ErrInput     = errors.New("规则来源、渠道或订阅期限无效")
	ErrTrust     = errors.New("规则来源未通过 TUF 信任校验")
	ErrTransport = errors.New("规则来源访问失败或超过读取预算")
	ErrPayload   = errors.New("规则制品格式、体积或目录无效")
)

type Channel struct {
	Name           string `json:"name"`
	License        string `json:"license"`
	Mode           string `json:"mode"`
	MetadataURL    string `json:"metadata_url,omitempty"`
	TargetsURL     string `json:"targets_url,omitempty"`
	Target         string `json:"target"`
	RefreshMinutes int    `json:"refresh_minutes"`
}

type Proof struct {
	RootVersion      int64     `json:"root_version"`
	TimestampVersion int64     `json:"timestamp_version"`
	SnapshotVersion  int64     `json:"snapshot_version"`
	TargetsVersion   int64     `json:"targets_version"`
	ExpiresAt        time.Time `json:"expires_at"`
	SHA256           string    `json:"sha256"`
}

type Source struct {
	ID            string     `json:"id"`
	Revision      int64      `json:"revision"`
	Channel       Channel    `json:"channel"`
	RootSHA256    string     `json:"root_sha256"`
	Enabled       bool       `json:"enabled"`
	LastState     string     `json:"last_state"`
	LastCode      string     `json:"last_code"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	NextAt        *time.Time `json:"next_at,omitempty"`
}

type Snapshot struct {
	ID          string    `json:"id"`
	SourceID    string    `json:"source_id"`
	Proof       Proof     `json:"proof"`
	RulesText   string    `json:"rules_text,omitempty"`
	RulesSHA256 string    `json:"rules_sha256"`
	CreatedAt   time.Time `json:"created_at"`
}

var artifactPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)

func validPath(name string) bool {
	return artifactPath.MatchString(name) && path.Clean(name) == name &&
		!strings.Contains(name, "/.") && !strings.HasSuffix(name, "/")
}

func cleanLabel(input string, maxBytes int) (string, bool) {
	value := strings.TrimSpace(input)
	return value, value != "" && len(value) <= maxBytes && utf8.ValidString(value) &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func (c Channel) Validate(policy outbound.Policy) (Channel, error) {
	var name, license bool
	c.Name, name = cleanLabel(c.Name, 160)
	c.License, license = cleanLabel(c.License, 256)
	if !name || !license || !validPath(c.Target) ||
		(!strings.HasSuffix(c.Target, ".rules") && !strings.HasSuffix(c.Target, ".tar.gz")) {
		return Channel{}, ErrInput
	}
	switch c.Mode {
	case "online":
		if c.RefreshMinutes != 0 && (c.RefreshMinutes < 15 || c.RefreshMinutes > 10_080) {
			return Channel{}, ErrInput
		}
		metadata, err := sourceDirectory(c.MetadataURL, policy)
		if err != nil {
			return Channel{}, err
		}
		targets, err := sourceDirectory(c.TargetsURL, policy)
		if err != nil {
			return Channel{}, err
		}
		c.MetadataURL, c.TargetsURL = metadata.String(), targets.String()
	case "offline":
		if c.MetadataURL != "" || c.TargetsURL != "" || c.RefreshMinutes != 0 {
			return Channel{}, ErrInput
		}
	default:
		return Channel{}, ErrInput
	}
	return c, nil
}

func sourceDirectory(raw string, policy outbound.Policy) (*url.URL, error) {
	u, err := policy.URL(strings.TrimSpace(raw))
	if err != nil || u.ForceQuery || u.RawQuery != "" || u.RawPath != "" || strings.ContainsAny(u.Path, "\\\x00\r\n") {
		return nil, ErrInput
	}
	if original := strings.TrimSuffix(u.Path, "/"); original != "" && path.Clean(original) != original {
		return nil, ErrInput
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u, nil
}

func Rules(filename string, payload []byte) (string, error) {
	if len(payload) == 0 || len(payload) > MaxTargetBytes {
		return "", ErrPayload
	}
	if strings.HasSuffix(filename, ".rules") {
		return rulesText(payload)
	}
	if !strings.HasSuffix(filename, ".tar.gz") {
		return "", ErrPayload
	}
	compressed, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return "", ErrPayload
	}
	defer compressed.Close()
	// 按归档顺序组合规则，解压预算同时包含文件头、许可文本和填充。
	unpacked := &io.LimitedReader{R: compressed, N: 4 << 20}
	archive := tar.NewReader(unpacked)
	var combined bytes.Buffer
	seen := map[string]bool{}
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(seen) >= 128 || !validPath(header.Name) || seen[header.Name] ||
			(header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) ||
			header.Size < 0 || header.Size > MaxRulesBytes {
			return "", ErrPayload
		}
		seen[header.Name] = true
		if !strings.HasSuffix(header.Name, ".rules") {
			name := path.Base(header.Name)
			if (name != "LICENSE" && name != "README" && name != "README.md") || header.Size > 64<<10 {
				return "", ErrPayload
			}
			continue
		}
		if header.Size+int64(combined.Len())+1 > MaxRulesBytes {
			return "", ErrPayload
		}
		if _, err := io.CopyN(&combined, archive, header.Size); err != nil {
			return "", ErrPayload
		}
		combined.WriteByte('\n')
	}
	if _, err := io.Copy(io.Discard, unpacked); err != nil || unpacked.N == 0 {
		return "", ErrPayload
	}
	return rulesText(combined.Bytes())
}

func rulesText(payload []byte) (string, error) {
	if len(payload) == 0 || len(payload) > MaxRulesBytes || !utf8.Valid(payload) ||
		bytes.IndexByte(payload, 0) >= 0 || len(bytes.TrimSpace(payload)) == 0 {
		return "", ErrPayload
	}
	return string(payload), nil
}
