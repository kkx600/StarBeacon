// Package syslogdata 固定外部 Syslog 的来源、原始字节和解析质量，不赋予安全处置权限。
package syslogdata

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/privatefile"
)

const MaxSources = 16
const MaxMessageBytes = 64 * 1024
const ParserVersion = "leodido/go-syslog/v4@v4.6.0/strict-1"
const Schema = "syslog.raw.v1"

var ErrInput = errors.New("Syslog 来源或数据格式无效")
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func ValidID(s string) bool  { return idPattern.MatchString(s) }
func Hash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func validHash(s string) bool {
	_, e := hex.DecodeString(s)
	return len(s) == 64 && strings.ToLower(s) == s && e == nil
}
func validText(s string, n int) bool {
	return s != "" && len(s) <= n && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

type TLSFiles struct {
	CertificateFile    string   `json:"certificate_file"`
	PrivateKeyFile     string   `json:"private_key_file"`
	ClientCAFile       string   `json:"client_ca_file"`
	ClientFingerprints []string `json:"client_fingerprints"`
}

type Source struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	NetworkDomain         string   `json:"network_domain"`
	Listen                string   `json:"listen"`
	Transport             string   `json:"transport"`
	Format                string   `json:"format"`
	Timezone              string   `json:"timezone"`
	YearPolicy            string   `json:"year_policy"`
	AllowedPeers          []string `json:"allowed_peers"`
	AcceptUnauthenticated bool     `json:"accept_unauthenticated"`
	AcceptDatagramLoss    bool     `json:"accept_datagram_loss"`
	MaxMessageBytes       int      `json:"max_message_bytes"`
	MaxConnections        int      `json:"max_connections"`
	MaxEventsPerSecond    int      `json:"max_events_per_second"`
	TLS                   TLSFiles `json:"tls"`
}

func (s Source) Validate() error {
	if problem := s.problem(); problem != "" {
		return fmt.Errorf("%w：来源 %q 的 %s", ErrInput, s.ID, problem)
	}
	return nil
}

// problem 返回首个不合要求的字段及取值要求，全部有效时返回空字符串。
func (s Source) problem() string {
	address, err := netip.ParseAddrPort(s.Listen)
	switch {
	case !ValidID(s.ID):
		return "id 须为 1–64 位小写字母、数字、下划线或连字符"
	case !validText(s.Name, 128):
		return "name 须为 1–128 个字符"
	case !ValidID(s.NetworkDomain):
		return "network_domain 须为 1–64 位小写字母、数字、下划线或连字符"
	case err != nil || address.Port() < 1024 || address.Addr().IsMulticast() || address.Addr().Is4In6() || address.Addr().Zone() != "" || address.String() != s.Listen:
		return "listen 须为本机 IP 与 1024–65535 端口"
	case s.MaxMessageBytes < 256 || s.MaxMessageBytes > MaxMessageBytes:
		return "max_message_bytes 须为 256–65536"
	case s.MaxConnections < 1 || s.MaxConnections > 32:
		return "max_connections 须为 1–32"
	case s.MaxEventsPerSecond < 1 || s.MaxEventsPerSecond > 10000:
		return "max_events_per_second 须为 1–10000"
	case len(s.AllowedPeers) < 1 || len(s.AllowedPeers) > 32:
		return "allowed_peers 须为 1–32 个网段"
	}
	seen := map[string]bool{}
	for _, raw := range s.AllowedPeers {
		p, e := netip.ParsePrefix(raw)
		if e != nil || p.Masked().String() != raw || p.Addr().Is4In6() || seen[raw] {
			return "allowed_peers 须为不重复的规范网段，例如 192.0.2.0/24"
		}
		seen[raw] = true
	}
	switch s.Format {
	case "rfc3164":
		if _, e := time.LoadLocation(s.Timezone); e != nil || s.Timezone == "" {
			return "timezone 须为 IANA 时区，例如 Asia/Shanghai"
		}
		if s.YearPolicy != "nearest_received_year" {
			return "year_policy 须为 nearest_received_year"
		}
	case "rfc5424":
		if s.Timezone != "" || s.YearPolicy != "" {
			return "timezone 和 year_policy 须留空，rfc5424 自带时区与年份"
		}
	default:
		return "format 须为 rfc5424 或 rfc3164"
	}
	switch s.Transport {
	case "tls":
		if s.AcceptUnauthenticated || s.AcceptDatagramLoss {
			return "accept_unauthenticated 和 accept_datagram_loss 在 tls 下须为 false"
		}
		if !filepath.IsAbs(s.TLS.CertificateFile) || !filepath.IsAbs(s.TLS.PrivateKeyFile) || !filepath.IsAbs(s.TLS.ClientCAFile) {
			return "tls 证书、私钥和客户端 CA 须为绝对路径"
		}
		if len(s.TLS.ClientFingerprints) < 1 || len(s.TLS.ClientFingerprints) > 8 {
			return "tls.client_fingerprints 须为 1–8 个"
		}
		seen = map[string]bool{}
		for _, f := range s.TLS.ClientFingerprints {
			if !validHash(f) || seen[f] {
				return "tls.client_fingerprints 须为不重复的小写 SHA-256"
			}
			seen[f] = true
		}
	case "tcp", "udp":
		if !s.AcceptUnauthenticated {
			return "accept_unauthenticated 在 tcp 和 udp 下须为 true"
		}
		if s.AcceptDatagramLoss != (s.Transport == "udp") {
			return "accept_datagram_loss 仅在 udp 下为 true"
		}
		if s.TLS.CertificateFile != "" || s.TLS.PrivateKeyFile != "" || s.TLS.ClientCAFile != "" || len(s.TLS.ClientFingerprints) != 0 {
			return "tls 须留空"
		}
	default:
		return "transport 须为 tls、tcp 或 udp"
	}
	return ""
}

func (s Source) SHA256() string { raw, _ := json.Marshal(s); return Hash(raw) }
func (s Source) Allows(peer netip.Addr) bool {
	peer = peer.Unmap()
	if !peer.IsValid() || peer.IsUnspecified() || peer.IsMulticast() {
		return false
	}
	for _, raw := range s.AllowedPeers {
		p, e := netip.ParsePrefix(raw)
		if e == nil && p.Contains(peer) {
			return true
		}
	}
	return false
}

type File struct {
	SchemaVersion string   `json:"schema_version"`
	Sources       []Source `json:"sources"`
}

func LoadFile(path string) (File, error) {
	var file File
	raw, err := privatefile.Read(path, 128*1024)
	if err != nil {
		return file, fmt.Errorf("%w：来源文件须为仅所有者可读的普通文件，最大 128 KiB", ErrInput)
	}
	if err := decodeStrict(raw, &file); err != nil {
		return file, fmt.Errorf("%w：来源文件不是有效 JSON，或含有重复、未知字段", ErrInput)
	}
	if file.SchemaVersion != "syslog.sources.v1" || len(file.Sources) > MaxSources {
		return file, fmt.Errorf("%w：schema_version 须为 syslog.sources.v1，来源最多 %d 个", ErrInput, MaxSources)
	}
	ids, endpoints := map[string]bool{}, map[string]bool{}
	for _, s := range file.Sources {
		key := s.Listen + "/tcp"
		if s.Transport == "udp" {
			key = s.Listen + "/udp"
		}
		if err := s.Validate(); err != nil {
			return File{}, err
		}
		if ids[s.ID] || endpoints[key] {
			return File{}, fmt.Errorf("%w：来源 %q 的 id 或监听地址与其他来源重复", ErrInput, s.ID)
		}
		ids[s.ID], endpoints[key] = true, true
	}
	return file, nil
}
