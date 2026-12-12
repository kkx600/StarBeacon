// Package rulepolicy 编译带范围和有效期的 Suricata 告警例外。
package rulepolicy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/rulegen"
)

const marker = "# starbeacon-exceptions-v1 "
const MaxEntries = 64
const MaxRanges = 64
const MaxScopeRanges = 4096

var ErrPolicy = errors.New("规则告警例外的 SID、匹配范围、频次或有效期无效")

type Entry struct {
	SID       uint32    `json:"sid"`
	Kind      string    `json:"kind"`
	Track     string    `json:"track"`
	Ranges    []string  `json:"ranges,omitempty"`
	Scope     *Scope    `json:"scope,omitempty"`
	Mode      string    `json:"mode,omitempty"`
	Count     uint32    `json:"count,omitempty"`
	Seconds   uint32    `json:"seconds,omitempty"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Scope struct {
	Kind     string              `json:"kind"`
	ID       string              `json:"id"`
	Networks map[string][]string `json:"networks,omitempty"`
}

func ValidNetworkDomain(value string) bool {
	return value != "" && len(value) <= 512 && utf8.ValidString(value) && value == strings.TrimSpace(value) &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func (s Scope) Valid() bool {
	if s.Kind == "network_domain" {
		return ValidNetworkDomain(s.ID)
	}
	return (s.Kind == "organization" || s.Kind == "asset_group") && contract.ValidID(s.ID)
}

func normalizeRanges(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > MaxRanges {
		return nil, ErrPolicy
	}
	ranges := make([]string, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, ErrPolicy
		}
		ranges = append(ranges, prefix.Masked().String())
	}
	slices.Sort(ranges)
	return slices.Compact(ranges), nil
}

func normalizeScope(scope Scope) (*Scope, error) {
	if !scope.Valid() || len(scope.Networks) == 0 {
		return nil, ErrPolicy
	}
	networks := make(map[string][]string, len(scope.Networks))
	total := 0
	for domain, values := range scope.Networks {
		if !ValidNetworkDomain(domain) || scope.Kind == "network_domain" && scope.ID != domain {
			return nil, ErrPolicy
		}
		ranges, err := normalizeRanges(values)
		if err != nil {
			return nil, err
		}
		total += len(ranges)
		if total > MaxScopeRanges {
			return nil, ErrPolicy
		}
		networks[domain] = ranges
	}
	scope.Networks = networks
	return &scope, nil
}

type Policy struct {
	Author       string    `json:"author"`
	RegisteredAt time.Time `json:"registered_at"`
	Entries      []Entry   `json:"entries"`
}

// Split 将规则文本中的单个签名范围分离。旧修订无标记时按原样兼容。
func Split(text string) (string, Policy, error) {
	var value Policy
	start := strings.Index(text, "\n"+marker)
	if start < 0 {
		if strings.HasPrefix(text, marker) {
			return "", value, ErrPolicy
		}
		return text, value, nil
	}
	suffix := strings.TrimSuffix(text[start+1:], "\n")
	if !strings.HasPrefix(suffix, marker) || len(suffix) > 180<<10 || strings.ContainsRune(suffix, '\n') {
		return "", value, ErrPolicy
	}
	material, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(suffix, marker))
	if err != nil || json.Unmarshal(material, &value) != nil {
		return "", value, ErrPolicy
	}
	base := text[:start]
	canonical, err := Encode(base, value)
	if err != nil || canonical != text {
		return "", Policy{}, ErrPolicy
	}
	return base, value, nil
}

func Encode(base string, policy Policy) (string, error) {
	if strings.HasPrefix(base, marker) || strings.Contains(base, "\n"+marker) || !contract.ValidID(policy.Author) ||
		policy.RegisteredAt.Year() < 2000 || policy.RegisteredAt.Year() > 2100 || len(policy.Entries) < 1 || len(policy.Entries) > MaxEntries {
		return "", ErrPolicy
	}
	sids, err := rulegen.RuleSIDs(base)
	if err != nil {
		return "", ErrPolicy
	}
	known := make(map[uint32]bool, len(sids))
	for _, sid := range sids {
		known[sid] = true
	}
	for line := range strings.SplitSeq(base, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, declaration := range signatureGID.FindAllStringSubmatch(line, -1) {
			if declaration[1] != "1" {
				lineSIDs, err := rulegen.RuleSIDs(line)
				if err != nil {
					return "", ErrPolicy
				}
				for _, sid := range lineSIDs {
					delete(known, sid)
				}
			}
		}
	}
	entries := slices.Clone(policy.Entries)
	seen := map[uint32]bool{}
	for i, entry := range entries {
		if !known[entry.SID] || seen[entry.SID] || !entry.ExpiresAt.After(policy.RegisteredAt) || entry.ExpiresAt.Year() > 2100 ||
			entry.Reason != strings.TrimSpace(entry.Reason) || len(entry.Reason) == 0 || len(entry.Reason) > 480 ||
			!utf8.ValidString(entry.Reason) || strings.IndexFunc(entry.Reason, unicode.IsControl) >= 0 {
			return "", ErrPolicy
		}
		seen[entry.SID] = true
		entry.ExpiresAt = entry.ExpiresAt.UTC()
		switch entry.Kind {
		case "suppress":
			if entry.Track != "by_src" && entry.Track != "by_dst" ||
				entry.Mode != "" || entry.Seconds != 0 || entry.Count != 0 {
				return "", ErrPolicy
			}
			if entry.Scope == nil {
				entry.Ranges, err = normalizeRanges(entry.Ranges)
			} else {
				if len(entry.Ranges) != 0 {
					return "", ErrPolicy
				}
				entry.Scope, err = normalizeScope(*entry.Scope)
			}
			if err != nil {
				return "", err
			}
		case "threshold":
			if entry.Scope != nil || len(entry.Ranges) != 0 || entry.Count < 1 || entry.Count > 1_000_000 || entry.Seconds < 1 || entry.Seconds > 86400 ||
				!slices.Contains([]string{"by_rule", "by_src", "by_dst", "by_both", "by_flow"}, entry.Track) ||
				!slices.Contains([]string{"limit", "threshold", "both"}, entry.Mode) {
				return "", ErrPolicy
			}
		default:
			return "", ErrPolicy
		}
		entries[i] = entry
	}
	slices.SortFunc(entries, func(a, b Entry) int {
		if a.SID < b.SID {
			return -1
		}
		if a.SID > b.SID {
			return 1
		}
		return 0
	})
	policy.Entries, policy.RegisteredAt = entries, policy.RegisteredAt.UTC()
	encoded, err := json.Marshal(policy)
	if err != nil || len(encoded) > 135<<10 {
		return "", ErrPolicy
	}
	return base + "\n" + marker + base64.RawURLEncoding.EncodeToString(encoded) + "\n", nil
}

// Target 返回同一修订在指定网络域的独立制品及下一次到期时间。
func (p Policy) Target(base, domain string, at time.Time) (string, *time.Time, error) {
	target := Policy{Author: p.Author, RegisteredAt: p.RegisteredAt}
	var next *time.Time
	for _, item := range p.Entries {
		if !at.IsZero() && !item.ExpiresAt.After(at) {
			continue
		}
		if item.Scope != nil {
			item.Ranges = item.Scope.Networks[domain]
			if len(item.Ranges) == 0 {
				continue
			}
			item.Scope = nil
		}
		target.Entries = append(target.Entries, item)
		if next == nil || item.ExpiresAt.Before(*next) {
			value := item.ExpiresAt
			next = &value
		}
	}
	if len(target.Entries) == 0 {
		return base, nil, nil
	}
	text, err := Encode(base, target)
	return text, next, err
}

func (p Policy) Scoped() bool {
	return slices.ContainsFunc(p.Entries, func(e Entry) bool { return e.Scope != nil })
}

// 原包回退必须保留每一条例外。到期后不能重新编译为另一份制品冒充原包。
func (p Policy) ValidUntil() *time.Time {
	var first *time.Time
	for _, entry := range p.Entries {
		if first == nil || entry.ExpiresAt.Before(*first) {
			first = &entry.ExpiresAt
		}
	}
	return first
}

// DomainPreview 只显示这个网络域追加的抑制。共有阈值由草稿的基础预览显示。
func (p Policy) DomainPreview(domain string, at time.Time) ([]byte, error) {
	var result Policy
	for _, item := range p.Entries {
		if item.Scope != nil && len(item.Scope.Networks[domain]) != 0 {
			item.Ranges, item.Scope = item.Scope.Networks[domain], nil
			result.Entries = append(result.Entries, item)
		}
	}
	compiled, _, err := Render(result, nil, at)
	return compiled, err
}

// Render 只生成原生 suppress 或 threshold 指令，永不生成 pass、drop 或 rate_filter。
func Render(policy Policy, base []byte, now time.Time) ([]byte, *time.Time, error) {
	if len(policy.Entries) == 0 {
		return base, nil, nil
	}
	var assembled bytes.Buffer
	assembled.Write(base)
	if len(base) != 0 && base[len(base)-1] != '\n' {
		assembled.WriteByte('\n')
	}
	var next *time.Time
	for _, item := range policy.Entries {
		if item.Scope != nil || !item.ExpiresAt.After(now) {
			continue
		}
		if conflicts(base, item.SID) {
			return nil, nil, ErrPolicy
		}
		if item.Kind == "suppress" {
			for _, prefix := range item.Ranges {
				fmt.Fprintf(&assembled, "suppress gen_id 1, sig_id %d, track %s, ip %s\n", item.SID, item.Track, prefix)
			}
		} else {
			fmt.Fprintf(&assembled, "threshold gen_id 1, sig_id %d, type %s, track %s, count %d, seconds %d\n",
				item.SID, item.Mode, item.Track, item.Count, item.Seconds)
		}
		if next == nil || item.ExpiresAt.Before(*next) {
			value := item.ExpiresAt
			next = &value
		}
	}
	if next == nil {
		return base, nil, nil
	}
	return assembled.Bytes(), next, nil
}

var nativeSID = regexp.MustCompile(`\bgen_id\s+([0-9]+)\s*,\s*sig_id\s+([0-9]+)\s*(?:,|$)`)
var signatureGID = regexp.MustCompile(`(?i)[;(]\s*gid\s*:\s*([0-9]+)\s*;`)

type Declarations struct {
	rulegen.RulePolicyDeclarations
	Suppressions int `json:"native_suppressions"`
	Thresholds   int `json:"native_thresholds"`
	RateFilters  int `json:"native_rate_filters"`
}

// InspectDeclarations 区分规则内声明与独立辅助文件的有效配置项。不将这些数量解释成实际抑制事件。
func InspectDeclarations(rules string, config []byte) (Declarations, error) {
	var out Declarations
	fields, err := rulegen.PolicyDeclarations(rules)
	if err != nil {
		return out, err
	}
	out.RulePolicyDeclarations = fields
	for _, entry := range bytes.Split(bytes.ReplaceAll(config, []byte{'\\', '\n'}, []byte{' '}), []byte{'\n'}) {
		entry, _, _ = bytes.Cut(entry, []byte{'#'})
		words := bytes.Fields(entry)
		if len(words) < 2 || nativeSID.FindSubmatch(entry) == nil {
			continue
		}
		switch string(words[0]) {
		case "suppress":
			out.Suppressions++
		case "threshold", "event_filter":
			out.Thresholds++
		case "rate_filter":
			out.RateFilters++
		}
	}
	return out, nil
}

func conflicts(base []byte, sid uint32) bool {
	for _, raw := range bytes.Split(bytes.ReplaceAll(base, []byte{'\\', '\n'}, []byte{' '}), []byte{'\n'}) {
		line, _, _ := bytes.Cut(raw, []byte{'#'})
		match := nativeSID.FindSubmatch(line)
		if len(match) == 3 {
			generator, genErr := strconv.ParseUint(string(match[1]), 10, 32)
			value, err := strconv.ParseUint(string(match[2]), 10, 32)
			if genErr == nil && generator <= 1 && err == nil && (value == 0 || value == uint64(sid)) {
				return true
			}
		}
	}
	return false
}
