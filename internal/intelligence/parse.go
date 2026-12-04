package intelligence

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const versionLayout = "2006-01-02T15:04:05.000000000Z"

var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var atomicPattern = regexp.MustCompile(`^\[\s*([a-z0-9-]+):([a-z.0-9-]+(?:'[A-Za-z0-9-]+')?)\s*=\s*'((?:[^'\\]|\\['\\])*)'\s*\]$`)
var suffixPattern = regexp.MustCompile(`^\[\s*domain-name:value\s+LIKE\s+'%\.([A-Za-z0-9.-]+)'\s*\]$`)

func Parse(format string, raw []byte) (Feed, error) {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return Feed{}, ErrLimit
	}
	if !utf8.Valid(raw) || !validDocument(raw) {
		return Feed{}, ErrInput
	}
	if format == STIX {
		var bundle struct {
			Type    string            `json:"type"`
			Objects []json.RawMessage `json:"objects"`
		}
		if json.Unmarshal(raw, &bundle) != nil || bundle.Type != "bundle" || bundle.Objects == nil {
			return Feed{}, ErrInput
		}
		feed, err := parseSTIXObjects(bundle.Objects)
		feed.Pages = [][]byte{raw}
		return feed, err
	}
	if format == MISP {
		feed := Feed{Pages: [][]byte{raw}}
		err := readMISP(&feed, raw, 0)
		return feed, err
	}
	return Feed{}, ErrInput
}

// 按成员读取 JSON，以免重复或大小写不同的成员让夹具与生产解析出不同的事实。
func validDocument(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var inspect func(int) bool
	inspect = func(depth int) bool {
		token, err := d.Token()
		if err != nil || depth > 48 {
			return false
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				name = strings.ToLower(name)
				if err != nil || !ok || seen[name] || !inspect(depth+1) {
					return false
				}
				seen[name] = true
			}
		case json.Delim('['):
			for d.More() {
				if !inspect(depth + 1) {
					return false
				}
			}
		default:
			return true
		}
		_, err = d.Token()
		return err == nil
	}
	return inspect(0) && len(bytes.TrimSpace(raw[d.InputOffset():])) == 0
}

type stixObject struct {
	ID             string     `json:"id"`
	Type           string     `json:"type"`
	SpecVersion    string     `json:"spec_version"`
	PatternType    string     `json:"pattern_type"`
	PatternVersion string     `json:"pattern_version"`
	Pattern        string     `json:"pattern"`
	Modified       time.Time  `json:"modified"`
	From           time.Time  `json:"valid_from"`
	Until          *time.Time `json:"valid_until"`
	Revoked        bool       `json:"revoked"`
}

func parseSTIXObjects(objects []json.RawMessage) (Feed, error) {
	var out Feed
	if len(objects) > MaxItems {
		return out, ErrLimit
	}
	for _, raw := range objects {
		var indicator stixObject
		if json.Unmarshal(raw, &indicator) != nil || indicator.Type == "" {
			return Feed{}, ErrInput
		}
		if indicator.Type != "indicator" {
			out.Skipped++
			continue
		}
		v, err := indicator.version()
		if err != nil {
			return Feed{}, err
		}
		out.Versions = append(out.Versions, v)
	}
	return out, nil
}

// STIXEvidence 将规范化结果绑定到一份完整的上游指标对象。
type STIXEvidence struct {
	Rule   Version
	Digest string
}

// ArchivedSTIXObjects 同时读取 STIX 文件和 TAXII 信封，允许同一对象在不同页次或键顺序重传。
func ArchivedSTIXObjects(pages [][]byte) (map[[2]string]STIXEvidence, error) {
	records := make(map[[2]string]STIXEvidence)
	for _, raw := range pages {
		var envelope struct {
			Objects []json.RawMessage `json:"objects"`
		}
		if !validDocument(raw) || json.Unmarshal(raw, &envelope) != nil || envelope.Objects == nil {
			return nil, ErrInput
		}
		for _, object := range envelope.Objects {
			var metadata stixObject
			if err := json.Unmarshal(object, &metadata); err != nil {
				return nil, ErrInput
			}
			if metadata.Type != "indicator" {
				continue
			}
			rule, err := metadata.version()
			if err != nil {
				return nil, err
			}
			var fields map[string]any
			decoder := json.NewDecoder(bytes.NewReader(object))
			decoder.UseNumber()
			if err := decoder.Decode(&fields); err != nil {
				return nil, ErrInput
			}
			key := [2]string{rule.UpstreamID, rule.Version}
			item := STIXEvidence{Rule: rule, Digest: Hash(fields)}
			if previous, ok := records[key]; ok && previous.Digest != item.Digest {
				return nil, ErrInput
			}
			records[key] = item
		}
	}
	return records, nil
}

func (o stixObject) version() (Version, error) {
	v := Version{UpstreamID: o.ID, Version: o.Modified.UTC().Format(versionLayout), ValidFrom: o.From.UTC(), State: "unsupported"}
	if !strings.HasPrefix(o.ID, "indicator--") || !uuidPattern.MatchString(strings.TrimPrefix(o.ID, "indicator--")) ||
		o.SpecVersion != "2.1" || !validTime(o.Modified) || !validTime(o.From) ||
		(o.Until != nil && (!validTime(*o.Until) || !o.Until.After(o.From))) {
		return Version{}, ErrInput
	}
	if o.Until != nil {
		until := o.Until.UTC()
		v.ValidUntil = &until
	}
	if o.Revoked {
		v.State = Withdrawn
		return v, nil
	}
	if o.PatternType != "stix" || (o.PatternVersion != "" && o.PatternVersion != "2.1") {
		return v, nil
	}
	m := atomicPattern.FindStringSubmatch(o.Pattern)
	if m == nil {
		if suffix := suffixPattern.FindStringSubmatch(o.Pattern); suffix != nil {
			if name := domainName(suffix[1]); name != "" {
				v.Kind, v.Value, v.State = "domain_suffix", name, Active
			}
		}
		return v, nil
	}
	value := strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(m[3])
	var kind string
	switch m[1] + ":" + m[2] {
	case "ipv4-addr:value", "ipv6-addr:value":
		kind = "ip"
	case "domain-name:value":
		kind = "domain"
	case "url:value":
		kind = "url"
	case "file:hashes.'MD5'":
		kind = "md5"
	case "file:hashes.'SHA-1'":
		kind = "sha1"
	case "file:hashes.'SHA-256'":
		kind = "sha256"
	default:
		return v, nil
	}
	v.Kind, v.Value = Normalize(kind, value)
	if v.Kind == "" || (kind == "ip" && strings.Contains(v.Value, ":") != (m[1] == "ipv6-addr")) {
		return Version{}, ErrInput
	}
	v.State = Active
	return v, nil
}

func validTime(t time.Time) bool { return t.Year() >= 1970 && t.Year() <= 9999 }

func readMISP(out *Feed, raw json.RawMessage, depth int) error {
	if depth > 8 {
		return ErrInput
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ErrInput
	}
	if raw[0] == '[' {
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			return ErrInput
		}
		for _, entry := range entries {
			if err := readMISP(out, entry, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	var entry struct {
		Response   json.RawMessage `json:"response"`
		Event      json.RawMessage `json:"Event"`
		Attributes json.RawMessage `json:"Attribute"`
		UUID       string          `json:"uuid"`
		Type       string          `json:"type"`
		Timestamp  json.RawMessage `json:"timestamp"`
		Value      string          `json:"value"`
		ToIDS      bool            `json:"to_ids"`
		Deleted    bool            `json:"deleted"`
	}
	if json.Unmarshal(raw, &entry) != nil {
		return ErrInput
	}
	if entry.Response != nil {
		return readMISP(out, entry.Response, depth+1)
	}
	if entry.Event != nil {
		return readMISP(out, entry.Event, depth+1)
	}
	if len(entry.Attributes) != 0 {
		if bytes.TrimSpace(entry.Attributes)[0] != '[' {
			return ErrInput
		}
		return readMISP(out, entry.Attributes, depth+1)
	}
	if len(out.Versions) >= MaxItems {
		return ErrLimit
	}
	seconds, err := strconv.ParseInt(strings.Trim(string(entry.Timestamp), `"`), 10, 64)
	modified := time.Unix(seconds, 0).UTC()
	if err != nil || !validTime(modified) || !uuidPattern.MatchString(entry.UUID) || entry.Type == "" {
		return ErrInput
	}
	v := Version{UpstreamID: entry.UUID, Version: modified.Format(versionLayout), State: "unsupported", ValidFrom: modified}
	switch {
	case entry.Deleted:
		v.State = Withdrawn
	case entry.ToIDS:
		kind := entry.Type
		switch kind {
		case "ip-src", "ip-dst":
			v.Direction, kind = strings.TrimPrefix(kind, "ip-"), "ip"
		case "hostname":
			kind = "domain"
		}
		switch kind {
		case "ip", "domain", "url", "md5", "sha1", "sha256":
			v.Kind, v.Value = Normalize(kind, entry.Value)
			if v.Kind == "" {
				return ErrInput
			}
			v.State = Active
		}
	}
	out.Versions = append(out.Versions, v)
	return nil
}

// Normalize 保留 URL 路径、转义、查询顺序和参数语义；领域名称按完整标签匹配。
func Normalize(kind, value string) (string, string) {
	if !textValid(value, 2048) || strings.TrimSpace(value) != value {
		return "", ""
	}
	switch kind {
	case "ip":
		if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
			return kind, addr.Unmap().String()
		}
		if p, err := netip.ParsePrefix(value); err == nil && !p.Addr().Is4In6() && p.Bits() != 0 {
			return "cidr", p.Masked().String()
		}
	case "domain":
		if domain := domainName(value); domain != "" {
			return kind, domain
		}
	case "url":
		if canonical := absoluteURL(value); canonical != "" {
			return kind, canonical
		}
	case "md5", "sha1", "sha256":
		need := map[string]int{"md5": 32, "sha1": 40, "sha256": 64}[kind]
		if len(value) == need {
			if _, err := hex.DecodeString(value); err == nil {
				return kind, strings.ToLower(value)
			}
		}
	}
	return "", ""
}

func domainName(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) == 0 || len(name) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return name
}

func absoluteURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" || strings.ContainsAny(raw, "# ") {
		return ""
	}
	host := domainName(u.Hostname())
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		if addr.Zone() != "" {
			return ""
		}
		host = addr.Unmap().String()
	}
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	if port := u.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return ""
		}
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	return u.String()
}
