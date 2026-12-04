package intelligence

import (
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/traffic"
)

const MaxEventHits = 32

type Observed struct {
	Kind      string
	Field     string
	Value     string
	Direction string
}

// Observations 只读取可核对的字段。相对 HTTP 路径、证书指纹和原文摘要均不构造文件或 URL 指标。
func Observations(a model.Alert) []Observed {
	values := []Observed{}
	add := func(kind, field, raw, direction string) {
		k, v := Normalize(kind, raw)
		if k != kind || len(values) >= 48 {
			return
		}
		entry := Observed{Kind: k, Field: field, Value: v, Direction: direction}
		if !slices.Contains(values, entry) {
			values = append(values, entry)
		}
	}
	add("ip", "source.ip", a.Source.IP, "src")
	add("ip", "destination.ip", a.Destination.IP, "dst")
	host := a.HTTP.Hostname
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
		add("domain", "http.hostname", host, "")
	}
	add("url", "http.url", a.HTTP.Path, "")
	if len(a.Event.Original) == 0 || len(a.Event.Original) > 131072 {
		return values
	}
	parsed := traffic.Parse(a.Event.Original)
	if parsed.TLS != nil {
		add("domain", "tls.sni", parsed.TLS.SNI, "")
	}
	if parsed.DNS != nil {
		for _, query := range parsed.DNS.Queries {
			add("domain", "dns.query", query.Name, "")
		}
		if a.Event.Kind == "dns" && parsed.DNS.Version == "2" && parsed.DNS.Type == "query" {
			var raw struct {
				DNS struct {
					Name string `json:"rrname"`
				} `json:"dns"`
			}
			if json.Unmarshal([]byte(a.Event.Original), &raw) == nil {
				add("domain", "dns.query", raw.DNS.Name, "")
			}
		}
	}
	if a.Event.Kind == "fileinfo" {
		var raw struct {
			File struct {
				MD5    string `json:"md5"`
				SHA1   string `json:"sha1"`
				SHA256 string `json:"sha256"`
			} `json:"fileinfo"`
		}
		if json.Unmarshal([]byte(a.Event.Original), &raw) == nil {
			add("md5", "fileinfo.md5", raw.File.MD5, "")
			add("sha1", "fileinfo.sha1", raw.File.SHA1, "")
			add("sha256", "fileinfo.sha256", raw.File.SHA256, "")
		}
	}
	return values
}

type AssetRef struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Address  string `json:"address"`
	Field    string `json:"field"`
}

type Hit struct {
	ID             string     `json:"id"`
	SourceID       string     `json:"source_id"`
	UpstreamID     string     `json:"upstream_id"`
	Version        string     `json:"version"`
	Kind           string     `json:"kind"`
	IndicatorValue string     `json:"indicator_value"`
	Field          string     `json:"field"`
	Value          string     `json:"value"`
	EventID        string     `json:"event_id"`
	RawSHA256      string     `json:"raw_sha256"`
	SensorID       string     `json:"sensor_id"`
	RegistrationID string     `json:"registration_id"`
	Dataset        string     `json:"dataset"`
	ObservedAt     time.Time  `json:"observed_at"`
	Assets         []AssetRef `json:"assets"`
	CaseID         string     `json:"case_id,omitempty"`
	CurrentState   string     `json:"current_state,omitempty"`
}

// HitCandidate 只在进程内携带事件端点供资产查证，接口仅返回已核对的登记引用。
type HitCandidate struct {
	Hit
	SourceIP      string
	DestinationIP string
}

type Matcher struct {
	exact   map[string][]Indicator
	prefix  map[netip.Prefix][]Indicator
	widths4 []int
	widths6 []int
}

// DomainParents 返回规范域名的上级标签。STIX 的 %.example.org 只匹配其子域。
func DomainParents(name string) []string {
	var parents []string
	for {
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return parents
		}
		parents = append(parents, parent)
		name = parent
	}
}

func NewMatcher(items []Indicator) Matcher {
	m := Matcher{exact: map[string][]Indicator{}, prefix: map[netip.Prefix][]Indicator{}}
	for _, i := range items {
		if i.Kind != "cidr" {
			key := i.Kind + ":" + i.Value
			m.exact[key] = append(m.exact[key], i)
			continue
		}
		p, err := netip.ParsePrefix(i.Value)
		if err != nil {
			continue
		}
		m.prefix[p] = append(m.prefix[p], i)
		widths := &m.widths6
		if p.Addr().Is4() {
			widths = &m.widths4
		}
		if !slices.Contains(*widths, p.Bits()) {
			*widths = append(*widths, p.Bits())
		}
	}
	return m
}

func (m Matcher) Match(a model.Alert, dataset string, values []Observed, currentAt *time.Time) ([]HitCandidate, bool) {
	var hits []HitCandidate
	for _, o := range values {
		var lists [][]Indicator
		lists = append(lists, m.exact[o.Kind+":"+o.Value])
		if o.Kind == "domain" {
			for _, parent := range DomainParents(o.Value) {
				lists = append(lists, m.exact["domain_suffix:"+parent])
			}
		}
		if o.Kind == "ip" {
			ip, err := netip.ParseAddr(o.Value)
			if err == nil {
				widths := m.widths6
				if ip.Is4() {
					widths = m.widths4
				}
				for _, width := range widths {
					prefix, _ := ip.Prefix(width)
					lists = append(lists, m.prefix[prefix])
				}
			}
		}
		for _, list := range lists {
			for _, i := range list {
				if !i.validAt(a.ObservedAt) || currentAt != nil && (!i.validAt(*currentAt) || a.ReceivedAt.Before(i.AdmittedAt)) || i.Direction != "" && i.Direction != o.Direction {
					continue
				}
				if len(hits) >= MaxEventHits {
					return hits, true
				}
				hit := Hit{ID: ID("ioc_", a.TenantID, a.EventID, a.RawSHA256, i.SourceID, i.UpstreamID, i.Version.Version, o.Field, o.Value),
					SourceID: i.SourceID, UpstreamID: i.UpstreamID, Version: i.Version.Version, Kind: i.Kind, IndicatorValue: i.Value,
					Field: o.Field, Value: o.Value, EventID: a.EventID, RawSHA256: a.RawSHA256, SensorID: a.SensorID, RegistrationID: a.RegistrationID,
					Dataset: dataset, ObservedAt: a.ObservedAt.UTC(), Assets: []AssetRef{}}
				hits = append(hits, HitCandidate{Hit: hit, SourceIP: a.Source.IP, DestinationIP: a.Destination.IP})
			}
		}
	}
	return hits, false
}

func (v Version) validAt(at time.Time) bool {
	return !at.Before(v.ValidFrom) && (v.ValidUntil == nil || at.Before(*v.ValidUntil))
}
