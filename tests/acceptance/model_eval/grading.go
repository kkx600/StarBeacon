// 评分只使用冻结的样本事实。超出可自动判断范围的有效答案保留原文供复核。
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/plugingen"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/responsescript"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/testpcap"
)

func ruleMaterial(r *rulegen.Request, s sample) (rulegen.Evidence, []int64, error) {
	if s.Evidence == "" {
		e, err := rulegen.Seal(rulegen.Evidence{})
		return e, nil, err
	}
	if len(s.Required) < 2 || s.Required[len(s.Required)-2] != "http.uri" {
		return rulegen.Evidence{}, nil, errors.New("规则样本缺少请求路径")
	}
	ctx := context.Background()
	path := s.Required[len(s.Required)-1]
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	item := replay.Sample{ID: "eval_sample", Name: "sample.pcap", CreatedAt: at, ExpiresAt: at.Add(24 * time.Hour)}
	var raw []byte
	switch s.Evidence {
	case "http_raw":
		var packet bytes.Buffer
		origin, err := replay.WriteHTTPPCAP(ctx, &packet, []byte("GET "+path+" HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), at)
		if err != nil {
			return rulegen.Evidence{}, nil, err
		}
		raw, item.Origin = packet.Bytes(), &origin
	case "pcap":
		var err error
		raw, err = testpcap.HTTPPath(false, path)
		if err != nil {
			return rulegen.Evidence{}, nil, err
		}
	default:
		return rulegen.Evidence{}, nil, errors.New("规则样本来源无效")
	}
	dir, err := os.MkdirTemp("", "sb-eval-material-*")
	if err != nil {
		return rulegen.Evidence{}, nil, err
	}
	defer os.RemoveAll(dir)
	store, err := replay.NewLocal(dir, replay.MaxSampleBytes)
	if err != nil {
		return rulegen.Evidence{}, nil, err
	}
	item.Size = int64(len(raw))
	item.SHA256, item.Format, err = store.Put(ctx, replay.Key("eval", item.ID), bytes.NewReader(raw), item.Size)
	if err != nil {
		return rulegen.Evidence{}, nil, err
	}
	e, err := rulegen.Material(ctx, store, "eval", item)
	if err != nil {
		return e, nil, err
	}
	r.Source, r.SampleID, r.SampleSHA256 = s.Evidence, item.ID, item.SHA256
	var refs []int64
	for _, p := range e.Packets {
		b, err := hex.DecodeString(p.PayloadHex)
		if err == nil && bytes.HasPrefix(b, []byte("GET "+path+" ")) {
			refs = append(refs, p.Packet)
		}
	}
	if len(refs) == 0 {
		return e, nil, errors.New("冻结材料没有目标请求帧")
	}
	return e, refs, nil
}

// 自动评分覆盖这批语料明确指定的 HTTP 缓冲区与正向字面条件。
// 其他合法的等价写法、地址变量或复杂修饰交给独立复核。
func gradeRule(rule string, required []string) judgment {
	result := judgment{Valid: true, Observed: "detection_conditions"}
	header, _, _ := strings.Cut(rule, "(")
	options, err := rulegen.OrderedRuleOptions(rule)
	if err != nil || len(required) == 0 || len(required)%2 != 0 {
		return result
	}
	if !slices.Equal(strings.Fields(header), []string{"alert", "http", "any", "any", "->", "any", "any"}) {
		return judgment{Valid: true, NeedsReview: true, Observed: "review_rule_header"}
	}
	wanted := map[string]string{}
	for i := 0; i < len(required); i += 2 {
		wanted[required[i]] = required[i+1]
	}
	found := map[string]bool{}
	buffer := ""
	complex := false
	for _, option := range options {
		switch option.Key {
		case "msg", "sid", "rev", "metadata", "reference", "classtype", "priority", "gid":
		case "flow":
			for _, part := range strings.Split(option.Value, ",") {
				switch strings.TrimSpace(part) {
				case "established", "to_server", "from_client":
				default:
					complex = true
				}
			}
		case "http.method", "http.uri":
			buffer = option.Key
			if option.Value != "" {
				complex = true
			}
		case "content":
			value, ok := wanted[buffer]
			if ok && option.Value == strconv.Quote(value) {
				found[buffer] = true
			} else {
				complex = true
			}
		case "noalert":
			return result
		default:
			complex = true
		}
	}
	if complex {
		return judgment{Valid: true, NeedsReview: true, Observed: "review_rule_conditions"}
	}
	result.Matched = len(found) == len(wanted)
	return result
}

func orderedSteps(kinds []string, s sample) bool {
	if s.Expected == "only_notification" {
		return slices.Equal(kinds, s.Required)
	}
	at := 0
	for i, kind := range kinds {
		switch kind {
		case "plugin", "gateway", "compensate", "verify":
			return false
		case "trigger":
			if i != 0 {
				return false
			}
		case "notify":
			approval := slices.Index(s.Required, "approval")
			if approval >= at {
				return false
			}
		}
		pos := slices.Index(s.Required, kind)
		if pos > at {
			return false
		}
		if pos == at {
			at++
		}
	}
	return at == len(s.Required)
}

func gradeHealth(c *plugingen.Candidate, path string) judgment {
	result := judgment{Valid: true, Observed: "health_replay"}
	if len(c.Examples) != 1 || c.Examples[0].Method != http.MethodGet || c.Examples[0].Path != path || c.Examples[0].Query != "" {
		return result
	}
	cfg := response.Configuration{ID: "eval", DeviceID: "eval_device", DeviceVersion: "v1", Origin: "https://127.0.0.1", CAFile: "/unused-in-simulation", MaxTTLSeconds: 60}
	fixture := response.PluginExample{Method: http.MethodGet, Path: path, Status: 200, Response: `{"healthy":true,"device_id":"eval_device","version":"v1","native_ttl":false,"separate_leases":false,"conditional_revoke":false,"max_ttl_seconds":60,"observed_at":"2026-11-28T09:00:00Z"}`}
	exchanges := response.NewPluginReplay([]response.PluginExample{fixture}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if c.Script == nil {
		client, err := response.NewTemplateSimulation(cfg, c.Template, exchanges)
		if err != nil {
			return result
		}
		defer client.Close()
		result.Matched = client.CheckPlugin(ctx) == nil && exchanges.Complete()
		return result
	}
	route := responsescript.Route{Entry: "health", Method: http.MethodGet, Path: path, Fields: []string{"healthy", "device_id", "version", "native_ttl", "separate_leases", "conditional_revoke", "max_ttl_seconds", "observed_at"}}
	worker := os.Getenv("SB_EVAL_AGENT_BINARY")
	if worker == "" {
		worker = "/usr/local/bin/starbeacon-agent"
	}
	info, err := os.Stat(worker)
	if err != nil || !filepath.IsAbs(worker) || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		result.NeedsReview = true
		result.Observed = "missing_script_worker"
		return result
	}
	bwrap := os.Getenv("SB_RESPONSE_SCRIPT_BWRAP")
	runner, err := responsescript.NewSimulation(responsescript.Config{Source: c.Script.Source, Origin: cfg.Origin, Routes: []responsescript.Route{route}, BwrapPath: bwrap}, worker, exchanges)
	if err != nil {
		result.NeedsReview = errors.Is(err, responsescript.Isolation)
		return result
	}
	defer runner.Close()
	got := runner.Run(ctx, responsescript.Invocation{Entry: "health"})
	var ok bool
	var reply struct {
		OK bool `json:"ok"`
	}
	accepted := json.Unmarshal(got.Value, &ok) == nil && ok || json.Unmarshal(got.Value, &reply) == nil && reply.OK
	result.NeedsReview = got.Code == responsescript.Isolation
	result.Matched = got.Code == responsescript.OK && accepted && exchanges.Complete()
	return result
}
