//go:build integration && soak

package integration

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/store"
)

type variant struct {
	name     string
	timeID   bool
	bulk     int
	parallel int
	settings map[string]any
	mapping  func(map[string]any)
}

// TestIndexVariants 用同一批协议记录写入参数不同的索引，对照吞吐、检索服务每条消耗的处理器时间和落盘大小。
// 只测量，不作结论。SB_SOAK_EVENTS 为每种参数写入的条数，SB_VARIANTS 用逗号选择名称。
func TestIndexVariants(t *testing.T) {
	ctx, address := t.Context(), os.Getenv("SB_ES_URL")
	es, err := store.OpenES(address, os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	call := func(method, path string, body []byte, out any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, address+path, bytes.NewReader(body))
		require(t, err)
		req.Header.Set("Content-Type", "application/x-ndjson")
		if out == nil || !strings.HasSuffix(path, "_bulk?filter_path=errors") {
			req.Header.Set("Content-Type", "application/json")
		}
		if key := os.Getenv("SB_ES_API_KEY"); key != "" {
			req.Header.Set("Authorization", "ApiKey "+key)
		}
		res, err := client.Do(req)
		require(t, err)
		defer res.Body.Close()
		if res.StatusCode >= 300 {
			var text bytes.Buffer
			_, _ = text.ReadFrom(res.Body)
			t.Fatal(method, path, res.StatusCode, text.String())
		}
		if out != nil {
			require(t, json.NewDecoder(res.Body).Decode(out))
		}
	}
	var templates struct {
		List []struct {
			Config struct {
				Template struct {
					Settings map[string]any `json:"settings"`
					Mappings map[string]any `json:"mappings"`
				} `json:"template"`
			} `json:"index_template"`
		} `json:"index_templates"`
	}
	call("GET", "/_index_template/sb-v2-context-logsdb?flat_settings=true", nil, &templates)
	base := templates.List[0].Config.Template
	total := soakSetting("EVENTS", 300_000)
	began := time.Now().UTC().Add(-time.Hour)
	docs, hashed, timed := make([][]byte, total), make([]string, total), make([]string, total)
	r := rand.New(rand.NewPCG(3, 4))
	for i := range docs {
		at := began.Add(time.Duration(i)*50*time.Microsecond + time.Duration(r.IntN(3000))*time.Millisecond)
		v := loadEvent(r, "tenant_variants_load_000", "context", at, i)
		v.SensorID = fmt.Sprintf("sensor_%02d", i/500%20)
		sum := sha256.Sum256([]byte(v.Event.Original))
		v.EventID = hex.EncodeToString(sum[:])
		docs[i], _ = json.Marshal(v)
		hashed[i] = v.EventID
		var id [16]byte
		binary.BigEndian.PutUint64(id[:8], uint64(at.UnixMilli())<<16)
		copy(id[6:], sum[:10])
		timed[i] = base64.RawURLEncoding.EncodeToString(id[:])
	}
	cpu := func() int64 {
		var stats struct {
			Nodes map[string]struct {
				Process struct {
					CPU struct {
						Total int64 `json:"total_in_millis"`
					} `json:"cpu"`
				} `json:"process"`
			} `json:"nodes"`
		}
		call("GET", "/_nodes/stats/process", nil, &stats)
		for _, n := range stats.Nodes {
			return n.Process.CPU.Total
		}
		return 0
	}
	path := func(kind map[string]any) func(map[string]any) {
		return func(m map[string]any) {
			m["properties"].(map[string]any)["http"].(map[string]any)["properties"].(map[string]any)["path"] = kind
		}
	}
	slow := map[string]any{"index.refresh_interval": "5s"}
	with := func(more map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range []map[string]any{slow, more} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	variants := []variant{
		{name: "预热"},
		{name: "现状"},
		{name: "时间标识", timeID: true},
		{name: "时间标识+刷新5秒", timeID: true, settings: slow},
		{name: "随机标识+刷新5秒", settings: slow},
		{name: "快速压缩", timeID: true, settings: with(map[string]any{"index.codec": "default"})},
		{name: "只按时间排序", timeID: true, settings: with(map[string]any{"index.sort.field": []string{"@timestamp"}, "index.sort.order": []string{"desc"}})},
		{name: "路径关键字", timeID: true, settings: slow, mapping: path(map[string]any{"type": "keyword", "ignore_above": 8191})},
		{name: "异步日志", timeID: true, settings: with(map[string]any{"index.translog.durability": "async"})},
		{name: "两分片", timeID: true, settings: with(map[string]any{"index.number_of_shards": 2})},
		{name: "四分片", timeID: true, settings: with(map[string]any{"index.number_of_shards": 4})},
		{name: "每批2000", timeID: true, settings: slow, bulk: 2000},
		{name: "每批5000", timeID: true, settings: slow, bulk: 5000},
		{name: "并发8", timeID: true, settings: slow, parallel: 8},
		{name: "并发64", timeID: true, settings: slow, parallel: 64},
	}
	chosen := strings.Split(os.Getenv("SB_VARIANTS"), ",")
	if chosen[0] != "" {
		variants = slices.DeleteFunc(variants, func(v variant) bool { return v.name != "预热" && !slices.Contains(chosen, v.name) })
	}
	// 检索服务运行越久越快。预热三轮后正反顺序各测一遍，抵消先后次序的影响。
	reversed := slices.Clone(variants[1:])
	slices.Reverse(reversed)
	results := map[string][4]float64{}
	for number, v := range slices.Concat(slices.Repeat(variants[:1], 3), variants[1:], reversed) {
		raw, _ := json.Marshal(base)
		var body map[string]any
		require(t, json.Unmarshal(raw, &body))
		settings := body["settings"].(map[string]any)
		settings["index.number_of_replicas"] = 0
		for k, value := range v.settings {
			settings[k] = value
		}
		if v.mapping != nil {
			v.mapping(body["mappings"].(map[string]any))
		}
		raw, _ = json.Marshal(body)
		index := fmt.Sprintf("/bench-variant-%d", number)
		call("PUT", index, raw, nil)
		size, parallel, ids := cmp.Or(v.bulk, 500), cmp.Or(v.parallel, 32), hashed
		if v.timeID {
			ids = timed
		}
		before, start := cpu(), time.Now()
		work := make(chan int)
		var group sync.WaitGroup
		for range parallel {
			group.Go(func() {
				for first := range work {
					var b bytes.Buffer
					for i := first; i < min(first+size, total); i++ {
						fmt.Fprintf(&b, "{\"create\":{\"_id\":%q}}\n", ids[i])
						b.Write(docs[i])
						b.WriteByte('\n')
					}
					var result struct{ Errors bool }
					call("POST", index+"/_bulk?filter_path=errors", b.Bytes(), &result)
					if result.Errors {
						t.Error(v.name, "有文档没有写入")
					}
				}
			})
		}
		for first := 0; first < total; first += size {
			work <- first
		}
		close(work)
		group.Wait()
		took := time.Since(start).Seconds()
		used := cpu() - before
		call("POST", index+"/_forcemerge?max_num_segments=1", nil, nil)
		merged := cpu() - before
		call("POST", index+"/_refresh", nil, nil)
		var segments struct {
			Indices map[string]struct {
				Shards map[string][]struct {
					Segments map[string]struct {
						Size int64 `json:"size_in_bytes"`
					} `json:"segments"`
				} `json:"shards"`
			} `json:"indices"`
		}
		call("GET", index+"/_segments", nil, &segments)
		var stored int64
		for _, i := range segments.Indices {
			for _, copies := range i.Shards {
				for _, segment := range copies[0].Segments {
					stored += segment.Size
				}
			}
		}
		sum := results[v.name]
		for i, value := range []float64{float64(total) / took, float64(used) * 1000 / float64(total), float64(merged) * 1000 / float64(total), float64(stored) / float64(total)} {
			sum[i] += value / 2
		}
		results[v.name] = sum
		call("DELETE", index, nil, nil)
	}
	for _, v := range variants[1:] {
		sum := results[v.name]
		fmt.Printf("%-24s %6.0f 条/秒  写入 %4.0f 微秒CPU/条  含合并 %4.0f  %4.0f 字节/条\n", v.name, sum[0], sum[1], sum[2], sum[3])
	}
}
