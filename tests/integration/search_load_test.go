//go:build integration && soak

package integration

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

// TestSearchLoad 写入接近真实分布的协议记录和告警，再逐项测量页面使用的检索，输出每项的中位数和 P95。
// 只在带 soak 标签时编译。SB_SOAK_EVENTS、SB_SOAK_ALERTS、SB_SOAK_DAYS 调整规模。
// 设置 SB_SOAK_TENANT 时沿用已写入的数据，只测检索。
func TestSearchLoad(t *testing.T) {
	events, alerts, days := soakSetting("EVENTS", 5_000_000), soakSetting("ALERTS", 300_000), soakSetting("DAYS", 7)
	ctx := t.Context()
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	end := time.Now().UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -days)
	tenant := os.Getenv("SB_SOAK_TENANT")
	if tenant == "" {
		tenant = store.RandomID("load_")
		began := time.Now()
		loadEvents(t, ctx, es, tenant, "context", start, days, events)
		loadEvents(t, ctx, es, tenant, "alerts", start, days, alerts)
		took := time.Since(began).Seconds()
		fmt.Printf("写入 %d 条，%.0f 秒，每秒 %.0f 条，数据标识 %s\n", events+alerts, took, float64(events+alerts)/took, tenant)
	}
	base := func(hours int) model.SearchRequest {
		return model.SearchRequest{Start: end.Add(-time.Duration(hours) * time.Hour), End: end, Page: 1, PageSize: 50}
	}
	filtered := func(hours int, filter string) model.SearchRequest {
		q := base(hours)
		q.Filter = filter
		return q
	}
	traffic := func(q model.SearchRequest) func(*rand.Rand) error {
		return func(*rand.Rand) error {
			_, err := es.SearchTraffic(ctx, tenant, model.TrafficSearchRequest{SearchRequest: q})
			return err
		}
	}
	search := func(q model.SearchRequest) func(*rand.Rand) error {
		return func(*rand.Rand) error { _, err := es.Search(ctx, tenant, q); return err }
	}
	week := 24 * days
	for _, item := range []struct {
		name string
		run  func(*rand.Rand) error
	}{
		{"流量列表，最近 1 小时", traffic(base(1))},
		{"流量列表，最近 24 小时", traffic(base(24))},
		{"流量列表，全部", traffic(base(week))},
		{"流量列表，全部，中间一页", func(r *rand.Rand) error {
			q := base(week)
			q.Page = events/100 + r.IntN(1000)
			_, err := es.SearchTraffic(ctx, tenant, model.TrafficSearchRequest{SearchRequest: q})
			return err
		}},
		{"按源 IP，全部", func(r *rand.Rand) error {
			q := base(week)
			q.SourceIP = loadAddress(r, 10, 50_000)
			_, err := es.SearchTraffic(ctx, tenant, model.TrafficSearchRequest{SearchRequest: q})
			return err
		}},
		{"按协议 HTTP，全部", traffic(func() model.SearchRequest { q := base(week); q.Protocol = "http"; return q }())},
		{"域名包含，24 小时", traffic(filtered(24, `http.host contains "shop12"`))},
		{"域名包含，全部", traffic(filtered(week, `http.host contains "shop12"`))},
		{"路径包含，24 小时", traffic(filtered(24, `http.request.uri contains "/admin/login"`))},
		{"路径包含，全部", traffic(filtered(week, `http.request.uri contains "/admin/login"`))},
		{"路径包含短词，全部", traffic(filtered(week, `http.request.uri contains "id=77"`))},
		{"告警列表，24 小时", search(base(24))},
		{"告警列表，全部", search(base(week))},
		{"告警名称中文，全部", search(func() model.SearchRequest { q := base(week); q.Keyword = "命令执行"; return q }())},
		{"告警名称英文，全部", search(func() model.SearchRequest { q := base(week); q.Keyword = "SQL Injection"; return q }())},
		{"告警名称部分词，全部", search(func() model.SearchRequest { q := base(week); q.Keyword = "inject"; return q }())},
		{"告警按级别，全部", search(func() model.SearchRequest { q := base(week); q.Severity = "critical"; return q }())},
		{"态势统计，全部", func(*rand.Rand) error {
			_, err := es.OverviewEvents(ctx, tenant, analytics.Window{Start: start, End: end})
			return err
		}},
		{"规则命中统计，全部", func(*rand.Rand) error { _, err := es.RuleHits(ctx, tenant, start); return err }},
	} {
		// 清掉查询缓存后先测一次冷查询，再测 20 次。
		clear, err := es.API.Indices.ClearCache()
		require(t, err)
		require(t, clear.Body.Close())
		r := rand.New(rand.NewPCG(1, 2))
		var took []time.Duration
		failed := ""
		for range 21 {
			began := time.Now()
			if err := item.run(r); err != nil {
				failed = err.Error()
			}
			took = append(took, time.Since(began))
		}
		first := took[0]
		slices.SortFunc(took, cmp.Compare[time.Duration])
		fmt.Printf("%-28s 首次 %5d 毫秒  中位 %5d 毫秒  P95 %5d 毫秒  %s\n", item.name, first.Milliseconds(), took[10].Milliseconds(), took[19].Milliseconds(), failed)
	}
	var stats struct {
		Indices map[string]struct {
			Primaries struct {
				Docs  struct{ Count int64 } `json:"docs"`
				Store struct {
					Size int64 `json:"size_in_bytes"`
				} `json:"store"`
			} `json:"primaries"`
		} `json:"indices"`
	}
	res, err := es.API.Indices.Stats(es.API.Indices.Stats.WithMetric("docs", "store"))
	require(t, err)
	defer res.Body.Close()
	require(t, json.NewDecoder(res.Body).Decode(&stats))
	totals := map[string][2]int64{}
	for name, v := range stats.Indices {
		if stream := strings.Split(name, "-"); len(stream) > 2 && stream[0] == "sb" {
			sum := totals[stream[2]]
			totals[stream[2]] = [2]int64{sum[0] + v.Primaries.Docs.Count, sum[1] + v.Primaries.Store.Size}
		}
	}
	for name, sum := range totals {
		fmt.Printf("索引 %s：%d 条，%.1f GiB，每条 %d 字节\n", name, sum[0], float64(sum[1])/(1<<30), sum[1]/max(sum[0], 1))
	}
}

func loadEvents(t *testing.T, ctx context.Context, es *store.Elasticsearch, tenant, stream string, start time.Time, days, total int) {
	t.Helper()
	const batch = 1000
	work := make(chan int)
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			for number := range work {
				r := rand.New(rand.NewPCG(uint64(number), 7))
				day := number % days
				at := start.AddDate(0, 0, day)
				index := sharedEventIndex(t, stream, at.Format("2006-01-02"))
				if err := es.EnsureIndex(ctx, index, at.Format("2006-01-02")); err != nil {
					t.Error(err)
					continue
				}
				items := make([]model.Alert, batch)
				for i := range items {
					items[i] = loadEvent(r, tenant, stream, at.Add(time.Duration(r.Int64N(int64(24*time.Hour)))), number*batch+i)
				}
				for _, err := range es.Bulk(ctx, index, items) {
					if err != nil {
						t.Error(err)
						break
					}
				}
			}
		})
	}
	for number := range total / batch {
		work <- number
	}
	close(work)
	group.Wait()
	refresh, err := es.API.Indices.Refresh()
	require(t, err)
	require(t, refresh.Body.Close())
}

// skewed 让少数取值占大部分记录，与真实流量相近。
func skewed(r *rand.Rand, n int) int {
	v := r.Float64()
	return int(v * v * v * float64(n))
}

func loadAddress(r *rand.Rand, network, n int) string {
	v := skewed(r, n)
	return fmt.Sprintf("%d.%d.%d.%d", network, v>>16&255, v>>8&255, v&255)
}

var loadWords = []string{"user", "order", "admin", "login", "report", "static", "api", "search", "upload", "download", "product", "cart", "image", "video", "config", "health"}
var loadRules = []string{"ET WEB_SERVER Possible SQL Injection Attempt", "ET EXPLOIT Apache Struts Remote Code Execution", "ET SCAN Nmap Scripting Engine User-Agent Detected", "疑似 Webshell 命令执行",
	"敏感文件读取尝试", "弱口令登录成功", "外部地址对业务系统的目录扫描", "ET MALWARE Cobalt Strike Beacon Observed", "内网横向移动 SMB 远程命令执行", "数据库未授权访问"}

func loadEvent(r *rand.Rand, tenant, stream string, at time.Time, number int) model.Alert {
	at = at.Truncate(time.Microsecond)
	sensor := skewed(r, 20)
	v := model.Alert{SchemaVersion: "alert.v1", TenantID: tenant, EventID: fmt.Sprintf("%s_%s_%09d", tenant[5:21], stream[:3], number), SensorID: fmt.Sprintf("sensor_%02d", sensor),
		RegistrationID: fmt.Sprintf("registration_%02d", sensor), SourceGenerationID: "generation_1", Timestamp: at, ObservedAt: at.Add(time.Second), ReceivedAt: at.Add(2 * time.Second),
		Source: model.Endpoint{IP: loadAddress(r, 10, 50_000), Port: uint16(1024 + r.IntN(60_000)), MAC: "02:00:00:00:00:01"}, Destination: model.Endpoint{IP: loadAddress(r, 172, 5_000), Port: []uint16{443, 80, 53, 22, 3306, 8080}[skewed(r, 6)], MAC: "02:00:00:00:00:02"}}
	v.Suricata.FlowID = fmt.Sprint(r.Uint64())
	v.Network.Transport = "tcp"
	kind := []string{"flow", "flow", "flow", "flow", "dns", "dns", "tls", "tls", "http", "http"}[r.IntN(10)]
	protocol := map[string]string{"flow": []string{"http", "tls", "dns", "ssh", "smb"}[r.IntN(5)], "dns": "dns", "tls": "tls", "http": "http"}[kind]
	if stream == "alerts" {
		kind, protocol = "alert", "http"
		rule := skewed(r, 2000)
		v.Rule.ID, v.Rule.Revision, v.Rule.Name = fmt.Sprint(2_000_000+rule), "1", fmt.Sprintf("%s 变体 %d", loadRules[rule%len(loadRules)], rule)
		v.Severity = []string{"low", "medium", "medium", "high", "critical"}[r.IntN(5)]
	}
	v.Event.Kind, v.Event.Dataset, v.Network.Protocol = kind, "suricata.eve", protocol
	host, path := "", ""
	if kind == "http" || kind == "alert" {
		host = fmt.Sprintf("shop%d.%s.example.com", skewed(r, 20_000), loadWords[r.IntN(len(loadWords))])
		path = fmt.Sprintf("/%s/%s/%d?id=%d&token=%016x", loadWords[r.IntN(16)], loadWords[r.IntN(16)], r.IntN(100_000), r.IntN(1_000_000), r.Uint64())
		v.HTTP.Method, v.HTTP.Hostname, v.HTTP.Path = []string{"GET", "GET", "GET", "POST"}[r.IntN(4)], host, path
	}
	v.Event.Original = fmt.Sprintf(`{"timestamp":%q,"flow_id":%s,"in_iface":"ens192","event_type":%q,"src_ip":%q,"src_port":%d,"dest_ip":%q,"dest_port":%d,"proto":"TCP","app_proto":%q,"http":{"hostname":%q,"url":%q,"http_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36","status":200,"length":%d},"flow":{"pkts_toserver":%d,"pkts_toclient":%d,"bytes_toserver":%d,"bytes_toclient":%d,"state":"closed","reason":"timeout"},"community_id":"1:%016x"}`,
		at.Format(time.RFC3339Nano), v.Suricata.FlowID, kind, v.Source.IP, v.Source.Port, v.Destination.IP, v.Destination.Port, protocol, host, path, 100+r.IntN(40), r.IntN(100_000), r.IntN(100), r.IntN(100), r.IntN(1<<20), r.IntN(1<<24), r.Uint64())
	v.RawSHA256 = control.Digest([]byte(v.Event.Original))
	return v
}
