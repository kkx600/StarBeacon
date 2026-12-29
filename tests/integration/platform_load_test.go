//go:build integration && soak

package integration

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/clientip"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/redis/go-redis/v9"
)

// businessRows 按约 10 台探针数月的使用量放大业务数据。模板行由平台接口建立，保证内容能通过读取时的核对。
const businessRows = `SET synchronous_commit=off; SET session_replication_role=replica;
INSERT INTO notification_batches(tenant_id,id,upstream_batch_id,channel_id,channel_revision,message,created_at,expires_at)
 SELECT $T,'n_'||g,'u_'||g,'load_channel',1,jsonb_build_object('tenant_id',$T,'batch_id','u_'||g,'test',false,'delivery_id','','created_at',now()-g*interval '8 seconds','alerts',jsonb_build_array(jsonb_build_object('event_id','event_'||g,'name','攻击尝试 '||g%500,'severity','high','source_ip','10.1.0.1','destination_ip','203.0.113.1'))),now()-g*interval '8 seconds',now()+interval '180 days'-g*interval '8 seconds' FROM generate_series(1,600000) g;
INSERT INTO notification_deliveries(tenant_id,id,batch_id,recipient,state,attempts,created_at,updated_at,expires_at,channel_id)
 SELECT tenant_id,'d_'||id,id,'',CASE WHEN random()<0.97 THEN 'accepted' ELSE 'failed' END,1,created_at,created_at,expires_at,channel_id FROM notification_batches WHERE id LIKE 'n\_%';
INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id,created_at,expires_at,source_ip,user_agent)
 SELECT $T,(SELECT id FROM users WHERE tenant_id=$T LIMIT 1),(ARRAY['search.query.alerts','search.query.traffic','pcap.conversation','alert.assess','models.provider.test'])[1+g%5],'event_'||g,'req_'||g,now()-g*interval '20 seconds',now()+interval '180 days'-g*interval '20 seconds','10.1.1.'||g%250,'Mozilla/5.0' FROM generate_series(1,500000) g;
INSERT INTO login_audits(tenant_id,username,success,created_at,expires_at,source_ip,user_agent,request_id,phase)
 SELECT $T,'user_'||g%40,g%9<>0,now()-g*interval '3 minutes',now()+interval '180 days'-g*interval '3 minutes','10.1.2.'||g%250,'Mozilla/5.0','req_l'||g,'password' FROM generate_series(1,80000) g;
INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data,created_at,updated_at)
 SELECT $T,'assets','asset_'||g,'主机 '||g,1,true,o.data||jsonb_build_object('name','主机 '||g,'interfaces',jsonb_build_array(jsonb_build_object('name','eth0','mac','','ips',jsonb_build_array(host('10.0.0.0'::inet+g))))),now()-g*interval '2 minutes',now()-g*interval '2 minutes' FROM generate_series(1,50000) g,(SELECT data FROM inventory_objects WHERE tenant_id=$T AND kind='assets' LIMIT 1) o;
INSERT INTO incidents(tenant_id,id,revision,state,severity,record,created_at,expires_at)
 SELECT $T,'case_'||g,1,'open',s.v,jsonb_set(i.record,'{spec,severity}',to_jsonb(s.v))||jsonb_build_object('id','case_'||g,'created_at',to_char(t.v,'YYYY-MM-DD"T"HH24:MI:SS"Z"'),'recorded_at',to_char(t.v,'YYYY-MM-DD"T"HH24:MI:SS"Z"'),'expires_at',to_char(t.v+interval '180 days','YYYY-MM-DD"T"HH24:MI:SS"Z"')),t.v,t.v+interval '180 days'
 FROM generate_series(1,12000) g CROSS JOIN LATERAL (SELECT (ARRAY['low','medium','high','critical'])[1+g%4] v) s CROSS JOIN LATERAL (SELECT date_trunc('second',now())-g*interval '20 minutes' v) t,(SELECT record FROM incidents WHERE tenant_id=$T LIMIT 1) i;
RESET session_replication_role; ANALYZE;`

// loadConnections 是对照的数据库连接数，平台默认 16。
var loadConnections = []int{16, 32, 64}

func loadSteps() (steps [][2]int) {
	for _, users := range []int{20, 100, 300} {
		for _, connections := range loadConnections {
			steps = append(steps, [2]int{connections, users})
		}
	}
	return steps
}

// TestPlatformLoad 让多个用户同时访问页面常用的接口，按并发数逐档输出吞吐和各接口的响应时间。
// 只在带 soak 标签时编译。SB_SOAK_EVENTS、SB_SOAK_ALERTS 调整事件数量。
func TestPlatformLoad(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	tenant, password := store.RandomID("load_"), store.Token()
	var err error
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "并发压测", tenant, password, "admin"))
	pools := map[int]*store.Postgres{}
	for _, connections := range loadConnections {
		pools[connections], err = store.OpenPool(ctx, f.RuntimeDSN, int32(connections))
		require(t, err)
		defer pools[connections].Close()
	}
	db := pools[loadConnections[0]]
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	options, err := redis.ParseURL(os.Getenv("SB_REDIS_URL"))
	require(t, err)
	cache := redis.NewClient(options)
	defer cache.Close()
	vault, err := secrets.New(store.Token())
	require(t, err)
	auth := httpapi.NewAuth(db, cache, "", "load_session", false)
	api := &platform.API{DB: db, ES: es, Redis: cache, Auth: auth, Vault: vault}
	server := httptest.NewServer(httpapi.Middleware(api.Handler(), clientip.Policy{}))
	defer server.Close()
	auth.Origin = server.URL

	transport := &http.Transport{MaxIdleConnsPerHost: 512}
	jar, err := cookiejar.New(nil)
	require(t, err)
	user := &liveHTTP{t: t, ctx: ctx, client: &http.Client{Jar: jar, Transport: transport, Timeout: 30 * time.Second}, origin: server.URL, prefix: "/api/v1"}
	user.login(tenant, password)
	var me model.Principal
	user.request("GET", "/auth/me", "", nil, &me, 200)
	enabled := false
	user.request("POST", "/notifications/channels", "", store.ChannelChange{ID: "load_channel", Name: "压测渠道", Kind: "webhook", Enabled: &enabled, Streams: []string{"alerts"}, Severities: []string{"high"}, Connection: &notify.Config{Endpoint: "https://receiver.example.test/hook"}}, nil, 200)
	user.request("POST", "/inventory/assets", "", map[string]any{"id": "asset_template", "expected_revision": 0, "data": inventory.Asset{Name: "模板主机", NetworkDomain: "office", Criticality: "normal", Active: true, Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{"10.255.0.1"}}}}}, nil, 201)
	user.request("POST", "/incidents", "load_template", incident.Create{Spec: incident.Spec{Title: "办公区主机疑似被控", Category: "malware", Severity: "medium", Status: "open", Summary: "多条外联告警", OwnerID: me.ID}, Alerts: []incident.AlertRef{}}, nil, 200)
	began := time.Now()
	owner, err := pgx.Connect(ctx, f.OwnerDSN)
	require(t, err)
	_, err = owner.PgConn().Exec(ctx, strings.ReplaceAll(businessRows, "$T", "'"+tenant+"'")).ReadAll()
	require(t, err)
	require(t, owner.Close(ctx))
	const days = 7
	end := time.Now().UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -days)
	loadEvents(t, ctx, es, tenant, "context", start, days, soakSetting("EVENTS", 3_000_000))
	loadEvents(t, ctx, es, tenant, "alerts", start, days, soakSetting("ALERTS", 300_000))
	fmt.Printf("准备数据 %.0f 秒\n", time.Since(began).Seconds())

	window := func(hours int, more map[string]any) map[string]any {
		body := map[string]any{"start": end.Add(-time.Duration(hours) * time.Hour), "end": end}
		for k, v := range more {
			body[k] = v
		}
		return body
	}
	type call struct {
		name, method, path string
		weight             int
		body               func(*rand.Rand) any
	}
	calls := []call{
		{"当前用户", "GET", "/auth/me", 10, nil},
		{"告警列表 24 小时", "POST", "/alerts/search", 12, func(*rand.Rand) any { return window(24, map[string]any{"include_workflow": true}) }},
		{"告警列表 7 天，按级别", "POST", "/alerts/search", 5, func(r *rand.Rand) any {
			return window(24*days, map[string]any{"severity": []string{"critical", "high", "low"}[r.IntN(3)], "include_workflow": true})
		}},
		{"流量列表 24 小时", "POST", "/traffic/search", 10, func(*rand.Rand) any { return window(24, nil) }},
		{"流量列表 7 天，按源 IP", "POST", "/traffic/search", 5, func(r *rand.Rand) any {
			return window(24*days, map[string]any{"source_ip": loadAddress(r, 10, 50_000)})
		}},
		{"总览 24 小时", "POST", "/overview", 5, func(*rand.Rand) any { return window(24, nil) }},
		{"事件列表", "GET", "/incidents", 8, nil},
		{"资产列表", "GET", "/inventory/assets", 8, nil},
		{"资产搜索", "GET", "/inventory/assets?keyword=4999", 4, nil},
		{"推送日志", "GET", "/notifications/deliveries", 6, nil},
		{"操作审计", "GET", "/audits/operations", 5, nil},
		{"登录审计", "GET", "/audits/logins", 3, nil},
		{"探针列表", "GET", "/sensors", 8, nil},
		{"平台状态", "GET", "/platform/health", 5, nil},
	}
	var deck []int
	for i, c := range calls {
		deck = append(deck, slices.Repeat([]int{i}, c.weight)...)
	}
	for _, step := range loadSteps() {
		users := step[1]
		db, auth.Store = pools[step[0]], pools[step[0]]
		api.DB = db
		seconds := soakSetting("SECONDS", 12)
		stop := time.Now().Add(time.Duration(seconds) * time.Second)
		took, failed := make([][]time.Duration, len(calls)), make([]map[string]int, len(calls))
		var mu sync.Mutex
		var group sync.WaitGroup
		began := time.Now()
		for n := range users {
			group.Go(func() {
				r := rand.New(rand.NewPCG(uint64(n), uint64(users)))
				for time.Now().Before(stop) {
					i := deck[r.IntN(len(deck))]
					c := calls[i]
					var body io.Reader
					if c.body != nil {
						raw, _ := json.Marshal(c.body(r))
						body = bytes.NewReader(raw)
					}
					req, _ := http.NewRequestWithContext(ctx, c.method, server.URL+"/api/v1"+c.path, body)
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Origin", server.URL)
					req.Header.Set("X-CSRF-Token", user.csrf)
					sent := time.Now()
					res, err := user.client.Do(req)
					problem := ""
					if err != nil {
						problem = err.Error()
					} else {
						raw, _ := io.ReadAll(res.Body)
						_ = res.Body.Close()
						if res.StatusCode != 200 {
							problem = fmt.Sprint(res.StatusCode, " ", string(raw[:min(len(raw), 90)]))
						}
					}
					spent := time.Since(sent)
					mu.Lock()
					took[i] = append(took[i], spent)
					if problem != "" {
						if failed[i] == nil {
							failed[i] = map[string]int{}
						}
						failed[i][strings.SplitN(problem, `","request_id`, 2)[0]]++
					}
					mu.Unlock()
				}
			})
		}
		group.Wait()
		total := 0
		for _, v := range took {
			total += len(v)
		}
		fmt.Printf("== 连接数 %d，%d 个用户：每秒 %.0f 次请求\n", step[0], users, float64(total)/time.Since(began).Seconds())
		for i, c := range calls {
			v := took[i]
			if len(v) == 0 {
				continue
			}
			slices.SortFunc(v, cmp.Compare[time.Duration])
			at := func(p float64) int64 { return v[int(p*float64(len(v)-1))].Milliseconds() }
			fmt.Printf("  %-22s %6d 次  中位 %5d  P95 %5d  P99 %5d 毫秒  %v\n", c.name, len(v), at(.5), at(.95), at(.99), failed[i])
		}
	}
}
