package connect

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/deploy"
)

type saved map[string]string

func (s saved) HasKey(name string) bool { return s[name] != "" }
func (s saved) SaveKey(name, value string) error {
	s[name] = value
	return nil
}
func (s saved) SaveBackup(address string) error { return s.SaveKey("backup-url", address) }
func (s saved) SetReplicas(count int) error {
	s["replicas"] = strconv.Itoa(count)
	return nil
}

// dependencies 模拟刚启动的检索服务和对象存储。
type dependencies struct {
	mu       sync.Mutex
	starting int
	issued   []string
	buckets  map[string]bool
	locked   []string
	versions []string
}

func (d *dependencies) elastic(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.starting > 0 {
		d.starting--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	user, password, _ := r.BasicAuth()
	if user == "elastic" && password == "secret" && r.URL.Path == "/_cluster/health" {
		_, _ = io.WriteString(w, `{"number_of_data_nodes":3}`)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body struct {
		Name string `json:"name"`
	}
	if user != "elastic" || password != "secret" || r.URL.Path != "/_security/api_key" || json.Unmarshal(raw, &body) != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	d.issued = append(d.issued, body.Name)
	_ = json.NewEncoder(w).Encode(map[string]string{"encoded": "key-of-" + body.Name})
}

func (d *dependencies) storage(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	name, query := strings.Trim(r.URL.Path, "/"), r.URL.Query()
	switch {
	case r.Method == http.MethodHead && !d.buckets[name]:
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPut && query.Has("versioning"):
		d.versions = append(d.versions, name)
	case r.Method == http.MethodPut:
		d.buckets[name] = true
		if r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled") == "true" {
			d.locked = append(d.locked, name)
		}
	}
}

func TestDependenciesArePreparedOnce(t *testing.T) {
	d := &dependencies{starting: 1, buckets: map[string]bool{}}
	elastic, storage := httptest.NewTLSServer(http.HandlerFunc(d.elastic)), httptest.NewTLSServer(http.HandlerFunc(d.storage))
	defer elastic.Close()
	defer storage.Close()
	// 两个测试服务使用同一张内置证书。
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: elastic.Certificate().Raw}))
	links := deploy.Access{Links: map[string]string{"ES_URL": elastic.URL}, CA: ca, ElasticURLs: []string{elastic.URL}, ElasticUser: "elastic", ElasticPassword: "secret",
		StorageAddress: storage.Listener.Addr().String(), StorageTLS: true, StorageUser: "user", Secret: "password", Buckets: []string{"starbeacon-evidence", "starbeacon-audit"}}
	store := saved{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for range 2 {
		if err := provision(ctx, store, links); err != nil {
			t.Fatal(err)
		}
	}
	if store["replicas"] != "1" {
		t.Errorf("三个数据节点应使用一个副本：%v", store)
	}
	if len(d.issued) != 2 || store["platform-es-api-key"] != "key-of-starbeacon-platform" || store["worker-es-api-key"] != "key-of-starbeacon-worker" {
		t.Errorf("重复执行不应再次签发：%v %v", d.issued, store)
	}
	if !d.buckets["starbeacon-evidence"] || len(d.locked) != 1 || d.locked[0] != "starbeacon-audit" || len(d.versions) != 4 {
		t.Errorf("存储桶不正确：%v 锁定 %v 版本 %v", d.buckets, d.locked, d.versions)
	}
	links.ElasticPassword = "wrong"
	short, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := provision(short, saved{}, links); err == nil || !strings.Contains(err.Error(), "检索凭据") {
		t.Errorf("密码不对时应说明是哪一步：%v", err)
	}
	links.CA = "invalid"
	if provision(ctx, saved{}, links) == nil {
		t.Error("CA 无效时不应继续")
	}
	if Run(ctx, deploy.Host{Root: t.TempDir()}, nil) == nil {
		t.Error("没有安装时不应继续")
	}
}
