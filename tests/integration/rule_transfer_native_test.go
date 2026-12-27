//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/agent"
	"github.com/kkx600/StarBeacon/internal/clientip"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/ingest"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/testpcap"
	"github.com/kkx600/StarBeacon/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// 超过任务载荷的规则包经文件导入、mTLS 分块下载、原生装载和正反样本重放后实际生效。
func TestLargeRulePackageReachesNativeEngine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, password := store.RandomID("it_transfer_"), store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "大规则包下发", tenant, password, "admin"))
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	base, err := os.MkdirTemp("", "sb-transfer-")
	require(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	pki := filepath.Join(base, "pki")
	require(t, admin.DevPKI(pki, nil))
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	objects, err := replay.NewLocal(filepath.Join(base, "samples"), 100<<20)
	require(t, err)
	serverTLS, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(pki, "server.crt"), filepath.Join(pki, "server.key"), true)
	require(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	sensorv1.RegisterSensorServiceServer(server, &ingest.Server{DB: f.Runtime, ControlOnly: true, TasksEnabled: true, Samples: objects, Wakeup: &control.Wakeup{}})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	probe := newNativeRolloutProbe(t, ctx, f, tenant, pki, base, listener.Addr().String(), "sensor_transfer", pub)

	auth := httpapi.NewAuth(f.Runtime, nil, "http://127.0.0.1", "transfer_session", false)
	api := &platform.API{DB: f.Runtime, Auth: auth, Signer: signer, Samples: objects}
	web := httptest.NewServer(httpapi.Middleware(api.Handler(), clientip.Policy{}))
	t.Cleanup(web.Close)
	auth.Origin = web.URL
	jar, err := cookiejar.New(nil)
	require(t, err)
	h := &liveHTTP{t: t, ctx: ctx, origin: web.URL, prefix: "/api/v1", client: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	h.login(tenant, password)

	var source strings.Builder
	source.WriteString(`alert http any any -> any any (msg:"StarBeacon transfer"; flow:established,to_server; http.uri; content:"/starbeacon/validation"; sid:2990000; rev:1;)` + "\n")
	for i := range 6000 {
		fmt.Fprintf(&source, "alert tcp any any -> any any (msg:\"filler %d %s\"; content:\"never-present-%d\"; sid:%d; rev:1;)\n", i, strings.Repeat("x", 120), i, 2990001+i)
	}
	source.WriteString("alert tcp any any -> any any (msg:\"能力\"; dataset:isset,known; sid:2999999; rev:1;)\n")
	upload := func(query string, data string) (int, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, web.URL+"/api/v1/rule-package-imports?"+query, strings.NewReader(data))
		require(t, err)
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Origin", web.URL)
		r.Header.Set("X-CSRF-Token", h.csrf)
		r.Header.Set("X-Filename", "community.rules")
		response, err := h.client.Do(r)
		require(t, err)
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		require(t, err)
		return response.StatusCode, raw
	}
	status, raw := upload("id=rules_large&name=community&expected_revision=0", source.String())
	var imported struct {
		Package struct {
			store.RulePackage
			Bytes   int64  `json:"bytes"`
			Preview string `json:"preview"`
		} `json:"package"`
		Rules   int            `json:"rules"`
		Skipped map[string]int `json:"skipped"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &imported) != nil || imported.Rules != 6001 || imported.Skipped["capability"] != 1 || imported.Package.Bytes <= control.MaxInlineRules {
		t.Fatal("大规则包导入失败", status, string(raw[:min(len(raw), 400)]))
	}
	if imported.Package.Text != "" || len(imported.Package.Preview) == 0 || len(imported.Package.Preview) > 64<<10 || !strings.HasSuffix(imported.Package.Preview, "\n") {
		t.Fatal("大规则包应只返回开头部分", len(imported.Package.Text), len(imported.Package.Preview))
	}
	if status, _ = upload("id=rules_large&name=community&expected_revision=0", source.String()); status != http.StatusConflict {
		t.Fatal("过期修订的导入没有拒绝", status)
	}
	if status, _ = upload("id=rules_other&name=community&expected_revision=0", "# 没有规则\n"); status != http.StatusBadRequest {
		t.Fatal("没有规则的文件没有拒绝", status)
	}
	full, err := h.client.Get(web.URL + "/api/v1/rule-packages/rules_large/1/text")
	require(t, err)
	text, err := io.ReadAll(full.Body)
	require(t, err)
	_ = full.Body.Close()
	if full.StatusCode != 200 || control.Digest(text) != imported.Package.SHA256 {
		t.Fatal("下载的全文与保存的修订不同", full.StatusCode)
	}

	heartbeat := func() {
		t.Helper()
		rules, err := os.ReadFile(probe.engine.Config.SuricataRulesPath)
		require(t, err)
		observation := (&agent.EngineMonitor{Engine: probe.engine}).Observe(ctx)
		if observation.State != "observed" || observation.RulesLoaded != control.RuleCount(string(rules)) {
			t.Fatal("原生引擎观测与规则文件不符", observation.Code, observation.RulesLoaded)
		}
		health, _ := json.Marshal(model.HostHealth{ObservedAt: time.Now().UTC(), TaskCapabilities: probe.engine.Capabilities(), CommandSignerSHA256: control.Digest(pub), RegisteredRulesAvailable: true, RegisteredRulesSHA256: control.Digest(rules), EngineHealth: observation})
		require(t, probe.stream.Send(&sensorv1.AgentMessage{SensorId: probe.id.SensorID, SensorRegistrationId: probe.id.RegistrationID, Kind: sensorv1.AgentMessageKind_AGENT_MESSAGE_KIND_HEARTBEAT, MessageId: store.RandomID("hb_"), PayloadSchema: "host.health.v1", PayloadJson: health}))
		_, err = probe.stream.Recv()
		require(t, err)
	}
	heartbeat()
	var samples [2]string
	for i, path := range []string{"/starbeacon/validation", "/starbeacon/allowed"} {
		data, err := testpcap.HTTPPath(false, path)
		require(t, err)
		s := replay.Sample{ID: store.RandomID("sample_"), Name: "大规则包样本.pcap", Size: int64(len(data))}
		samples[i] = s.ID
		require(t, f.Runtime.ReserveSample(ctx, u, s, 100<<20))
		s.SHA256, s.Format, err = objects.Put(ctx, replay.Key(tenant, s.ID), bytes.NewReader(data), s.Size)
		require(t, err)
		require(t, f.Runtime.CompleteSample(ctx, u, s.ID, s.SHA256, s.Format, "import"))
	}
	plan, err := f.Runtime.SaveRuleSyncPlan(ctx, u, rulesync.Change{ID: "sync_large", Spec: rulesync.Spec{Name: "大规则包", Enabled: true, SensorID: probe.id.SensorID, RegistrationID: probe.id.RegistrationID, PackageID: "rules_large", PackageRevision: 1, PositiveSampleID: samples[0], NegativeSampleID: samples[1], IntervalSeconds: 30}}, "plan")
	require(t, err)
	advance := func() *rulesync.Run {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, `UPDATE rule_sync_plans SET next_at=now()-interval '1 second' WHERE tenant_id=$1 AND id=$2`, tenant, plan.ID)
		require(t, err)
		_, err = f.Runtime.SweepRuleSync(ctx, tenant, signer)
		require(t, err)
		page, err := f.Runtime.RuleSyncPlans(ctx, u, "", 20)
		require(t, err)
		return page.Items[0].Run
	}
	for stage := range 4 {
		run := advance()
		if run == nil || run.Stage != stage || run.Tasks[stage] == "" {
			t.Fatal("大规则包没有进入下一阶段", stage, run)
		}
		delivery, err := probe.stream.Recv()
		require(t, err)
		if delivery.CommandId != run.Tasks[stage] || len(delivery.PayloadJson) > 64<<10 {
			t.Fatal("任务仍携带完整正文", len(delivery.PayloadJson))
		}
		require(t, probe.manager.Accept(delivery.PayloadJson, delivery.Signature))
		var receipt control.Receipt
		var final []byte
		eventually(t, ctx, "大规则包任务没有实际终态", func() bool {
			pending, err := probe.manager.Pending()
			require(t, err)
			for _, raw := range pending {
				var value control.Receipt
				require(t, json.Unmarshal(raw, &value))
				if value.CommandID == delivery.CommandId && value.FinishedAt != nil {
					receipt, final = value, raw
					return true
				}
			}
			return false
		})
		if receipt.State != "succeeded" {
			t.Fatal("大规则包原生任务失败", stage, receipt.Code, string(receipt.Result))
		}
		require(t, probe.stream.Send(&sensorv1.AgentMessage{SensorId: probe.id.SensorID, SensorRegistrationId: probe.id.RegistrationID, Kind: sensorv1.AgentMessageKind_AGENT_MESSAGE_KIND_TASK_RECEIPT, MessageId: store.RandomID("receipt_"), CommandId: delivery.CommandId, PayloadSchema: control.ReceiptSchema, PayloadJson: final}))
		// 执行超过 5 秒的任务会被平台重发，确认之前可能先收到重复的任务消息。
		for {
			message, err := probe.stream.Recv()
			require(t, err)
			if message.CommandId != delivery.CommandId {
				t.Fatal("收到其他任务的消息", stage, message.Kind)
			}
			if message.Kind == sensorv1.CommandKind_COMMAND_KIND_RECEIPT_ACK {
				require(t, probe.manager.Confirm(delivery.CommandId, message.PayloadSha256))
				break
			}
			t.Log("平台重发了执行中的任务", stage)
			require(t, probe.manager.Accept(message.PayloadJson, message.Signature))
		}
	}
	heartbeat()
	if run := advance(); run.State != "succeeded" || run.Code != "applied" {
		t.Fatal("大规则包没有按实际回读完成", run.State, run.Code)
	}
	active, err := os.ReadFile(probe.engine.Config.SuricataRulesPath)
	require(t, err)
	if control.Digest(active) != imported.Package.SHA256 {
		t.Fatal("采集器实际规则与导入修订不同")
	}
	cached, err := os.ReadDir(filepath.Join(filepath.Dir(probe.engine.Config.StatePath), "rule-text"))
	require(t, err)
	if len(cached) != 1 {
		t.Fatal("同一正文被重复留存", len(cached))
	}
}
