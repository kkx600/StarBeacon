package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/control"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func largeRules(marker string) (string, control.RulePackage) {
	line := `alert tcp any any -> any any (msg:"` + marker + `"; content:"` + strings.Repeat("a", 200) + `"; sid:1001999; rev:1;)` + "\n"
	text := strings.Repeat(line, control.MaxInlineRules/len(line)+100)
	return text, control.RulePackage{PackageID: "rules_large", Revision: 1, EngineVersion: "8.0.7", SHA256: control.Digest([]byte(text)), Bytes: int64(len(text)), Rules: control.RuleCount(text)}
}

func TestDetachedRuleTextIsVerifiedCachedAndRetried(t *testing.T) {
	text, want := largeRules("transfer")
	command := control.Command{ID: "task_rules", Kind: "rules.validate"}
	calls, reject := 0, 0
	respond := func(stream grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error {
		for offset := 0; offset < len(text); offset += 128 << 10 {
			if err := stream.Send(&sensorv1.RulePackageChunk{Offset: uint64(offset), Data: []byte(text[offset:min(offset+128<<10, len(text))])}); err != nil {
				return err
			}
		}
		return nil
	}
	fixture := &streamFixture{rules: func(r *sensorv1.RulePackageRequest, stream grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error {
		calls++
		if r.CommandId != command.ID || r.Sha256 != want.SHA256 {
			return status.Error(codes.PermissionDenied, "任务不匹配")
		}
		if reject > 0 {
			reject--
			return status.Error(codes.ResourceExhausted, "传输额度已满")
		}
		return respond(stream)
	}}
	e := &Engine{Config: config.Config{StatePath: filepath.Join(t.TempDir(), "agent.db")}, ReplayClient: fixtureStreamClient(t, fixture)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	load := func() (control.RulePackage, error) {
		p := want
		err := e.loadRuleText(ctx, command, &p)
		return p, err
	}
	reject = 1
	p, err := load()
	if err != nil || p.Text != text || p.Detached() || calls != 2 {
		t.Fatal("排队后没有取得完整正文", calls, err)
	}
	if _, err = load(); err != nil || calls != 2 {
		t.Fatal("已留存的正文被重复下载", calls, err)
	}
	// 留存文件被改动后不能继续使用，须重新取得已签名的正文。
	name := filepath.Join(e.ruleTextDir(), want.SHA256+".rules")
	if err := os.WriteFile(name, []byte("alert tcp any any -> any any (sid:1;)"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, err = load(); err != nil || p.Text != text || calls != 3 {
		t.Fatal("使用了被改动的正文", calls, err)
	}
	other := want
	other.Rules++
	if err := e.loadRuleText(ctx, command, &other); err == nil {
		t.Fatal("规则数与签名任务不符仍被接受")
	}
	for i := range 5 {
		old := filepath.Join(e.ruleTextDir(), strings.Repeat(string(rune('a'+i)), 64)+".rules")
		if err := os.WriteFile(old, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pruneRuleText(e.ruleTextDir(), name)
	entries, err := os.ReadDir(e.ruleTextDir())
	if err != nil || len(entries) != ruleTextCopies {
		t.Fatal("正文留存没有收敛", len(entries), err)
	}
	if _, err := os.Stat(name); err != nil {
		t.Fatal("正在使用的正文被清理", err)
	}
}

func TestDetachedRuleTextRejectsBrokenStreams(t *testing.T) {
	text, want := largeRules("broken")
	send := func(stream grpc.ServerStreamingServer[sensorv1.RulePackageChunk], offset int, data string) error {
		return stream.Send(&sensorv1.RulePackageChunk{Offset: uint64(offset), Data: []byte(data)})
	}
	for name, respond := range map[string]func(grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error{
		"空响应":  func(grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error { return nil },
		"偏移错误": func(s grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error { return send(s, 1, text[:100]) },
		"内容截断": func(s grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error { return send(s, 0, text[:100]) },
		"拒绝授权": func(grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error {
			return status.Error(codes.PermissionDenied, "任务不匹配")
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := &streamFixture{rules: func(_ *sensorv1.RulePackageRequest, s grpc.ServerStreamingServer[sensorv1.RulePackageChunk]) error {
				return respond(s)
			}}
			e := &Engine{Config: config.Config{StatePath: filepath.Join(t.TempDir(), "agent.db")}, ReplayClient: fixtureStreamClient(t, fixture)}
			p := want
			if err := e.loadRuleText(context.Background(), control.Command{ID: "task_rules"}, &p); err == nil || p.Text != "" {
				t.Fatal("接受了不完整的正文")
			}
			entries, err := os.ReadDir(e.ruleTextDir())
			if err != nil || len(entries) != 0 {
				t.Fatal("失败下载留下文件", len(entries), err)
			}
		})
	}
	p := want
	if err := (&Engine{Config: config.Config{StatePath: filepath.Join(t.TempDir(), "agent.db")}}).loadRuleText(context.Background(), control.Command{}, &p); err == nil {
		t.Fatal("没有平台连接仍取得正文")
	}
	inline := control.RulePackage{Text: "alert"}
	if err := (&Engine{}).loadRuleText(context.Background(), control.Command{}, &inline); err != nil || inline.Text != "alert" {
		t.Fatal("随任务下发的正文被改动", err)
	}
}

func TestRuleTimeBudgetsFollowTextSize(t *testing.T) {
	_, p := largeRules("budget")
	payload, err := control.RulePayload(p)
	if err != nil {
		t.Fatal(err)
	}
	if taskTime(control.Command{Kind: "diagnostics", Payload: []byte(`{}`)}) != 2*time.Minute || taskTime(control.Command{Kind: "rules.validate", Payload: payload}) <= 7*time.Minute {
		t.Fatal("任务时限没有区分规则正文大小")
	}
	dir := t.TempDir()
	if inputRuleTime(dir) != 0 || ruleFileTime(filepath.Join(dir, "missing.rules")) != 0 {
		t.Fatal("没有规则时增加了等待")
	}
	if err := os.WriteFile(filepath.Join(dir, "candidate.rules"), make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	if inputRuleTime(dir) != 4*time.Second {
		t.Fatal("装载等待与正文大小不符", inputRuleTime(dir))
	}
}
