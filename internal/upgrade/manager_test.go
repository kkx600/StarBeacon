package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const testArch = runtime.GOARCH

// fakeRuntime 记录每一步操作。fail 按“步骤 目标”指定失败，目标为空时该步骤总是失败。
type fakeRuntime struct {
	steps   []string
	fail    map[string]error
	running string
	schema  int
}

func (f *fakeRuntime) step(name, target string) error {
	f.steps = append(f.steps, strings.TrimSpace(name+" "+target))
	if err := f.fail[name]; err != nil {
		return err
	}
	return f.fail[strings.TrimSpace(name+" "+target)]
}
func versionOf(directory string) string {
	m, err := Installed(directory)
	if err != nil {
		return "未知"
	}
	return m.Version
}
func (f *fakeRuntime) Backup(_ context.Context, directory, name string) (string, error) {
	return "/backups/" + name, f.step("备份", versionOf(directory))
}
func (f *fakeRuntime) Stop(context.Context) error {
	f.running = ""
	return f.step("停止", "")
}
func (f *fakeRuntime) Guard(context.Context) error { return f.step("核对数据", "") }
func (f *fakeRuntime) Migrate(_ context.Context, directory string, schema int) error {
	if err := f.step("迁移", fmt.Sprintf("%s %d", versionOf(directory), schema)); err != nil {
		return err
	}
	f.schema = schema
	return nil
}
func (f *fakeRuntime) Start(_ context.Context, directory string) error {
	if err := f.step("启动", versionOf(directory)); err != nil {
		return err
	}
	f.running = versionOf(directory)
	return nil
}
func (f *fakeRuntime) Check(_ context.Context, release Release) error {
	if err := f.step("检查", release.Version); err != nil {
		return err
	}
	if f.running != release.Version {
		return errors.New("运行的不是目标版本")
	}
	return nil
}

type installation struct {
	fixture
	manager *Manager
	runtime *fakeRuntime
	count   int
}

func install(t *testing.T) *installation {
	t.Helper()
	services := &fakeRuntime{fail: map[string]error{}}
	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	i := &installation{fixture: newFixture(t), runtime: services}
	i.manager = &Manager{Product: ProductPlatform, Mode: ModeSystemd, Root: filepath.Join(i.root, "platform"), Runtime: services, Now: func() time.Time { clock = clock.Add(time.Second); return clock }}
	return i
}

// build 生成指定数据库编号的全量包。
func (i *installation) build(version string, schema int) string {
	i.t.Helper()
	directory := filepath.Join(i.root, "source", version)
	for name, content := range versionFiles(version) {
		target := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			i.t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			i.t.Fatal(err)
		}
	}
	m := Manifest{Product: ProductPlatform, Version: version, Commit: strings.Repeat("b", 40), Arch: testArch, BuiltAt: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC), DatabaseSchema: schema}
	if _, err := Seal(directory, m, i.private); err != nil {
		i.t.Fatal(err)
	}
	output := filepath.Join(i.root, version+".zip")
	if err := Archive(directory, output); err != nil {
		i.t.Fatal(err)
	}
	return output
}

func (i *installation) options() Options {
	i.count++
	return Options{ID: fmt.Sprintf("request_%04d", i.count), Actor: "admin"}
}

func (i *installation) apply(name string) (State, error) {
	i.t.Helper()
	p, err := Open(name, i.public)
	if err != nil {
		i.t.Fatal(err)
	}
	defer p.Close()
	i.runtime.steps = nil
	return i.manager.Apply(i.t.Context(), p, i.options())
}

// expect 核对正在使用的版本、数据库编号和 current 链接三者一致。
func (i *installation) expect(version string, schema int) {
	i.t.Helper()
	s, err := i.manager.State()
	if err != nil || s.Current == nil || s.Current.Version != version {
		i.t.Fatal("记录的当前版本不符", s.Current, err)
	}
	linked, err := filepath.EvalSymlinks(filepath.Join(i.manager.Root, currentName))
	if err != nil || versionOf(linked) != version || i.runtime.running != version || i.runtime.schema != schema {
		i.t.Fatal("实际运行的版本与记录不一致", linked, i.runtime.running, i.runtime.schema, err)
	}
}

func TestUpgradeAndRollbackKeepProgramAndSchemaTogether(t *testing.T) {
	i := install(t)
	release, err := i.manager.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := i.manager.Lock(); !errors.Is(err, ErrBusy) {
		t.Fatal("同时允许了两项升级", err)
	}
	if s, err := i.apply(i.build("v1.0.0", 119)); err != nil || s.Operation.Kind != KindInstall || s.Previous != nil {
		t.Fatal("首次安装失败", s, err)
	}
	if !slices.Equal(i.runtime.steps, []string{"停止", "核对数据", "迁移 v1.0.0 119", "启动 v1.0.0", "检查 v1.0.0"}) {
		t.Fatal("首次安装的步骤不符", i.runtime.steps)
	}
	s, err := i.apply(i.build("v1.1.0", 121))
	if err != nil || s.Previous.Version != "v1.0.0" || s.Operation.Backup == "" || s.Operation.Phase != PhaseDone {
		t.Fatal("升级失败", s, err)
	}
	if !slices.Equal(i.runtime.steps, []string{"备份 v1.0.0", "停止", "核对数据", "迁移 v1.1.0 121", "启动 v1.1.0", "检查 v1.1.0"}) {
		t.Fatal("升级的步骤不符", i.runtime.steps)
	}
	i.expect("v1.1.0", 121)
	for name, want := range map[string]error{"v1.0.0": ErrNotNewer, "v1.0.5": ErrNotNewer} {
		if name == "v1.0.5" {
			i.build(name, 119)
		}
		if _, err := i.apply(filepath.Join(i.root, name+".zip")); !errors.Is(err, want) || len(i.runtime.steps) != 0 {
			t.Fatal("接受了更低的版本", name, err, i.runtime.steps)
		}
	}
	// 结构没有变化时不执行迁移。
	if _, err := i.apply(i.build("v1.1.1", 121)); err != nil || slices.ContainsFunc(i.runtime.steps, func(step string) bool { return strings.HasPrefix(step, "迁移") }) {
		t.Fatal("没有必要地执行了迁移", i.runtime.steps, err)
	}
	if _, err := i.apply(i.build("v1.2.0", 125)); err != nil {
		t.Fatal(err)
	}
	i.runtime.steps = nil
	if s, err = i.manager.Rollback(t.Context(), i.options()); err != nil || s.Previous != nil {
		t.Fatal("回退失败", s, err)
	}
	// 退回结构必须使用较新的程序。
	if !slices.Contains(i.runtime.steps, "迁移 v1.2.0 121") {
		t.Fatal("回退没有退回数据库结构", i.runtime.steps)
	}
	i.expect("v1.1.1", 121)
	if _, err := i.manager.Rollback(t.Context(), i.options()); !errors.Is(err, ErrNoPrevious) {
		t.Fatal("没有上一版本时仍执行了回退", err)
	}
	// 只保留当前、上一版本和最近一个旧版本。
	if entries, _ := os.ReadDir(i.manager.Releases()); len(entries) > 3 {
		t.Fatal("旧版本没有清理", entries)
	}
	if len(s.History) != 5 || s.History[0].Kind != KindRollback {
		t.Fatal("升级记录不完整", len(s.History))
	}
}

func TestEveryFailedStepRestoresTheOriginalVersion(t *testing.T) {
	broken := errors.New("模拟故障")
	for step, want := range map[string]struct {
		phase    string
		migrated bool
	}{
		"备份 v1.0.0": {PhaseFailed, false}, "核对数据": {PhaseRestored, false}, "迁移 v1.1.0 121": {PhaseRestored, true}, "启动 v1.1.0": {PhaseRestored, true}, "检查 v1.1.0": {PhaseRestored, true},
	} {
		t.Run(step, func(t *testing.T) {
			i := install(t)
			if _, err := i.manager.Lock(); err != nil {
				t.Fatal(err)
			}
			if _, err := i.apply(i.build("v1.0.0", 119)); err != nil {
				t.Fatal(err)
			}
			i.runtime.fail[step] = broken
			s, err := i.apply(i.build("v1.1.0", 121))
			if !errors.Is(err, broken) || s.Operation.Phase != want.phase || !strings.Contains(s.Operation.Message, "模拟故障") || s.Operation.Finished == nil {
				t.Fatal("失败没有如实记录", s.Operation, err)
			}
			i.expect("v1.0.0", 119)
			if got := slices.Contains(i.runtime.steps, "迁移 v1.1.0 119"); got != want.migrated {
				t.Fatal("数据库结构没有按需退回", i.runtime.steps)
			}
			// 排除故障后可以直接重试。
			delete(i.runtime.fail, step)
			if _, err := i.apply(filepath.Join(i.root, "v1.1.0.zip")); err != nil {
				t.Fatal("还原后不能重新升级", err)
			}
			i.expect("v1.1.0", 121)
		})
	}
}

func TestRestoreFailureIsReportedAndRecoverable(t *testing.T) {
	i := install(t)
	if _, err := i.manager.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(i.build("v1.0.0", 119)); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("主机故障")
	i.runtime.fail["检查"] = broken
	s, err := i.apply(i.build("v1.1.0", 121))
	if !errors.Is(err, broken) || s.Operation.Phase != PhaseStuck || s.Operation.Finished != nil {
		t.Fatal("还原失败时没有如实标记", s.Operation, err)
	}
	if _, err := i.apply(filepath.Join(i.root, "v1.1.0.zip")); !errors.Is(err, ErrInterrupted) {
		t.Fatal("没有恢复就开始了下一次升级", err)
	}
	if _, err := i.manager.Recover(t.Context()); err == nil {
		t.Fatal("故障仍在时报告了恢复成功")
	}
	delete(i.runtime.fail, "检查")
	if s, err = i.manager.Recover(t.Context()); err != nil || s.Operation.Phase != PhaseRestored {
		t.Fatal("故障排除后没有恢复", s.Operation, err)
	}
	i.expect("v1.0.0", 119)
}

func TestInterruptedUpgradeReturnsToOriginalVersion(t *testing.T) {
	for _, phase := range []string{PhasePreparing, PhaseBackup, PhaseStopping, PhaseMigrating, PhaseStarting, PhaseChecking, PhaseRestoring} {
		t.Run(phase, func(t *testing.T) {
			i := install(t)
			if _, err := i.manager.Lock(); err != nil {
				t.Fatal(err)
			}
			if _, err := i.apply(i.build("v1.0.0", 119)); err != nil {
				t.Fatal(err)
			}
			if _, err := i.apply(i.build("v1.1.0", 121)); err != nil {
				t.Fatal(err)
			}
			// 改写为在该阶段断电的状态：程序可能已经切换，记录还没有完成。
			s, err := i.manager.State()
			if err != nil {
				t.Fatal(err)
			}
			s.Current, s.Previous = s.Previous, nil
			s.Operation.Phase, s.Operation.Finished = phase, nil
			s.Operation.Migrated = phase != PhasePreparing && phase != PhaseBackup && phase != PhaseStopping
			if !s.Operation.Migrated {
				i.runtime.schema, i.runtime.running = 119, "v1.0.0"
				if err := i.manager.point(s.Current.Label); err != nil {
					t.Fatal(err)
				}
			}
			if err := i.manager.save(&s); err != nil {
				t.Fatal(err)
			}
			if s, err = i.manager.Recover(t.Context()); err != nil || s.Operation.Finished == nil {
				t.Fatal("中断的升级没有恢复", s.Operation, err)
			}
			i.expect("v1.0.0", 119)
			if s, err = i.manager.Recover(t.Context()); err != nil {
				t.Fatal("重复恢复报告错误", err)
			}
		})
	}
}

func TestFailedFirstInstallLeavesNothingRunning(t *testing.T) {
	i := install(t)
	if _, err := i.manager.Lock(); err != nil {
		t.Fatal(err)
	}
	i.runtime.fail["检查 v1.0.0"] = errors.New("没有就绪")
	s, err := i.apply(i.build("v1.0.0", 119))
	if err == nil || s.Current != nil || s.Operation.Phase != PhaseFailed || i.runtime.running != "" {
		t.Fatal("安装失败后仍有服务在运行", s, err)
	}
	if _, err := os.Lstat(filepath.Join(i.manager.Root, currentName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("安装失败后留下了程序链接", err)
	}
	delete(i.runtime.fail, "检查 v1.0.0")
	if _, err := i.apply(filepath.Join(i.root, "v1.0.0.zip")); err != nil {
		t.Fatal(err)
	}
	i.expect("v1.0.0", 119)
}

func (i *installation) desk() (Desk, Config) {
	i.t.Helper()
	state := filepath.Join(i.root, "service")
	if err := os.MkdirAll(state, 0755); err != nil {
		i.t.Fatal(err)
	}
	keys := filepath.Join(i.root, "keys")
	public, err := GenerateKeys(keys)
	if err != nil {
		i.t.Fatal(err)
	}
	private, err := LoadPrivateKey(filepath.Join(keys, "release.key"))
	if err != nil {
		i.t.Fatal(err)
	}
	i.public, i.private = public, private
	if _, err := GenerateKeys(keys); !errors.Is(err, os.ErrExist) {
		i.t.Fatal("覆盖了已有的发布密钥", err)
	}
	c := Config{Inbox: filepath.Join(state, "upgrade"), Report: filepath.Join(i.root, "report"), PublicKey: filepath.Join(keys, "release.pub")}
	i.manager.Report = func(s State) {
		if err := Publish(c.Report, s); err != nil {
			i.t.Error(err)
		}
	}
	return Desk{Inbox: c.Inbox, Report: c.Report, PublicKey: c.PublicKey}, c
}

func (i *installation) upload(desk Desk, name string) (Summary, error) {
	i.t.Helper()
	file, err := os.Open(name)
	if err != nil {
		i.t.Fatal(err)
	}
	defer file.Close()
	return desk.Receive(i.t.Context(), ProductPlatform, file)
}

func TestPageRequestsAreServedOnceAndVerifiedAgain(t *testing.T) {
	i := install(t)
	desk, c := i.desk()
	if _, err := i.manager.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := i.manager.Serve(t.Context(), c); err != nil {
		t.Fatal("没有请求时报告错误", err)
	}
	if _, err := i.apply(i.build("v1.0.0", 119)); err != nil {
		t.Fatal(err)
	}
	summary, err := i.upload(desk, i.build("v1.1.0", 121))
	if err != nil || summary.Version != "v1.1.0" || !summary.Signed || summary.Kind != KindFull {
		t.Fatal("上传后的核对信息不符", summary, err)
	}
	request := Request{ID: "page_000001", Action: ActionApply, Actor: "admin", Requested: time.Now()}
	if err := desk.Submit(request); err != nil {
		t.Fatal(err)
	}
	if err := desk.Submit(request); !errors.Is(err, ErrBusy) {
		t.Fatal("重复提交了升级", err)
	}
	if _, err := i.upload(desk, filepath.Join(i.root, "v1.1.0.zip")); !errors.Is(err, ErrBusy) {
		t.Fatal("升级开始后仍可替换升级包", err)
	}
	if _, pending, err := desk.Status(); err != nil || !pending {
		t.Fatal("页面看不到等待中的请求", err)
	}
	if err := i.manager.Serve(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	i.expect("v1.1.0", 121)
	s, pending, err := desk.Status()
	if err != nil || pending || s.Current.Version != "v1.1.0" || s.Operation.ID != request.ID || s.Operation.Actor != "admin" {
		t.Fatal("页面读取的状态不符", s, pending, err)
	}
	if _, err := desk.Uploaded(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("升级后没有清理升级包", err)
	}
	request = Request{ID: "page_000002", Action: ActionRollback, Actor: "admin", Requested: time.Now()}
	if err := errors.Join(desk.Submit(request), i.manager.Serve(t.Context(), c)); err != nil {
		t.Fatal(err)
	}
	i.expect("v1.0.0", 119)
}

// 服务账号被攻破后可以任意改写 Inbox，升级服务仍不能安装未签名的程序或读写其他位置。
func TestCompromisedInboxCannotEscalate(t *testing.T) {
	i := install(t)
	desk, c := i.desk()
	if _, err := i.manager.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(i.build("v1.0.0", 119)); err != nil {
		t.Fatal(err)
	}
	stranger := newFixture(t)
	foreign := stranger.full("v9.0.0", versionFiles("恶意"))
	if _, err := i.upload(desk, foreign); !errors.Is(err, ErrSignature) {
		t.Fatal("页面接受了其他人签名的包", err)
	}
	if entries, _ := os.ReadDir(c.Inbox); len(entries) != 0 {
		t.Fatal("不合格的包留在了磁盘上", entries)
	}
	content, err := os.ReadFile(foreign)
	if err != nil {
		t.Fatal(err)
	}
	submit := func(id string) error {
		if err := desk.Submit(Request{ID: id, Action: ActionApply, Actor: "attacker"}); err != nil {
			t.Fatal(err)
		}
		return i.manager.Serve(t.Context(), c)
	}
	if err := os.WriteFile(filepath.Join(c.Inbox, uploadName), content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := submit("attack_0001"); !errors.Is(err, ErrSignature) {
		t.Fatal("升级服务安装了未受信任的程序", err)
	}
	s, _, err := desk.Status()
	if err != nil || s.Operation.Phase != PhaseFailed || !strings.Contains(s.Operation.Message, "签名不受信任") {
		t.Fatal("页面看不到拒绝原因", s.Operation, err)
	}
	secret := filepath.Join(i.root, "secret")
	if err := os.WriteFile(secret, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{uploadName, requestName} {
		_ = os.Remove(filepath.Join(c.Inbox, name))
		if err := os.Symlink(secret, filepath.Join(c.Inbox, name)); err != nil {
			t.Fatal(err)
		}
		if name == uploadName {
			if err := submit("attack_0002"); err == nil {
				t.Fatal("跟随链接读取了其他文件")
			}
		} else if err := i.manager.Serve(t.Context(), c); err == nil {
			t.Fatal("跟随链接读取了请求")
		}
	}
	// 整个目录换成指向别处的链接。
	if err := errors.Join(os.RemoveAll(c.Inbox), os.Symlink(i.root, c.Inbox)); err != nil {
		t.Fatal(err)
	}
	if err := i.manager.Serve(t.Context(), c); err == nil {
		t.Fatal("跟随了指向其他目录的链接")
	}
	if raw, err := os.ReadFile(secret); err != nil || string(raw) != "private" {
		t.Fatal("其他文件被改动", err)
	}
	i.expect("v1.0.0", 119)
}

// fakeEngine 模拟由软件源提供的检测引擎。installed 是已安装的版本，running 是启动后实际检测的版本。
type fakeEngine struct {
	runtime                    *fakeRuntime
	installed, kept, candidate string
	broken                     map[string]bool
	idle, damaged, loading     bool
	fail                       map[string]error
}

func (f *fakeEngine) Installed(context.Context) (string, error) {
	if f.damaged {
		return "", errors.New("无法执行")
	}
	return f.installed, nil
}
func (f *fakeEngine) Running(context.Context) (string, bool) {
	if f.idle || f.broken[f.installed] || f.runtime.running == "" {
		return "", f.loading
	}
	return f.installed, true
}
func (f *fakeEngine) Prepare(context.Context) (string, error) { return f.candidate, f.fail["取得"] }
func (f *fakeEngine) Switch(context.Context) error {
	if err := f.fail["安装"]; err != nil {
		return err
	}
	f.kept, f.installed = f.installed, f.candidate
	return f.fail["安装后"]
}
func (f *fakeEngine) Swap(context.Context) error {
	if err := f.fail["交换"]; err != nil {
		return err
	}
	f.kept, f.installed, f.damaged = f.installed, f.kept, false
	return nil
}

func TestEngineUpgradeVerifiesDetectionAndRestoresPreviousVersion(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T) (*installation, *fakeEngine) {
		i := install(t)
		release, err := i.manager.Lock()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		if _, err := i.apply(i.build("v1.0.0", 3)); err != nil {
			t.Fatal(err)
		}
		engine := &fakeEngine{runtime: i.runtime, installed: "8.0.7", candidate: "8.0.10", broken: map[string]bool{}, fail: map[string]error{}}
		i.manager.Engine, i.manager.EngineWait = engine, 50*time.Millisecond
		return i, engine
	}
	options := func(name string) Options { return Options{ID: "engine_" + name + "_request", Actor: "admin"} }

	i, engine := prepare(t)
	s, err := i.manager.UpgradeEngine(ctx, options("first"))
	if err != nil || s.Operation.Phase != PhaseDone || engine.installed != "8.0.10" || s.Engine == nil || *s.Engine != (EngineState{Version: "8.0.10", Previous: "8.0.7"}) || s.Current.Version != "v1.0.0" {
		t.Fatal("升级没有完成或影响了程序版本", s, err)
	}
	if s, err = i.manager.UpgradeEngine(ctx, options("again")); err != nil || s.Operation.EngineTo != "8.0.10" || !strings.Contains(s.Operation.Message, "没有更新的版本") || s.Engine.Previous != "8.0.7" {
		t.Fatal("没有更新的版本时仍然升级，或丢失了可以回退的版本", s, err)
	}
	if s, err = i.manager.RollbackEngine(ctx, options("rollback")); err != nil || engine.installed != "8.0.7" || *s.Engine != (EngineState{Version: "8.0.7"}) {
		t.Fatal("没有回到升级前的版本", s, err)
	}
	if _, err = i.manager.RollbackEngine(ctx, options("empty")); err == nil {
		t.Fatal("没有可以回退的版本时仍然执行")
	}

	for name, damage := range map[string]func(*installation, *fakeEngine){
		"新版本无法启动":    func(_ *installation, e *fakeEngine) { e.broken["8.0.10"] = true },
		"新版本一直没有装载完": func(_ *installation, e *fakeEngine) { e.broken["8.0.10"], e.loading = true, true },
		"安装之前失败":     func(_ *installation, e *fakeEngine) { e.fail["安装"] = errors.New("磁盘已满") },
		"安装之后失败":     func(_ *installation, e *fakeEngine) { e.fail["安装后"] = errors.New("模板无法复制") },
		"存在未完成的规则事务": func(i *installation, _ *fakeEngine) {
			i.runtime.fail["核对数据"] = errors.New("禁止切换程序")
		},
	} {
		t.Run(name, func(t *testing.T) {
			i, engine := prepare(t)
			damage(i, engine)
			s, err := i.manager.UpgradeEngine(ctx, options("broken"))
			if err == nil || s.Operation.Phase != PhaseRestored || engine.installed != "8.0.7" || s.Engine.Previous != "" || i.runtime.running != "v1.0.0" {
				t.Fatal("没有还原到原来的版本", s.Operation, engine.installed, err)
			}
		})
	}

	i, engine = prepare(t)
	if _, err = i.manager.UpgradeEngine(ctx, options("damaged")); err != nil {
		t.Fatal(err)
	}
	engine.damaged = true
	if s, err = i.manager.RollbackEngine(ctx, options("damaged_rollback")); err != nil || engine.installed != "8.0.7" {
		t.Fatal("引擎损坏后不能回退", s.Operation, err)
	}

	i, engine = prepare(t)
	engine.idle = true
	if s, err = i.manager.UpgradeEngine(ctx, options("idle")); err != nil || s.Operation.Phase != PhaseDone {
		t.Fatal("没有启动采集的主机不能升级", err)
	}
	i, engine = prepare(t)
	engine.broken["8.0.10"], engine.fail["交换"] = true, errors.New("软件包损坏")
	if s, err = i.manager.UpgradeEngine(ctx, options("stuck")); err == nil || s.Operation.Phase != PhaseStuck {
		t.Fatal("还原失败时仍报告已恢复", s.Operation, err)
	}
	// 主机断电后重新运行：以实际安装的版本决定是否换回。
	engine.fail["交换"] = nil
	if s, err = i.manager.Recover(ctx); err != nil || engine.installed != "8.0.7" || s.Operation.Phase != PhaseRestored {
		t.Fatal("中断后没有恢复", s.Operation, err)
	}
	i.manager.Engine = nil
	if _, err = i.manager.UpgradeEngine(ctx, options("platform")); err == nil {
		t.Fatal("平台主机接受了检测引擎升级")
	}
}

func TestEngineStepReportsScriptReasonAndRejectsUnknownVersion(t *testing.T) {
	reply, failure := "8.0.10\n", error(nil)
	var arguments []string
	services := &Services{Config: Config{Root: "/opt/collector", DataDir: "/data"}, run: func(_ context.Context, output io.Writer, _ []string, name string, rest ...string) error {
		arguments = append([]string{name}, rest...)
		_, _ = io.WriteString(output, reply)
		return failure
	}}
	if version, err := services.Prepare(t.Context()); err != nil || version != "8.0.10" || strings.Join(arguments, " ") != "bash /opt/collector/current/install.sh engine-step prepare" {
		t.Fatal("没有调用部署脚本", version, arguments, err)
	}
	reply = "==> 构建镜像\n未知\n"
	if _, err := services.Installed(t.Context()); err == nil {
		t.Fatal("无法识别的版本被接受")
	}
	for text, want := range map[string]string{
		"bash：E: 无法连接\n 失败 无法读取软件源，请检查网络":          "无法读取软件源，请检查网络",
		"bash：E: 磁盘已满\n 失败 第 460 行的命令没有成功：apt-get": "bash：E: 磁盘已满\n 失败 第 460 行的命令没有成功：apt-get",
		"bash：exit status 1": "bash：exit status 1",
	} {
		failure = errors.New(text)
		if err := services.Switch(t.Context()); err == nil || err.Error() != want {
			t.Fatal("失败说明不符", err)
		}
	}
	version, _ := services.Running(t.Context())
	if err := services.Swap(t.Context()); err == nil || version != "" {
		t.Fatal("没有检查函数时仍报告正在检测", err)
	}
	services.Detecting = func(_ context.Context, directory string) (string, bool) {
		return map[string]string{"/data": "8.0.10"}[directory], true
	}
	if version, alive := services.Running(t.Context()); version != "8.0.10" || !alive {
		t.Fatal("没有读取正在运行的版本")
	}
}
