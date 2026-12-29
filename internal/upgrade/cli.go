package upgrade

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// recoverWait 用于断电之后的恢复，此时数据库和检索服务也在启动。
const recoverWait = 10 * time.Minute

// Command 是命令行入口的名称，平台在 starbeaconctl 中，采集器在 starbeacon-agent 中，用法相同。
const Command = "upgrade"

const usage = `用法：
  upgrade status   --config 文件                    查看当前版本和升级记录
  upgrade health   --config 文件                    查看版本和各服务是否正常
  upgrade backup   --config 文件                    备份业务数据库
  upgrade inspect  --package 文件 [--key 公钥]        查看升级包内容
  upgrade apply    --config 文件 --package 文件       安装或升级，失败时自动还原
  upgrade rollback --config 文件                    回到上一个版本
  upgrade engine   --config 文件                    升级检测引擎，失败时自动还原（仅采集器）
  upgrade engine-rollback --config 文件             回到上一个检测引擎版本（仅采集器）
  upgrade recover  --config 文件                    恢复被中断的升级
  upgrade serve    --config 文件                    处理页面提交的升级请求
  upgrade keys     --dir 目录                       生成发布密钥
  upgrade seal     --dir 目录 --product 产品 --version 版本 --commit 提交 --built 秒 [--schema 编号] [--key 私钥] --output 文件
  upgrade delta    --from 旧全量包 --to 新全量包 [--key 私钥] --output 文件`

// Collector 是采集器程序提供的检查，平台传空值。
type Collector struct {
	// Inspect 在采集器停止后核对本地数据。
	Inspect func(context.Context, string) error
	// Detecting 返回检测引擎正在运行的版本，以及引擎进程是否存在。
	Detecting func(context.Context, string) (version string, alive bool)
}

// Main 执行升级命令。
func Main(ctx context.Context, arguments []string, output io.Writer, collector Collector) error {
	if len(arguments) == 0 {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(Command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("config", "", "")
	archivePath := flags.String("package", "", "")
	keyPath := flags.String("key", "", "")
	directory := flags.String("dir", "", "")
	product := flags.String("product", "", "")
	version := flags.String("version", "", "")
	commit := flags.String("commit", "", "")
	arch := flags.String("arch", runtime.GOARCH, "")
	built := flags.Int64("built", 0, "")
	schema := flags.Int("schema", 0, "")
	from := flags.String("from", "", "")
	to := flags.String("to", "", "")
	target := flags.String("output", "", "")
	skipBackup := flags.Bool("skip-backup", false, "")
	unsigned := flags.Bool("allow-unsigned", false, "")
	older := flags.Bool("allow-older", false, "")
	if err := flags.Parse(arguments[1:]); err != nil || flags.NArg() != 0 {
		return errors.New(usage)
	}
	private := func() (ed25519.PrivateKey, error) {
		if *keyPath == "" {
			return nil, nil
		}
		return LoadPrivateKey(*keyPath)
	}
	switch arguments[0] {
	case "keys":
		public, err := GenerateKeys(*directory)
		if err == nil {
			_, err = fmt.Fprintf(output, "公钥标识 %s\n", KeyID(public))
		}
		return err
	case "inspect":
		var key ed25519.PublicKey
		if *keyPath != "" {
			var err error
			if key, err = LoadPublicKey(*keyPath); err != nil {
				return err
			}
		}
		p, err := Open(*archivePath, key)
		if err != nil {
			return err
		}
		defer p.Close()
		return print(output, p.Summary())
	case "seal":
		key, err := private()
		if err != nil {
			return err
		}
		m, err := Seal(*directory, Manifest{Product: *product, Version: *version, Commit: *commit, Arch: *arch, BuiltAt: time.Unix(*built, 0).UTC(), DatabaseSchema: *schema}, key)
		if err != nil {
			return err
		}
		if err := Archive(*directory, *target); err != nil {
			return err
		}
		return print(output, map[string]any{"version": m.Version, "tree": m.Tree, "files": len(m.Files), "signed": key != nil})
	case "delta":
		key, err := private()
		if err != nil {
			return err
		}
		m, err := BuildUpdate(ctx, *from, *to, *target, key)
		if err != nil {
			return err
		}
		return print(output, map[string]any{"from": m.Base.Version, "to": m.Version, "changes": len(m.Changes), "signed": key != nil})
	}
	c, err := LoadConfig(*config)
	if err != nil {
		return err
	}
	services := &Services{Config: c, Inspect: collector.Inspect, Detecting: collector.Detecting}
	m := &Manager{Product: c.Product, Mode: c.Mode, Root: c.Root, Runtime: services, Report: func(s State) { _ = Publish(c.Report, s) }}
	if c.Product == ProductCollector && collector.Detecting != nil {
		m.Engine = services
	}
	key, keyErr := LoadPublicKey(c.PublicKey)
	if keyErr == nil {
		m.KeyID = KeyID(key)
	}
	if arguments[0] == "status" {
		s, err := m.State()
		return errors.Join(err, print(output, s))
	}
	if arguments[0] == "health" {
		s, err := m.State()
		if err != nil {
			return err
		}
		return health(ctx, output, c, s)
	}
	if os.Geteuid() != 0 {
		return errors.New("请使用 root 运行")
	}
	release, err := m.Lock()
	if err != nil {
		return err
	}
	defer release()
	options := Options{ID: fmt.Sprintf("local_%d", time.Now().UnixNano()), Actor: actor(), SkipBackup: *skipBackup, AllowOlder: *older}
	var s State
	switch arguments[0] {
	case "recover":
		services.Wait = recoverWait
		s, err = m.Recover(ctx)
	case "serve":
		// 主机重启后先处理被中断的升级，再看有没有新的请求。
		services.Wait = recoverWait
		if _, err = m.Recover(ctx); err == nil {
			services.Wait = 0
			err = m.Serve(ctx, c)
		}
		if state, stateErr := m.State(); stateErr == nil {
			err = errors.Join(err, Publish(c.Report, state))
		}
		return err
	case "backup":
		if s, err = m.State(); err != nil || s.Current == nil {
			return errors.Join(err, errors.New("本机还没有安装"))
		}
		var name string
		if name, err = services.Backup(ctx, m.Current(s), "manual-"+m.now().Format("20060102-150405")); err != nil {
			return err
		}
		if name == "" {
			return errors.New("没有可以备份的数据库")
		}
		_, err = fmt.Fprintln(output, name)
		return err
	case "rollback":
		s, err = m.Rollback(ctx, options)
	case ActionEngine:
		s, err = m.UpgradeEngine(ctx, options)
	case ActionEngineRollback:
		s, err = m.RollbackEngine(ctx, options)
	case "apply":
		if keyErr != nil && !*unsigned {
			return fmt.Errorf("读取发布公钥：%w", keyErr)
		}
		if *unsigned {
			key = nil
		}
		var p *Package
		if p, err = Open(*archivePath, key); err != nil {
			return err
		}
		defer p.Close()
		// 首次启动要建立消息流和索引，比升级后的启动慢。
		if state, stateErr := m.State(); stateErr == nil && state.Current == nil {
			services.Wait = 6 * time.Minute
		}
		s, err = m.Apply(ctx, p, options)
	default:
		return errors.New(usage)
	}
	if err != nil {
		if s.Operation != nil && s.Operation.Phase == PhaseRestored {
			return fmt.Errorf("%w。已还原到 %s", err, cmp.Or(s.Operation.EngineFrom, s.Operation.From.Version))
		}
		return err
	}
	return print(output, s)
}

// health 以文字列出版本和各服务的状态，供部署脚本显示。有服务异常时返回错误。
func health(ctx context.Context, output io.Writer, c Config, s State) error {
	if s.Current == nil {
		return errors.New("本机还没有安装")
	}
	fmt.Fprintf(output, "当前版本  %s（%s）\n", s.Current.Version, s.Current.Commit[:12])
	if s.Previous != nil {
		fmt.Fprintf(output, "上一版本  %s，可以回退\n", s.Previous.Version)
	}
	if o := s.Operation; o != nil {
		result := map[string]string{PhaseDone: "成功", PhaseRestored: "失败，已还原", PhaseFailed: "失败，服务没有变化", PhaseStuck: "失败，需要人工处理", PhaseRestoring: "正在还原"}[o.Phase]
		fmt.Fprintf(output, "最近操作  %s %s %s\n", o.Started.Local().Format("2006-01-02 15:04"), map[string]string{KindInstall: "安装", KindUpgrade: "升级", KindRollback: "回退", KindEngine: "升级检测引擎", KindEngineRollback: "回退检测引擎"}[o.Kind], cmp.Or(result, "进行中"))
		if o.Message != "" {
			fmt.Fprintf(output, "          %s\n", o.Message)
		}
	}
	var failed error
	for _, ready := range c.Ready {
		state := "正常"
		if err := probe(ctx, ready, *s.Current); err != nil {
			state, failed = "异常："+err.Error(), errors.New("有服务没有正常运行")
		}
		fmt.Fprintf(output, "%-24s%s\n", cmp.Or(ready.ServerName, ready.URL), state)
	}
	return failed
}

func print(output io.Writer, value any) error {
	encoder := json.NewEncoder(output)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func actor() string {
	for _, name := range []string{"SUDO_USER", "USER"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" && len(value) <= 64 {
			return "本机 " + value
		}
	}
	return "本机管理员"
}

// GenerateKeys 生成发布密钥。私钥只留在构建环境，公钥随发行包安装到主机。
func GenerateKeys(directory string) (ed25519.PublicKey, error) {
	if directory == "" {
		return nil, errors.New("请指定保存密钥的目录")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	return writeKeys(filepath.Join(directory, "release.key"), filepath.Join(directory, "release.pub"))
}
