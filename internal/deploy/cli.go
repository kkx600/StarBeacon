package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

// Command 是命令行入口的名称，由部署脚本调用。
const Command = "deploy"

const usage = `用法：
  deploy init    --product 产品 --mode docker|systemd --address 地址[,地址] --release 发行包目录 --uid 账号 --gid 组 [--links 文件] [--kit 文件 --token-file 文件]
  deploy check   --links 文件 --service 服务  核对一项自有服务能否使用
  deploy connect [--links 文件]   初始化依赖服务：数据库、检索凭据和存储桶
  deploy containers [--links 文件] 列出需要在本机运行的依赖容器
  deploy kit     --output 文件     导出采集器接入文件
  deploy enroll  --token-file 文件 使用一次性令牌注册采集器
  deploy renew   --product 产品    更换即将到期的服务端证书`

// Services 连接依赖服务，只在平台的管理程序中提供。
type Services struct {
	Check   func(ctx context.Context, service string, own map[string]string) (string, error)
	Connect func(ctx context.Context, h Host, own map[string]string) error
}

// Main 执行部署命令。
func Main(ctx context.Context, arguments []string, output io.Writer, services Services) error {
	if len(arguments) == 0 {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(Command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "/", "")
	product := flags.String("product", "", "")
	mode := flags.String("mode", "", "")
	address := flags.String("address", "", "")
	release := flags.String("release", "", "")
	data := flags.String("data", "", "")
	networks := flags.String("networks", "", "")
	links := flags.String("links", "", "")
	kitFile := flags.String("kit", "", "")
	tokenFile := flags.String("token-file", "", "")
	target := flags.String("output", "", "")
	service := flags.String("service", "", "")
	web := flags.Int("web-port", 443, "")
	control := flags.Int("control-port", 29091, "")
	ingest := flags.Int("ingest-port", 29090, "")
	uid := flags.Int("uid", 0, "")
	gid := flags.Int("gid", 0, "")
	if err := flags.Parse(arguments[1:]); err != nil || flags.NArg() != 0 {
		return errors.New(usage)
	}
	h := Host{Root: *root}
	var own map[string]string
	if *links != "" {
		raw, err := os.ReadFile(*links)
		if err != nil {
			return err
		}
		own = ParseLinks(string(raw))
	}
	switch arguments[0] {
	case "init":
		p := Plan{SchemaVersion: 1, Product: *product, Mode: *mode, Names: strings.Split(*address, ","), WebPort: *web, Data: filepath.Clean(*data), Networks: *networks, UID: *uid, GID: *gid}
		if p.Product == upgrade.ProductCollector {
			raw, err := os.ReadFile(*kitFile)
			if err != nil {
				return err
			}
			kit, err := ParseKit(raw)
			if err != nil {
				return err
			}
			token, err := probepki.ReadTokenFile(*tokenFile)
			if err != nil {
				return err
			}
			return h.Collector(p, *release, kit, token, time.Now())
		}
		p.ControlPort, p.IngestPort = *control, *ingest
		return h.Platform(p, *release, own, systemMemory(), time.Now())
	case "check":
		if services.Check == nil {
			return errors.New(usage)
		}
		result, err := services.Check(ctx, *service, own)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, result)
		return err
	case "connect":
		if services.Connect == nil {
			return errors.New(usage)
		}
		return services.Connect(ctx, h, own)
	case "containers":
		p := Plan{Hosted: hosted(own)}
		p.Bundled = len(p.Hosted) > 0
		if *links == "" {
			// 安装前没有记录，此时全部使用随附的服务。
			if saved, err := h.Load(upgrade.ProductPlatform); err == nil {
				p = saved
			}
		}
		_, err := fmt.Fprintln(output, strings.Join(p.Containers(), " "))
		return err
	case "kit":
		kit, err := h.ExportKit()
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(kit, "", " ")
		if err != nil {
			return err
		}
		return os.WriteFile(*target, append(raw, '\n'), 0644)
	case "enroll":
		return h.Enroll(ctx, *tokenFile)
	case "renew":
		replaced, err := h.Renew(*product, time.Now())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, strings.Join(replaced, " "))
		return err
	}
	return errors.New(usage)
}

// systemMemory 返回主机内存，读取不到时按 8 GB 计算。
func systemMemory() int64 {
	raw, _ := os.ReadFile("/proc/meminfo")
	for _, line := range strings.Split(string(raw), "\n") {
		var kilobytes int64
		if _, err := fmt.Sscanf(line, "MemTotal: %d kB", &kilobytes); err == nil {
			return kilobytes << 10
		}
	}
	return 8 << 30
}

// Enroll 用一次性令牌换取探针证书。必须以采集器账号运行，私钥只由该账号持有。
func (h Host) Enroll(ctx context.Context, tokenFile string) error {
	token, err := probepki.ReadTokenFile(tokenFile)
	if err != nil {
		return err
	}
	credential, err := probepki.ParseCredential(token)
	if err != nil {
		return err
	}
	// 安装记录只有管理员可读，这里从接入时写好的公开配置取平台地址。
	content, err := h.read(configDirectory + "/platform-url")
	if err != nil {
		return err
	}
	identity, err := probepki.OpenLocal(h.path(collectorState+"/identity"), h.path(certificates+"probe-ca.crt"), credential.Identity)
	if err != nil {
		return err
	}
	defer identity.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return identity.Enroll(ctx, strings.TrimSpace(content), h.path(certificates+"platform-web-ca.crt"), token)
}
