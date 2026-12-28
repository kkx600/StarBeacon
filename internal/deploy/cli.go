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
  deploy init    --product 产品 --mode docker|systemd --address 地址[,地址] --release 发行包目录 --uid 账号 --gid 组 [--bundled | --links 文件] [--kit 文件 --token-file 文件]
  deploy connect                 为随附的依赖服务签发访问凭据、建立存储桶
  deploy kit     --output 文件     导出采集器接入文件
  deploy enroll  --token-file 文件 使用一次性令牌注册采集器
  deploy renew   --product 产品    更换即将到期的服务端证书`

// Main 执行部署命令。connect 只在平台的管理程序中提供。
func Main(ctx context.Context, arguments []string, output io.Writer, connect func(context.Context, Host) error) error {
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
	bundled := flags.Bool("bundled", false, "")
	web := flags.Int("web-port", 443, "")
	control := flags.Int("control-port", 29091, "")
	ingest := flags.Int("ingest-port", 29090, "")
	uid := flags.Int("uid", 0, "")
	gid := flags.Int("gid", 0, "")
	if err := flags.Parse(arguments[1:]); err != nil || flags.NArg() != 0 {
		return errors.New(usage)
	}
	h := Host{Root: *root}
	switch arguments[0] {
	case "init":
		p := Plan{SchemaVersion: 1, Product: *product, Mode: *mode, Bundled: *bundled, Names: strings.Split(*address, ","), WebPort: *web, Data: filepath.Clean(*data), Networks: *networks, UID: *uid, GID: *gid}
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
		var external map[string]string
		if *links != "" {
			raw, err := os.ReadFile(*links)
			if err != nil {
				return err
			}
			external = ParseLinks(string(raw))
		}
		return h.Platform(p, *release, external, systemMemory(), time.Now())
	case "connect":
		if connect == nil {
			return errors.New(usage)
		}
		return connect(ctx, h)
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
