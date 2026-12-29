// Package deploy 生成单机部署需要的证书、凭据和配置。
//
// Docker 与裸机使用同一套目录和配置，部署脚本负责安装系统软件、创建账号和启动服务。重复执行只补齐缺少的内容：
// 已有的密钥、凭据和由现场换上的证书不会被覆盖，配置文件中现场自行增加的项目会保留。
package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kkx600/StarBeacon/internal/upgrade"
)

// Plan 记录安装时的选择，之后更新证书、导出接入信息和重新配置都以它为准。
type Plan struct {
	SchemaVersion int    `json:"schema_version"`
	Product       string `json:"product"`
	Mode          string `json:"mode"`
	// Bundled 表示有依赖由随附的容器在本机提供。Hosted 列出其中的服务，为空时表示全部。
	Bundled bool     `json:"bundled,omitempty"`
	Hosted  []string `json:"hosted,omitempty"`
	// Names 是访问地址，第一个用于页面和探针连接，其余只写入证书。
	Names       []string `json:"names"`
	WebPort     int      `json:"web_port"`
	ControlPort int      `json:"control_port,omitempty"`
	IngestPort  int      `json:"ingest_port,omitempty"`
	// Data 是依赖服务的数据目录，或采集器的数据目录。
	Data string `json:"data"`
	// Networks 是平台可以主动访问的内网网段，用于内网模型、通知和情报服务。
	Networks string `json:"networks,omitempty"`
	// UID 与 GID 是运行服务的账号。
	UID int `json:"uid"`
	GID int `json:"gid"`
}

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func (p Plan) validate() error {
	if p.SchemaVersion != 1 || p.Product != upgrade.ProductPlatform && p.Product != upgrade.ProductCollector || p.Mode != upgrade.ModeDocker && p.Mode != upgrade.ModeSystemd {
		return errors.New("产品或部署方式无效")
	}
	if len(p.Names) == 0 || len(p.Names) > 16 {
		return errors.New("请填写 1–16 个访问地址")
	}
	for _, name := range p.Names {
		if _, err := netip.ParseAddr(name); err != nil && (len(name) > 253 || !hostPattern.MatchString(name)) {
			return fmt.Errorf("访问地址 %q 不是有效的 IP 或域名", name)
		}
	}
	ports := []int{p.WebPort}
	if p.Product == upgrade.ProductPlatform {
		ports = append(ports, p.ControlPort, p.IngestPort)
	}
	for i, port := range ports {
		if port < 1 || port > 65535 || slices.Contains(ports[:i], port) {
			return errors.New("端口必须在 1–65535 之间且互不相同")
		}
	}
	if !filepath.IsAbs(p.Data) || filepath.Clean(p.Data) != p.Data || p.Data == "/" {
		return errors.New("数据目录必须是绝对路径")
	}
	if p.UID < 1 || p.GID < 1 {
		return errors.New("服务不能使用 root 账号运行")
	}
	for _, network := range strings.Split(p.Networks, ",") {
		if _, err := netip.ParsePrefix(network); p.Networks != "" && err != nil {
			return fmt.Errorf("内网网段 %q 无效", network)
		}
	}
	return nil
}

// origin 是浏览器访问的来源，使用默认端口时不带端口号。
func (p Plan) origin() string {
	host := p.Names[0]
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p.WebPort == 443 {
		return "https://" + host
	}
	return "https://" + host + ":" + strconv.Itoa(p.WebPort)
}

func (p Plan) endpoint(port int) string { return net.JoinHostPort(p.Names[0], strconv.Itoa(port)) }

// Host 写入部署文件。Root 在测试中指向临时目录，实际部署时为 "/"。
type Host struct {
	Root string
	// Own 设置文件属主，为空时使用系统调用。
	Own func(name string, uid, gid int) error
	// Cores 是处理器数量，为 0 时读取本机。
	Cores int
}

const (
	configDirectory = "/etc/starbeacon"
	rootUser        = 0
)

func (h Host) path(name string) string { return filepath.Join(h.Root, name) }

func (h Host) own(name string, uid, gid int) error {
	if h.Own != nil {
		return h.Own(name, uid, gid)
	}
	return os.Lchown(name, uid, gid)
}

type owner struct{ uid, gid int }

func (h Host) directory(name string, mode os.FileMode, who owner) error {
	name = h.path(name)
	if err := os.MkdirAll(name, mode); err != nil {
		return err
	}
	return errors.Join(os.Chmod(name, mode), h.own(name, who.uid, who.gid))
}

// write 先写临时文件再改名，服务不会读到写了一半的配置。
func (h Host) write(name, content string, mode os.FileMode, who owner) error {
	name = h.path(name)
	file, err := os.CreateTemp(filepath.Dir(name), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(content)
	if err = errors.Join(err, file.Chmod(mode), file.Sync(), file.Close(), h.own(file.Name(), who.uid, who.gid)); err != nil {
		return err
	}
	return os.Rename(file.Name(), name)
}

func (h Host) read(name string) (string, error) {
	raw, err := os.ReadFile(h.path(name))
	return string(raw), err
}

func (h Host) exists(name string) bool {
	_, err := os.Lstat(h.path(name))
	return err == nil
}

func planFile(product string) string { return configDirectory + "/" + product + "-deploy.json" }

func (h Host) save(p Plan) error {
	raw, err := json.MarshalIndent(p, "", " ")
	if err != nil {
		return err
	}
	return h.write(planFile(p.Product), string(raw)+"\n", 0600, owner{})
}

// Load 读取安装时保存的选择。
func (h Host) Load(product string) (Plan, error) {
	var p Plan
	raw, err := os.ReadFile(h.path(planFile(product)))
	if errors.Is(err, os.ErrNotExist) {
		return p, errors.New("本机还没有安装")
	}
	if err != nil {
		return p, err
	}
	if json.Unmarshal(raw, &p) != nil {
		return p, errors.New("安装记录已损坏")
	}
	return p, p.validate()
}

type setting struct{ key, value string }

// mergeSettings 更新 KEY=VALUE 文件中由部署程序管理的项目，其余内容和注释保持原样。值为空表示删除。
func mergeSettings(content string, settings []setting) string {
	pending := map[string]string{}
	for _, item := range settings {
		pending[item.key] = item.value
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		key, _, found := strings.Cut(line, "=")
		value, managed := pending[key]
		if !found || !managed {
			lines = append(lines, line)
			continue
		}
		delete(pending, key)
		if value != "" {
			lines = append(lines, key+"="+value)
		}
	}
	for _, item := range settings {
		if value := pending[item.key]; value != "" {
			lines = append(lines, item.key+"="+value)
			delete(pending, item.key)
		}
	}
	return strings.TrimLeft(strings.Join(lines, "\n"), "\n") + "\n"
}

// configure 以现场已有的文件为基础更新，没有时使用发行包中的模板。
func (h Host) configure(name, template string, settings []setting, mode os.FileMode, who owner) error {
	content, err := h.read(name)
	if errors.Is(err, os.ErrNotExist) {
		content, err = template, nil
	}
	if err != nil {
		return err
	}
	return h.write(name, mergeSettings(content, settings), mode, who)
}
