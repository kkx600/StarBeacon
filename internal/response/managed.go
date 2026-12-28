package response

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const (
	ManagedSchema = "response.managed.v1"
	// MaxManagedDevices 与采集器可登记的设备总数相同。
	MaxManagedDevices = 8
	// MaxExecutors 是一台设备最多指定的执行采集器数，第一台为首选。
	MaxExecutors = 4
	// TokenSecret 是设备访问令牌或模板登录凭据的名称，脚本插件可以另有自己的凭据。
	TokenSecret = "token"
)

// ManagedDevice 是平台集中保存、同步给执行采集器的设备配置，不含凭据。
type ManagedDevice struct {
	ID            string `json:"id"`
	DeviceID      string `json:"device_id"`
	DeviceVersion string `json:"device_version"`
	Origin        string `json:"origin"`
	// CA 是核对设备证书的 PEM 内容。
	CA               string   `json:"ca"`
	AllowedTargets   []string `json:"allowed_targets"`
	ProtectedTargets []string `json:"protected_targets"`
	MaxTTLSeconds    int      `json:"max_ttl_seconds"`
	// Plugin 为空时使用平台的固定 HTTP 协议。
	Plugin *ManagedPlugin `json:"plugin,omitempty"`
}

// ManagedPlugin 把设备绑定到联动插件。Script 与 Isolation 的格式和采集器本机绑定文件相同，其中的凭据只写名称。
type ManagedPlugin struct {
	ID          string          `json:"id"`
	TestAddress string          `json:"test_address,omitempty"`
	TestHost    string          `json:"test_host,omitempty"`
	Script      json.RawMessage `json:"script,omitempty"`
	Isolation   *HostPolicy     `json:"isolation,omitempty"`
}

// ManagedEntry 是同步给采集器的一台设备。Secrets 只在加密管理通道中传送，采集器保存为私有文件。
type ManagedEntry struct {
	Device   ManagedDevice     `json:"device"`
	Revision int64             `json:"revision"`
	Secrets  map[string]string `json:"secrets"`
}

type ManagedBundle struct {
	SchemaVersion string         `json:"schema_version"`
	Devices       []ManagedEntry `json:"devices"`
}

// ManagedStatus 是采集器已经应用的设备修订。没有返回表示采集器的版本不支持集中配置。
type ManagedStatus struct {
	Revisions map[string]int64 `json:"revisions"`
}

// SHA256 不含凭据和本机路径，各采集器得到相同的值，换台执行后原策略继续有效。
func (d ManagedDevice) SHA256() string { return digest(d) }

// Normalize 整理列表的空值和顺序，相同内容得到相同摘要。
func (d ManagedDevice) Normalize() ManagedDevice {
	for _, list := range []*[]string{&d.AllowedTargets, &d.ProtectedTargets} {
		*list = append([]string{}, *list...)
		slices.Sort(*list)
	}
	d.CA = strings.TrimSpace(d.CA) + "\n"
	return d
}

// Configuration 转换为本机连接器配置，路径由采集器决定。
func (d ManagedDevice) Configuration(caFile, tokenFile string) Configuration {
	return Configuration{ID: d.ID, DeviceID: d.DeviceID, DeviceVersion: d.DeviceVersion, Origin: d.Origin, CAFile: caFile, TokenFile: tokenFile,
		AllowedTargets: d.AllowedTargets, ProtectedTargets: d.ProtectedTargets, MaxTTLSeconds: d.MaxTTLSeconds}
}

// Validate 返回空字符串表示有效，否则说明需要修改的内容。
func (d ManagedDevice) Validate() string {
	if !contract.ValidID(d.ID) || !contract.ValidID(d.DeviceID) {
		return "连接器编号和设备编号只能使用小写字母、数字、下划线和连字符"
	}
	if !validText(d.DeviceVersion, 64) {
		return "请填写设备接口版本"
	}
	if u, err := url.Parse(d.Origin); err != nil || u.Scheme != "https" || u.Host == "" {
		return "管理地址必须是 HTTPS"
	} else if _, err := netip.ParseAddr(u.Hostname()); err != nil {
		return "管理地址必须使用固定 IP，不能使用域名"
	}
	if d.MaxTTLSeconds < 30 || d.MaxTTLSeconds > MaxTTLSeconds {
		return "最长期限须为 30 到 3600 秒"
	}
	if len(d.AllowedTargets) == 0 {
		return "请至少填写一个可以处置的网段"
	}
	if d.Configuration("/ca.pem", "/token").Validate() != nil {
		return "管理地址或网段格式不正确。网段须为规范写法，例如 10.20.0.0/16"
	}
	if !validAuthorities(d.CA) {
		return "请提供核对设备证书的 CA（PEM 格式）"
	}
	if p := d.Plugin; p != nil && (!contract.ValidID(p.ID) || len(p.Script) > 64<<10 || len(p.Script) > 0 && !json.Valid(p.Script)) {
		return "插件编号或脚本绑定配置不正确"
	}
	return ""
}

func validAuthorities(text string) bool {
	rest, count := []byte(text), 0
	if len(rest) > 64<<10 {
		return false
	}
	for len(strings.TrimSpace(string(rest))) > 0 {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil || block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		count++
	}
	return count > 0 && count <= 16
}

// ValidSecrets 核对凭据名称和长度。固定协议与模板必须提供访问凭据。
func (d ManagedDevice) ValidSecrets(secrets map[string]string) bool {
	if len(secrets) > 16 || (d.Plugin == nil || len(d.Plugin.Script) == 0) && secrets[TokenSecret] == "" {
		return false
	}
	for name, value := range secrets {
		if !contract.ValidID(name) || value == "" || len(value) > 4096 || strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

func (b ManagedBundle) Validate() error {
	if b.SchemaVersion != ManagedSchema || len(b.Devices) > MaxManagedDevices {
		return ErrInput
	}
	seen := map[string]bool{}
	for _, entry := range b.Devices {
		d := entry.Device
		if d.Validate() != "" || entry.Revision < 1 || !d.ValidSecrets(entry.Secrets) || seen["c/"+d.ID] || seen["d/"+d.DeviceID] || d.Plugin != nil && seen["p/"+d.Plugin.ID] {
			return ErrInput
		}
		seen["c/"+d.ID], seen["d/"+d.DeviceID] = true, true
		if d.Plugin != nil {
			seen["p/"+d.Plugin.ID] = true
		}
	}
	return nil
}

// NewManagedClient 使用集中配置的摘要作为绑定，与本机路径无关。
func NewManagedClient(d ManagedDevice, caFile, tokenFile string) (*Client, error) {
	client, err := NewClient(d.Configuration(caFile, tokenFile))
	if err == nil {
		client.binding = d.SHA256()
	}
	return client, err
}
