package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

const (
	collectorState = "/var/lib/starbeacon-collector"
	collectorRoot  = "/opt/starbeacon/collector"
)

// Kit 是采集器接入平台需要的公开信息，由平台导出，不含任何秘密。注册令牌在平台页面另行创建。
type Kit struct {
	SchemaVersion int    `json:"schema_version"`
	PlatformURL   string `json:"platform_url"`
	ControlAddr   string `json:"control_addr"`
	IngestAddr    string `json:"ingest_addr"`
	// ControlCA 用于核对控制与接入服务，PlatformCA 用于核对平台页面，ProbeCA 是探针证书的根。
	ControlCA  string `json:"control_ca"`
	PlatformCA string `json:"platform_ca"`
	ProbeCA    string `json:"probe_ca"`
	// CommandKey 用于核对平台下发任务的签名。
	CommandKey string `json:"command_key"`
}

func (k Kit) validate() error {
	u, err := url.Parse(k.PlatformURL)
	if k.SchemaVersion != 1 || err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("接入文件无效")
	}
	for _, address := range []string{k.ControlAddr, k.IngestAddr} {
		if _, _, err := net.SplitHostPort(address); err != nil {
			return errors.New("接入文件中的地址无效")
		}
	}
	for _, content := range []string{k.ControlCA, k.PlatformCA, k.ProbeCA} {
		if _, err := parseCertificate(content); err != nil {
			return errors.New("接入文件中的证书无效")
		}
	}
	if !strings.Contains(k.CommandKey, "PUBLIC KEY") {
		return errors.New("接入文件缺少任务签名公钥")
	}
	return nil
}

// ExportKit 导出采集器接入文件。
func (h Host) ExportKit() (Kit, error) {
	p, err := h.Load(upgrade.ProductPlatform)
	if err != nil {
		return Kit{}, err
	}
	k := Kit{SchemaVersion: 1, PlatformURL: p.origin(), ControlAddr: p.endpoint(p.ControlPort), IngestAddr: p.endpoint(p.IngestPort)}
	for name, target := range map[string]*string{certificates + authorityName + ".crt": &k.ControlCA, certificates + "probe-ca.crt": &k.ProbeCA, certificates + "command.pub": &k.CommandKey} {
		if *target, err = h.read(name); err != nil {
			return k, err
		}
	}
	k.PlatformCA = k.ControlCA
	// 平台页面换成组织签发的证书时，采集器要用该证书的签发方核对。
	if custom, err := h.read(certificates + "platform-web-ca.crt"); err == nil {
		k.PlatformCA = custom
	}
	return k, k.validate()
}

// Collector 准备采集器的目录、证书和配置。注册在此之后由采集器账号完成。
func (h Host) Collector(p Plan, release string, kit Kit, credential string, now time.Time) error {
	if err := errors.Join(p.validate(), kit.validate()); err != nil {
		return err
	}
	if p.Product != upgrade.ProductCollector {
		return errors.New("这不是采集器的安装计划")
	}
	registration, err := probepki.ParseCredential(credential)
	if err != nil {
		return err
	}
	service, holder := owner{p.UID, p.GID}, owner{}
	if p.Mode == upgrade.ModeDocker {
		holder = service
	}
	if err := errors.Join(h.skeleton(p.Mode, collectorRoot, collectorState, service),
		h.directory(configDirectory+"/libexec", 0755, owner{}), h.directory(configDirectory+"/suricata", 0755, owner{}), h.directory(configDirectory+"/private", 0700, service)); err != nil {
		return err
	}
	ca, err := h.authority(now)
	if err != nil {
		return err
	}
	if _, err := h.certificates(ca, p); err != nil {
		return err
	}
	wrapper, err := os.ReadFile(filepath.Join(release, "config/bwrap"))
	if err != nil {
		return err
	}
	for name, content := range map[string]string{certificates + "control-ca.crt": kit.ControlCA, certificates + "probe-ca.crt": kit.ProbeCA, certificates + "platform-web-ca.crt": kit.PlatformCA, configDirectory + "/command.pub": kit.CommandKey, configDirectory + "/platform-url": kit.PlatformURL + "\n"} {
		if err := h.write(name, content, 0644, owner{}); err != nil {
			return err
		}
	}
	if err := h.write(configDirectory+"/libexec/bwrap", string(wrapper), 0755, owner{}); err != nil {
		return err
	}
	if _, err := h.secret("local-password", holder, token); err != nil {
		return err
	}
	if err := h.write(credentials+"registration-id", registration.Identity.RegistrationID+"\n", 0400, holder); err != nil {
		return err
	}
	template, err := os.ReadFile(filepath.Join(release, "config/collector.env"))
	if err != nil {
		return err
	}
	if err := h.configure(configDirectory+"/collector.env", string(template), []setting{
		{"SB_ALLOWED_ORIGIN", p.origin()}, {"SB_TENANT_ID", registration.Identity.TenantID}, {"SB_SENSOR_ID", registration.Identity.SensorID},
		{"SB_PLATFORM_ADDR", kit.ControlAddr}, {"SB_INGEST_ADDR", kit.IngestAddr},
		{"SB_UPGRADE_INBOX", collectorState + "/upgrade"}, {"SB_UPGRADE_REPORT", collectorRoot + "/status"}, {"SB_UPGRADE_PUBLIC_KEY", publicKeyFile},
	}, 0640, owner{}); err != nil {
		return err
	}
	if err := h.site(p, release); err != nil {
		return err
	}
	if p.Mode == upgrade.ModeDocker {
		if err := h.configure(fmt.Sprintf(composeEnv, p.Product), "", []setting{{"SB_UID", strconv.Itoa(p.UID)}, {"SB_GID", strconv.Itoa(p.GID)}, {"SB_DATA", p.Data}}, 0600, owner{}); err != nil {
			return err
		}
	}
	return errors.Join(h.upgradeConfig(p), h.save(p))
}

// ParseKit 读取平台导出的接入文件。
func ParseKit(raw []byte) (Kit, error) {
	var k Kit
	if len(raw) > 256<<10 || json.Unmarshal(raw, &k) != nil {
		return k, errors.New("接入文件无效")
	}
	return k, k.validate()
}

// Renew 更换即将到期或地址已经变化的服务端证书，返回换过的证书名称。
func (h Host) Renew(product string, now time.Time) ([]string, error) {
	p, err := h.Load(product)
	if err != nil {
		return nil, err
	}
	ca, err := h.authority(now)
	if err != nil {
		return nil, err
	}
	if ca.certificate.NotAfter.Sub(now) < 2*serverLifetime {
		return nil, errors.New("部署 CA 即将到期，请按部署手册更换后重新接入采集器")
	}
	return h.certificates(ca, p)
}
