package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/response"
)

func managedFixture(t *testing.T) (*ResponseService, response.ManagedEntry, string) {
	t.Helper()
	s, path, _, _ := responseServiceFixture(t)
	local := s.clients["connector_fixture"].Config
	ca, err := os.ReadFile(local.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	// 去掉本机文件中的同一台设备，由平台集中配置。
	empty, err := NewResponseService(s.WAL, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(empty.Close)
	directory := filepath.Join(filepath.Dir(path), "managed")
	if err := empty.EnableManaged(directory); err != nil {
		t.Fatal(err)
	}
	device := response.ManagedDevice{ID: local.ID, DeviceID: local.DeviceID, DeviceVersion: local.DeviceVersion, Origin: local.Origin, CA: string(ca), AllowedTargets: local.AllowedTargets, ProtectedTargets: local.ProtectedTargets, MaxTTLSeconds: local.MaxTTLSeconds}.Normalize()
	return empty, response.ManagedEntry{Device: device, Revision: 1, Secrets: map[string]string{"token": "controlled-response-fixture"}}, directory
}

func bundle(entries ...response.ManagedEntry) response.ManagedBundle {
	return response.ManagedBundle{SchemaVersion: response.ManagedSchema, Devices: entries}
}

func TestManagedDevicesApplyRotateRestoreAndRemove(t *testing.T) {
	ctx := context.Background()
	s, entry, directory := managedFixture(t)
	if status := s.ManagedStatus(); len(status.Revisions) != 0 {
		t.Fatal("没有同步时报告了设备", status)
	}
	if err := s.ApplyManaged(bundle(entry)); err != nil {
		t.Fatal(err)
	}
	s.check(ctx, entry.Device.ID)
	if h := s.Health(); len(h) != 1 || h[0].Status != "ready" || h[0].ConfigSHA256 != entry.Device.SHA256() || s.ManagedStatus().Revisions[entry.Device.ID] != 1 {
		t.Fatal("设备没有生效", h)
	}
	for _, name := range []string{"bundle.json", entry.Device.ID + "/ca.pem", entry.Device.ID + "/secret-token"} {
		if info, err := os.Stat(filepath.Join(directory, name)); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("配置或凭据的权限不符", name, err)
		}
	}
	// 更换凭据不重建连接，下一次请求使用新内容。
	client := s.clients[entry.Device.ID]
	rotated := entry
	rotated.Revision, rotated.Secrets = 2, map[string]string{"token": "rejected-response-fixture"}
	if err := s.ApplyManaged(bundle(rotated)); err != nil || s.clients[entry.Device.ID] != client {
		t.Fatal("更换凭据时重建了设备连接", err)
	}
	if s.check(ctx, entry.Device.ID); s.Health()[0].Status != "unavailable" {
		t.Fatal("没有使用新的凭据")
	}
	// 重启后恢复上次同步的内容。
	restored, err := NewResponseService(s.WAL, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.EnableManaged(directory); err != nil || restored.ManagedStatus().Revisions[entry.Device.ID] != 2 {
		t.Fatal("重启后没有恢复设备", err)
	}
	if err := s.ApplyManaged(bundle()); err != nil || len(s.Health()) != 0 || len(s.clients) != 0 {
		t.Fatal("没有移除设备", err)
	}
	if _, err := os.Stat(filepath.Join(directory, entry.Device.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("移除设备后仍保留凭据", err)
	}
}

func TestManagedDevicesRejectConflictsAndKeepPreviousSet(t *testing.T) {
	s, entry, directory := managedFixture(t)
	if err := s.ApplyManaged(bundle(entry)); err != nil {
		t.Fatal(err)
	}
	broken := func(change func(*response.ManagedEntry)) response.ManagedBundle {
		e := entry
		change(&e)
		return bundle(e)
	}
	for name, b := range map[string]response.ManagedBundle{
		"格式版本": {SchemaVersion: "other"}, "设备重复": bundle(entry, entry), "缺少凭据": broken(func(e *response.ManagedEntry) { e.Secrets = nil }),
		"修订无效": broken(func(e *response.ManagedEntry) { e.Revision = 0 }), "地址无效": broken(func(e *response.ManagedEntry) { e.Device.Origin = "http://192.0.2.1" }),
		"二进制凭据损坏": broken(func(e *response.ManagedEntry) { e.Secrets = map[string]string{"token": "base64:%%%"} }),
		"没有插件服务":  broken(func(e *response.ManagedEntry) { e.Device.Plugin = &response.ManagedPlugin{ID: "plugin_a"} }),
	} {
		if err := s.ApplyManaged(b); err == nil {
			t.Error("接受了无效的设备配置", name)
		}
	}
	if s.ManagedStatus().Revisions[entry.Device.ID] != 1 || len(s.Health()) != 1 {
		t.Fatal("被拒绝的配置影响了原有设备")
	}
	local, _, _, _ := responseServiceFixture(t)
	if err := local.EnableManaged(filepath.Join(directory, "other")); err != nil {
		t.Fatal(err)
	}
	if err := local.ApplyManaged(bundle(entry)); !errors.Is(err, errManagedConflict) {
		t.Fatal("覆盖了本机文件中的设备", err)
	}
	if check := local.CheckConfiguration(); check.RunningCount != 1 {
		t.Fatal("本机配置核对计入了平台设备", check)
	}
	if err := os.WriteFile(filepath.Join(directory, "bundle.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	damaged, err := NewResponseService(s.WAL, "")
	if err != nil {
		t.Fatal(err)
	}
	defer damaged.Close()
	if damaged.EnableManaged(directory) == nil {
		t.Fatal("损坏的配置被当作没有设备")
	}
}

func TestManagedScriptProfileUsesOnlyPlatformSecrets(t *testing.T) {
	_, entry, _ := managedFixture(t)
	d := entry.Device
	script := `{"routes":[],"secrets":{"api_key":{"file":""},"signing":{"file":"","hmac":true}}}`
	d.Plugin = &response.ManagedPlugin{ID: "plugin_script", Script: json.RawMessage(script)}
	files := map[string]string{"api_key": "/state/api", "signing": "/state/signing"}
	p, err := managedProfile(d, "/state/ca.pem", files)
	if err != nil || p.Script.Secrets["api_key"].File != "/state/api" || !p.Script.Secrets["signing"].HMAC || p.binding().BindingSHA256 != d.SHA256() {
		t.Fatal("脚本配置没有使用平台凭据", p, err)
	}
	for name, bad := range map[string]string{
		"指定本机文件":  strings.Replace(script, `"file":""`, `"file":"/etc/shadow"`, 1),
		"凭据没有填写":  strings.Replace(script, `"api_key"`, `"missing"`, 1),
		"不是脚本配置":  `"text"`,
		"空的脚本配置":  `null`,
		"路径不是文件名": strings.Replace(script, `"file":""`, `"file":"../ca.pem"`, 1),
	} {
		d.Plugin = &response.ManagedPlugin{ID: "plugin_script", Script: json.RawMessage(bad)}
		if _, err := managedProfile(d, "/state/ca.pem", files); err == nil {
			t.Error("接受了不安全的脚本配置", name)
		}
	}
}

// 接管后的回读和解除带有原采集器的归属，新建租约不能冒用其他采集器的归属。
func TestTakenOverLeaseKeepsOriginalOwner(t *testing.T) {
	now := time.Now().UTC()
	action := response.Action{SchemaVersion: response.ActionSchema, ConnectorID: "connector", DeviceID: "device", ConfigSHA256: strings.Repeat("a", 64), LeaseID: "task_original",
		OwnerSHA256: response.Owner("tenant", "sensor_main", "registration_main", "task_original"), TargetIP: "198.51.100.10", RequestedAt: now, ExpiresAt: now.Add(time.Minute), Reason: "误报", OriginSensorID: "sensor_main", OriginRegistrationID: "registration_main"}
	command := func(kind string, change func(*response.Action)) control.Command {
		a := action
		change(&a)
		raw, _ := json.Marshal(a)
		return control.Command{ID: "task_revoke", TenantID: "tenant", SensorID: "sensor_backup", RegistrationID: "registration_backup", Kind: kind, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second), Payload: raw}
	}
	same := func(*response.Action) {}
	if err := control.Validate(command("response.revoke", same)); err != nil {
		t.Fatal("接管后不能解除原租约", err)
	}
	for name, c := range map[string]control.Command{
		"新建时冒用归属": command("response.block", func(a *response.Action) { a.LeaseID = "task_revoke" }),
		"缺少注册代次":  command("response.revoke", func(a *response.Action) { a.OriginRegistrationID = "" }),
		"归属不符":    command("response.read", func(a *response.Action) { a.OriginSensorID = "sensor_other" }),
		"没有说明来源":  command("response.revoke", func(a *response.Action) { a.OriginSensorID, a.OriginRegistrationID = "", "" }),
	} {
		if control.Validate(c) == nil {
			t.Error("接受了无效的归属", name)
		}
	}
}
