package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/responsescript"
)

const managedBundleName = "bundle.json"

var errManagedConflict = errors.New("设备编号、连接器编号或插件与采集器本机配置重复")

// managedStore 保存平台同步的设备配置。目录和文件只有采集器账号可以读取。
type managedStore struct {
	directory string
	bundle    response.ManagedBundle
}

func (m *managedStore) load() error {
	raw, err := response.ReadPrivateFile(filepath.Join(m.directory, managedBundleName), 4<<20)
	if err != nil {
		if _, missing := os.Lstat(filepath.Join(m.directory, managedBundleName)); errors.Is(missing, os.ErrNotExist) {
			m.bundle = response.ManagedBundle{SchemaVersion: response.ManagedSchema}
			return nil
		}
		return err
	}
	if json.Unmarshal(raw, &m.bundle) != nil {
		return response.ErrInput
	}
	return m.bundle.Validate()
}

// files 写出一台设备的 CA 和凭据，返回各自的路径。路径不随修订改变，更换凭据时设备连接不需要重建。
func (m *managedStore) files(entry response.ManagedEntry) (ca string, secrets map[string]string, err error) {
	directory := filepath.Join(m.directory, entry.Device.ID)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", nil, err
	}
	ca, secrets = filepath.Join(directory, "ca.pem"), map[string]string{}
	if err := durableFile(ca, []byte(entry.Device.CA)); err != nil {
		return "", nil, err
	}
	for name, value := range entry.Secrets {
		content := []byte(value)
		// 签名密钥等二进制凭据以 base64: 开头填写。
		if encoded, binary := strings.CutPrefix(value, "base64:"); binary {
			if content, err = base64.StdEncoding.DecodeString(encoded); err != nil {
				return "", nil, response.ErrInput
			}
		}
		secrets[name] = filepath.Join(directory, "secret-"+name)
		if err := durableFile(secrets[name], content); err != nil {
			return "", nil, err
		}
	}
	return ca, secrets, nil
}

// prune 删除不再使用的设备目录和凭据。
func (m *managedStore) prune() {
	entries, err := os.ReadDir(m.directory)
	if err != nil {
		return
	}
	keep := map[string]response.ManagedEntry{}
	for _, entry := range m.bundle.Devices {
		keep[entry.Device.ID] = entry
	}
	for _, item := range entries {
		if !item.IsDir() {
			continue
		}
		device, used := keep[item.Name()]
		if !used {
			_ = os.RemoveAll(filepath.Join(m.directory, item.Name()))
			continue
		}
		stored, _ := filepath.Glob(filepath.Join(m.directory, item.Name(), "secret-*"))
		for _, name := range stored {
			if _, used := device.Secrets[filepath.Base(name)[len("secret-"):]]; !used {
				_ = os.Remove(name)
			}
		}
	}
}

func managedProfile(d response.ManagedDevice, ca string, secrets map[string]string) (pluginProfile, error) {
	p := pluginProfile{PluginID: d.Plugin.ID, Device: d.Configuration(ca, secrets[response.TokenSecret]), TestAddress: d.Plugin.TestAddress, TestHost: d.Plugin.TestHost, Isolation: d.Plugin.Isolation, identity: d.SHA256()}
	if len(d.Plugin.Script) > 0 {
		if json.Unmarshal(d.Plugin.Script, &p.Script) != nil || p.Script == nil {
			return p, response.ErrInput
		}
		// 脚本配置只写凭据名称，文件由采集器决定，不能借此读取其他文件。
		for name, secret := range p.Script.Secrets {
			if secret.File != "" || secrets[name] == "" {
				return p, response.ErrInput
			}
			secret.File = secrets[name]
			p.Script.Secrets[name] = secret
		}
	}
	if !p.valid() {
		return p, response.ErrInput
	}
	return p, nil
}

// EnableManaged 启用平台集中配置，并恢复上次同步的设备。
func (s *ResponseService) EnableManaged(directory string) error {
	store := &managedStore{directory: directory}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := store.load(); err != nil {
		return err
	}
	s.managed = store
	return s.ApplyManaged(store.bundle)
}

// EnableManagedDevices 接受平台经管理通道同步的设备配置，并在心跳中报告已应用的修订。
func (w *WAL) EnableManagedDevices(service *ResponseService) {
	w.applyManaged, w.managedStatus = service.ApplyManaged, service.ManagedStatus
}

func (s *ResponseService) ManagedStatus() *response.ManagedStatus {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	out := &response.ManagedStatus{Revisions: map[string]int64{}}
	for _, entry := range s.managed.bundle.Devices {
		out.Revisions[entry.Device.ID] = entry.Revision
	}
	return out
}

// ApplyManaged 用平台给出的完整设备集合替换原有集合，不影响本机文件中的设备。正在执行的动作完成后才切换。
func (s *ResponseService) ApplyManaged(bundle response.ManagedBundle) error {
	if err := bundle.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := map[string]response.ManagedEntry{}
	for _, entry := range s.managed.bundle.Devices {
		previous[entry.Device.ID] = entry
	}
	clients, health := maps.Clone(s.clients), map[string]response.Health{}
	for id := range s.managedClients {
		delete(clients, id)
	}
	if err := s.managedConflict(bundle, clients); err != nil {
		return err
	}
	managed, created := map[string]bool{}, []*response.Client{}
	var profiles []pluginProfile
	fail := func(err error) error {
		for _, client := range created {
			client.Close()
		}
		return err
	}
	for _, entry := range bundle.Devices {
		d := entry.Device
		ca, secrets, err := s.managed.files(entry)
		if err != nil {
			return fail(err)
		}
		if d.Plugin != nil {
			profile, err := managedProfile(d, ca, secrets)
			if err != nil {
				return fail(err)
			}
			profiles = append(profiles, profile)
			continue
		}
		managed[d.ID] = true
		if current := s.clients[d.ID]; current != nil && s.managedClients[d.ID] && previous[d.ID].Device.SHA256() == d.SHA256() {
			clients[d.ID] = current
			continue
		}
		client, err := response.NewManagedClient(d, ca, secrets[response.TokenSecret])
		if err != nil {
			return fail(err)
		}
		created = append(created, client)
		clients[d.ID] = client
		health[d.ID] = response.Health{ConnectorID: d.ID, DeviceID: d.DeviceID, Version: d.DeviceVersion, ConfigSHA256: client.BindingSHA256(), Status: "unverified", MaxTTLSeconds: d.MaxTTLSeconds}
	}
	if s.Plugins != nil {
		if err := s.Plugins.replaceManaged(profiles); err != nil {
			return fail(err)
		}
	} else if len(profiles) > 0 {
		return fail(response.ErrUnavailable)
	}
	raw, err := json.Marshal(bundle)
	if err == nil {
		err = durableFile(filepath.Join(s.managed.directory, managedBundleName), raw)
	}
	if err != nil {
		return fail(err)
	}
	for id := range s.managedClients {
		if old := s.clients[id]; clients[id] != old {
			old.Close()
		}
	}
	s.healthMu.Lock()
	for id := range s.managedClients {
		if clients[id] != s.clients[id] {
			delete(s.health, id)
		}
	}
	maps.Copy(s.health, health)
	s.clients, s.managedClients, s.managed.bundle = clients, managed, bundle
	s.healthMu.Unlock()
	s.managed.prune()
	return nil
}

func (s *ResponseService) managedConflict(bundle response.ManagedBundle, local map[string]*response.Client) error {
	connectors, devices, plugins := map[string]bool{}, map[string]bool{}, map[string]bool{}
	total := len(local) + len(bundle.Devices)
	for id, client := range local {
		connectors[id], devices[client.Config.DeviceID] = true, true
	}
	if s.Plugins != nil {
		for _, profile := range s.Plugins.local() {
			connectors[profile.Device.ID], devices[profile.Device.DeviceID], plugins[profile.PluginID] = true, true, true
			total++
		}
	}
	for _, entry := range bundle.Devices {
		d := entry.Device
		if connectors[d.ID] || devices[d.DeviceID] || d.Plugin != nil && plugins[d.Plugin.ID] {
			return errManagedConflict
		}
	}
	if total > response.MaxManagedDevices {
		return errors.New("采集器最多登记 8 台联动设备")
	}
	return nil
}

func (s *PluginService) profile(id string) pluginProfile {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	return s.profiles[id]
}

// local 返回本机绑定文件中的配置，不含平台同步的部分。
func (s *PluginService) local() (out []pluginProfile) {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	for _, profile := range s.profiles {
		if profile.identity == "" {
			out = append(out, profile)
		}
	}
	return out
}

func (s *PluginService) replaceManaged(profiles []pluginProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, profile := range profiles {
		if profile.Script != nil && s.workerBwrap == "" {
			path, err := responsescript.CheckBwrap(s.bwrapPath)
			if err != nil {
				return err
			}
			s.workerBwrap = path
		}
	}
	next := map[string]pluginProfile{}
	for _, profile := range s.local() {
		next[profile.PluginID] = profile
	}
	for _, profile := range profiles {
		next[profile.PluginID] = profile
	}
	// 只重建内容改变的连接，更换凭据不影响正在使用的插件。
	for id, current := range s.running {
		if next[id].PluginID == "" || next[id].binding() != current.profile.binding() {
			current.close()
			delete(s.running, id)
		}
	}
	bindings := make([]response.PluginBinding, 0, len(next))
	for _, id := range slices.Sorted(maps.Keys(next)) {
		bindings = append(bindings, next[id].binding())
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	for id, old := range s.profiles {
		if next[id].PluginID == "" || next[id].binding() != old.binding() {
			delete(s.connectors, id)
		}
	}
	s.profiles, s.bindings = next, bindings
	return nil
}

// managedDevices 只接受经平台签名授权的请求。
func (w *WAL) managedDevices(rw http.ResponseWriter, r *http.Request) {
	if httpapi.Principal(r).ID != platformPrincipal {
		httpapi.Fail(rw, r, 403, "platform_only", "集中配置只能由平台同步")
		return
	}
	if w.applyManaged == nil {
		httpapi.Fail(rw, r, 409, "managed_devices_unavailable", "采集器没有启用联动设备")
		return
	}
	var bundle response.ManagedBundle
	if httpapi.Decode(rw, r, &bundle) != nil || bundle.Validate() != nil {
		httpapi.Fail(rw, r, 400, "invalid_managed_devices", "设备配置不完整或格式不正确")
		return
	}
	if err := w.RecordLocalOperation(r.Context(), httpapi.Principal(r).Username, "response.devices.sync", "response_devices", httpapi.RequestID(r)); err != nil {
		httpapi.Fail(rw, r, 503, "audit_unavailable", "审计记录无法保存，没有执行操作")
		return
	}
	switch err := w.applyManaged(bundle); {
	case err == nil:
		httpapi.JSON(rw, 200, map[string]int{"devices": len(bundle.Devices)})
	case errors.Is(err, response.ErrInput), errors.Is(err, response.ErrUnavailable):
		httpapi.Fail(rw, r, 422, "managed_devices_rejected", "采集器不能使用这份设备配置，请核对 CA、插件绑定和脚本运行环境")
	case errors.Is(err, errManagedConflict):
		httpapi.Fail(rw, r, 422, "managed_devices_conflict", err.Error())
	default:
		httpapi.Fail(rw, r, 503, "managed_devices_unavailable", "设备配置没有保存，请检查采集器的磁盘空间")
	}
}
