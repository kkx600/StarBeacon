package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/nicconfig"
)

// nicWait 覆盖驱动重置链路的时间；特权单元没有启用时据此给出明确说明。
const nicWait = 15 * time.Second

// nicService 只读写期望配置，不直接改动网卡。
type nicService struct {
	mu       sync.Mutex
	request  string
	result   string
	system   nicconfig.System
	capture  func() []string
	audit    func(ctx context.Context, username, object, request string) error
	interval time.Duration
	wait     time.Duration
}

func newNICService(wal *WAL, statePath string, capture *CaptureSupervisor) *nicService {
	return &nicService{request: filepath.Join(filepath.Dir(statePath), "nic", "request.json"), result: nicconfig.ResultPath, system: nicconfig.Local(), interval: 200 * time.Millisecond, wait: nicWait,
		capture: func() []string {
			if capture == nil {
				return nil
			}
			state := capture.Snapshot()
			names := slices.Clone(state.Interfaces)
			if state.AppliedSettings != nil {
				names = append(names, state.AppliedSettings.Interfaces...)
			}
			return names
		},
		audit: func(ctx context.Context, username, object, request string) error {
			// 审计对象只接受小写标识，网卡名中的大写和点号按此转换。
			object = strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
					return r
				}
				return '_'
			}, strings.ToLower(object))
			return wal.RecordLocalOperation(ctx, username, "network.interface.configure", object, request)
		}}
}

type nicView struct {
	Name string `json:"name"`
	// Protected 非空时不能配置，内容是原因。
	Protected string              `json:"protected,omitempty"`
	State     nicconfig.State     `json:"state"`
	Settings  *nicconfig.Settings `json:"settings,omitempty"`
	Outcome   *nicconfig.Outcome  `json:"outcome,omitempty"`
	Capturing bool                `json:"capturing"`
}

func (s *nicService) saved() (nicconfig.Request, error) {
	value := nicconfig.Request{Interfaces: map[string]nicconfig.Settings{}}
	if err := nicconfig.ReadFile(s.request, &value); err != nil && !errors.Is(err, os.ErrNotExist) {
		return value, err
	}
	if value.Interfaces == nil {
		value.Interfaces = map[string]nicconfig.Settings{}
	}
	return value, nil
}

func (s *nicService) view(name string) (nicView, error) {
	out := nicView{Name: name, Protected: s.system.Protected(name), State: s.system.Observe(name), Capturing: slices.Contains(s.capture(), name)}
	request, err := s.saved()
	if err != nil {
		return out, err
	}
	if settings, ok := request.Interfaces[name]; ok {
		out.Settings = &settings
		var result nicconfig.Result
		if nicconfig.ReadFile(s.result, &result) == nil && result.Revision == request.Revision {
			if outcome, ok := result.Interfaces[name]; ok {
				out.Outcome = &outcome
			}
		}
	}
	return out, nil
}

func (s *nicService) register(m *http.ServeMux, auth *httpapi.Auth) {
	m.HandleFunc("GET /api/local/v1/network/interfaces/{name}/config", auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		if !nicconfig.ValidName(r.PathValue("name")) || r.URL.RawQuery != "" {
			httpapi.Fail(w, r, 400, "invalid_interface", "网卡名称无效")
			return
		}
		view, err := s.view(r.PathValue("name"))
		if err != nil {
			httpapi.Fail(w, r, 503, "interface_config_unavailable", "网卡配置文件无法读取，请核对本机状态目录")
			return
		}
		httpapi.JSON(w, 200, view)
	}))
	m.HandleFunc("PUT /api/local/v1/network/interfaces/{name}/config", auth.Require(true, s.save))
}

func (s *nicService) save(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var settings nicconfig.Settings
	if err := httpapi.Decode(w, r, &settings); err != nil || !nicconfig.ValidName(name) || !settings.Valid() {
		httpapi.Fail(w, r, 400, "invalid_interface_config", "MTU 须为 576 至 9216，接收缓冲须为 0 至 32768")
		return
	}
	if !s.mu.TryLock() {
		httpapi.Fail(w, r, 409, "interface_busy", "另一项网卡配置正在执行，请稍后重试")
		return
	}
	defer s.mu.Unlock()
	if reason := s.system.Protected(name); reason != "" {
		httpapi.Fail(w, r, 409, "interface_protected", "不能在这里配置该网卡："+reason)
		return
	}
	if !settings.Up && slices.Contains(s.capture(), name) {
		httpapi.Fail(w, r, 409, "interface_capturing", "该网卡正在采集，请先在采集配置中移除再停用")
		return
	}
	request, err := s.saved()
	if err == nil {
		request.Revision++
		request.Interfaces[name] = settings
		if !request.Valid() {
			httpapi.Fail(w, r, 409, "interface_limit", "最多配置 16 张网卡")
			return
		}
		// 先留下操作记录再写入期望配置，审计不可用时不改动网卡。
		if err = s.audit(r.Context(), httpapi.Principal(r).Username, name, httpapi.RequestID(r)); err == nil {
			if err = os.MkdirAll(filepath.Dir(s.request), 0o700); err == nil {
				err = nicconfig.WriteFile(s.request, request, 0o600)
			}
		}
	}
	if err != nil {
		httpapi.Fail(w, r, 503, "interface_config_unavailable", "网卡配置没有保存，请核对本机状态目录与审计存储")
		return
	}
	if !s.applied(r.Context(), request.Revision) {
		httpapi.Fail(w, r, 503, "interface_service_unavailable", "配置已保存但没有执行。请在采集主机启用 starbeacon-nic.path，启用后会自动应用")
		return
	}
	view, err := s.view(name)
	if err != nil {
		httpapi.Fail(w, r, 503, "interface_config_unavailable", "配置已执行，但暂时无法回读")
		return
	}
	httpapi.JSON(w, 200, view)
}

func (s *nicService) applied(ctx context.Context, revision int64) bool {
	ctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		var result nicconfig.Result
		if nicconfig.ReadFile(s.result, &result) == nil && result.Revision >= revision {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}
