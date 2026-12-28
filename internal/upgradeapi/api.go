// Package upgradeapi 提供页面升级的接口，平台与采集器共用。
//
// 服务进程只保存升级包和提交请求，由主机上的升级服务核对签名后执行。升级期间服务会重启，页面按状态接口显示进度。
package upgradeapi

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"github.com/kkx600/StarBeacon/internal/buildinfo"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

// uploadTimeout 按 512 MB 和 5 Mbps 的链路估算，慢速专线也能传完。
const uploadTimeout = 15 * time.Minute

// Audit 在改动前保存审计记录，失败时不执行操作。
type Audit func(r *http.Request, action, target string) error

type Handler struct {
	Desk    upgrade.Desk
	Product string
	Audit   Audit
}

// View 是页面显示的版本与升级状态。
type View struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	// Enabled 表示本机可以在页面上升级。Reason 说明不可用的原因。
	Enabled  bool             `json:"enabled"`
	Reason   string           `json:"reason,omitempty"`
	Mode     string           `json:"mode,omitempty"`
	KeyID    string           `json:"key_id,omitempty"`
	Current  *upgrade.Release `json:"current"`
	Previous *upgrade.Release `json:"previous"`
	// Engine 是最近一次升级检测引擎后的版本，没有升级过时为空。只有采集器提供。
	Engine  *upgrade.EngineState `json:"engine,omitempty"`
	Pending bool                 `json:"pending"`
	Active  *upgrade.Operation   `json:"active"`
	Package *upgrade.Summary     `json:"package"`
	History []upgrade.Operation  `json:"history"`
}

// Available 返回页面升级不可用的原因，可用时为空。
func Available(desk upgrade.Desk) (reason, keyID string) {
	if !desk.Enabled() {
		return "本机不是用部署脚本安装的，请使用原来的方式升级", ""
	}
	key, err := upgrade.LoadPublicKey(desk.PublicKey)
	if err != nil {
		return "本机没有保存发布公钥，不能核对升级包的来源，请使用部署脚本升级", ""
	}
	return "", upgrade.KeyID(key)
}

func (h Handler) view() (View, error) {
	out := View{Version: buildinfo.Version, Commit: buildinfo.Commit, History: []upgrade.Operation{}}
	out.Reason, out.KeyID = Available(h.Desk)
	if out.Enabled = out.Reason == ""; !h.Desk.Enabled() {
		return out, nil
	}
	state, pending, err := h.Desk.Status()
	if err != nil {
		return out, err
	}
	out.Mode, out.Current, out.Previous, out.Engine, out.Pending = state.Mode, state.Current, state.Previous, state.Engine, pending
	for i, item := range state.History {
		// 备份位置和内部编号不需要显示在页面上。
		item.Backup = ""
		if i < 20 {
			out.History = append(out.History, item)
		}
	}
	if o := state.Operation; o != nil && (o.Finished == nil || o.Phase == upgrade.PhaseStuck) {
		active := *o
		active.Backup = ""
		out.Active = &active
	}
	if out.Enabled {
		if summary, err := h.Desk.Uploaded(); err == nil {
			out.Package = &summary
		}
	}
	return out, nil
}

// Register 注册接口。prefix 例如 /api/v1/upgrade/platform。
func (h Handler) Register(m *http.ServeMux, prefix string, require func(bool, http.HandlerFunc) http.HandlerFunc) {
	m.HandleFunc("GET "+prefix, require(true, h.status))
	m.HandleFunc("PUT "+prefix+"/package", require(true, h.receive))
	m.HandleFunc("DELETE "+prefix+"/package", require(true, h.discard))
	m.HandleFunc("POST "+prefix+"/apply", require(true, h.submit(upgrade.ActionApply)))
	m.HandleFunc("POST "+prefix+"/rollback", require(true, h.submit(upgrade.ActionRollback)))
}

// Engine 与 EngineRollback 只用于采集器：升级或回退检测引擎。
func (h Handler) Engine() http.HandlerFunc         { return h.submit(upgrade.ActionEngine) }
func (h Handler) EngineRollback() http.HandlerFunc { return h.submit(upgrade.ActionEngineRollback) }

func (h Handler) status(w http.ResponseWriter, r *http.Request) {
	view, err := h.view()
	if err != nil {
		httpapi.Fail(w, r, 503, "upgrade_status_unavailable", "升级状态暂时无法读取")
		return
	}
	httpapi.JSON(w, 200, view)
}

func (h Handler) receive(w http.ResponseWriter, r *http.Request) {
	if h.unavailable(w, r) || !h.audit(w, r, "upload", h.Product) {
		return
	}
	Receive(w, r, h.Desk, h.Product)
}

// Receive 保存上传的升级包并返回其内容摘要。
func Receive(w http.ResponseWriter, r *http.Request, desk upgrade.Desk, product string) {
	control, deadline := http.NewResponseController(w), time.Now().Add(uploadTimeout)
	_ = control.SetReadDeadline(deadline)
	_ = control.SetWriteDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	summary, err := desk.Receive(ctx, product, http.MaxBytesReader(w, r.Body, upgrade.MaxPackageBytes+1))
	if err != nil {
		Reject(w, r, err)
		return
	}
	httpapi.JSON(w, 200, summary)
}

// Reject 把升级包的问题说明给管理员，内部错误不外露。
func Reject(w http.ResponseWriter, r *http.Request, err error) {
	var path *fs.PathError
	switch {
	case errors.Is(err, upgrade.ErrBusy):
		httpapi.Fail(w, r, 409, "upgrade_busy", "已有升级请求正在处理，请等待完成")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		httpapi.Fail(w, r, 408, "upload_interrupted", "上传没有完成，请重试")
	case errors.As(err, &path):
		httpapi.Fail(w, r, 503, "upgrade_storage_unavailable", "升级包无法保存，请检查磁盘空间和目录权限")
	default:
		httpapi.Fail(w, r, 422, "upgrade_package_rejected", err.Error())
	}
}

func (h Handler) discard(w http.ResponseWriter, r *http.Request) {
	if h.unavailable(w, r) || !h.audit(w, r, "discard", h.Product) {
		return
	}
	if err := h.Desk.Discard(); err != nil {
		Reject(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h Handler) submit(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.unavailable(w, r) {
			return
		}
		var input struct {
			Version    string `json:"version"`
			SkipBackup bool   `json:"skip_backup"`
		}
		if err := httpapi.Decode(w, r, &input); err != nil {
			httpapi.Fail(w, r, 400, "invalid_request", err.Error())
			return
		}
		view, err := h.view()
		if err != nil {
			httpapi.Fail(w, r, 503, "upgrade_status_unavailable", "升级状态暂时无法读取")
			return
		}
		if view.Pending || view.Active != nil {
			Reject(w, r, upgrade.ErrBusy)
			return
		}
		// 确认框中看到的版本必须与实际要执行的一致，避免期间换了升级包。
		target := ""
		switch {
		case action == upgrade.ActionRollback && view.Previous != nil:
			target = view.Previous.Version
		case action == upgrade.ActionApply && view.Package != nil:
			target = view.Package.Version
		case action == upgrade.ActionEngine:
			// 可用版本由主机从软件源取得后才知道，升级记录中会写明。
			target = "latest"
		case action == upgrade.ActionEngineRollback && view.Engine != nil:
			target = view.Engine.Previous
		}
		if target == "" || target != input.Version {
			httpapi.Fail(w, r, 409, "upgrade_target_changed", "目标版本已经变化，请刷新后重新确认")
			return
		}
		if !h.audit(w, r, action, target) {
			return
		}
		// 平台经管理通道提交时沿用平台的请求编号，平台据此核对结果。
		id := cmp.Or(model.RequestMetadataFrom(r.Context()).RequestID, httpapi.RequestID(r))
		request := upgrade.Request{ID: id, Action: action, Actor: httpapi.Principal(r).Username, SkipBackup: input.SkipBackup, Requested: time.Now().UTC()}
		if err := h.Desk.Submit(request); err != nil {
			Reject(w, r, err)
			return
		}
		httpapi.JSON(w, 202, map[string]string{"id": request.ID, "version": target})
	}
}

func (h Handler) unavailable(w http.ResponseWriter, r *http.Request) bool {
	reason, _ := Available(h.Desk)
	if reason != "" {
		httpapi.Fail(w, r, 409, "upgrade_unavailable", reason)
	}
	return reason != ""
}

func (h Handler) audit(w http.ResponseWriter, r *http.Request, action, target string) bool {
	if err := h.Audit(r, action, target); err != nil {
		httpapi.Fail(w, r, 503, "audit_unavailable", "审计记录无法保存，没有执行操作")
		return false
	}
	return true
}
