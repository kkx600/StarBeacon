package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/rollout"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/upgrade"
	"github.com/kkx600/StarBeacon/internal/upgradeapi"
)

const (
	upgradeLease = 30 * time.Second
	// 同时执行的采集器数量。批次最多 20 台，升级包较大，避免占满平台出口。
	upgradeWorkers = 4
)

func upgradeRolloutFailure(w http.ResponseWriter, r *http.Request, err error) {
	var refusal store.UpgradeRefusal
	switch {
	case errors.As(err, &refusal):
		httpapi.Fail(w, r, 409, "upgrade_target_unavailable", refusal.Error())
	case errors.Is(err, rollout.ErrInput):
		httpapi.Fail(w, r, 400, "invalid_upgrade_rollout", err.Error())
	case errors.Is(err, rollout.ErrQuota):
		httpapi.Fail(w, r, 429, "upgrade_rollout_quota_exceeded", err.Error())
	default:
		operationError(w, r, err)
	}
}

func (a *API) upgradeStore(w http.ResponseWriter, r *http.Request) bool {
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "upgrade_rollout_unavailable", "升级任务暂时无法读取，请稍后重试")
	}
	return a.DB != nil
}

func (a *API) upgradeRollouts(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	cursor := r.URL.Query().Get("cursor")
	if !incidentQuery(r, "cursor", "limit") || cursor != "" && !contract.ValidID(cursor) {
		upgradeRolloutFailure(w, r, rollout.ErrInput)
		return
	}
	if !a.upgradeStore(w, r) {
		return
	}
	out, err := a.DB.UpgradeRollouts(r.Context(), httpapi.Principal(r), cursor, limit)
	if err != nil {
		upgradeRolloutFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) upgradeRollout(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || !contract.ValidID(r.PathValue("id")) {
		upgradeRolloutFailure(w, r, rollout.ErrInput)
		return
	}
	if !a.upgradeStore(w, r) {
		return
	}
	out, err := a.DB.UpgradeRollout(r.Context(), httpapi.Principal(r), r.PathValue("id"))
	if err != nil {
		upgradeRolloutFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) createUpgradeRollout(w http.ResponseWriter, r *http.Request) {
	var input rollout.UpgradeCreate
	if httpapi.Decode(w, r, &input) != nil || r.URL.RawQuery != "" || input.Validate() != nil {
		upgradeRolloutFailure(w, r, rollout.ErrInput)
		return
	}
	if a.DB == nil || len(a.Signer) == 0 {
		httpapi.Fail(w, r, 503, "console_unavailable", "平台没有配置签名密钥，不能远程管理采集器")
		return
	}
	base := ""
	if input.Spec.Product == rollout.ProductCollector {
		summary, err := a.collectorDesk().Uploaded()
		if err != nil || summary.Version != input.Spec.Version {
			httpapi.Fail(w, r, 409, "upgrade_target_changed", "升级包已经变化，请刷新后重新确认")
			return
		}
		base = summary.BaseVersion
	}
	out, err := a.DB.CreateUpgradeRollout(r.Context(), httpapi.Principal(r), input, base, httpapi.RequestID(r))
	if err != nil {
		upgradeRolloutFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

func (a *API) stopUpgradeRollout(w http.ResponseWriter, r *http.Request) {
	var input rollout.Stop
	if httpapi.Decode(w, r, &input) != nil || r.URL.RawQuery != "" || !contract.ValidID(r.PathValue("id")) || input.Validate() != nil {
		upgradeRolloutFailure(w, r, rollout.ErrInput)
		return
	}
	if !a.upgradeStore(w, r) {
		return
	}
	out, err := a.DB.StopUpgradeRollout(r.Context(), httpapi.Principal(r), r.PathValue("id"), input, httpapi.RequestID(r))
	if err != nil {
		upgradeRolloutFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 200, out)
}

// RunUpgradeRollouts 持续推进升级任务，直到平台停止。平台重启后从保存的进度继续。
func (a *API) RunUpgradeRollouts(ctx context.Context, interval time.Duration) {
	var running sync.WaitGroup
	defer running.Wait()
	slots := make(chan struct{}, upgradeWorkers)
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		work, err := a.dueUpgrades(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Warn("升级任务没有全部推进", "error", err)
		}
		for _, item := range work {
			tunnel := a.Consoles.Tunnel(item.Tenant, item.Target.SensorID)
			// 其他平台进程持有的通道由对方执行。没有通道的目标在时限后由调度标为失败。
			if tunnel == nil || tunnel.RegistrationID != item.Target.RegistrationID {
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
			running.Go(func() {
				defer func() { <-slots }()
				if err := a.advanceUpgrade(ctx, tunnel, item); err != nil && ctx.Err() == nil && !errors.Is(err, store.ErrConflict) {
					slog.Warn("采集器升级步骤没有完成", "sensor_id", item.Target.SensorID, "rollout_id", item.RolloutID, "error", err)
				}
			})
		}
	}
}

func (a *API) dueUpgrades(ctx context.Context) (work []store.UpgradeWork, failures error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for after := ""; ; {
		tenants, err := a.DB.NotificationTenants(ctx, after)
		if err != nil || len(tenants) == 0 {
			return work, errors.Join(failures, err)
		}
		for _, tenant := range tenants {
			after = tenant
			failures = errors.Join(failures, a.DB.SweepUpgradeRollouts(ctx, tenant))
			items, err := a.DB.UpgradeWork(ctx, tenant)
			work, failures = append(work, items...), errors.Join(failures, err)
		}
	}
}

// advanceUpgrade 对一台采集器执行一步：提交升级或回退，或查询结果。
func (a *API) advanceUpgrade(ctx context.Context, tunnel *console.Tunnel, w store.UpgradeWork) error {
	claimed, err := a.DB.ClaimUpgrade(ctx, &w, upgradeLease)
	if err != nil || !claimed {
		return err
	}
	call := collectorCall{api: a, tunnel: tunnel, grant: console.Grant{TenantID: w.Tenant, SensorID: w.Target.SensorID, RegistrationID: w.Target.RegistrationID, Username: w.Username, SourceIP: w.SourceIP}}
	step, cancel := context.WithTimeout(ctx, 20*time.Second)
	view, problem := call.view(step)
	cancel()
	if problem != nil {
		if problem.permanent && w.RequestID == "" {
			return a.DB.SaveUpgrade(ctx, w, map[bool]string{true: "revert_failed", false: "failed"}[w.Target.State == "reverting"], problem.code, problem.message)
		}
		// 服务重启期间通道会断开，下一轮再查询，超过时限由调度标为失败。
		return a.DB.SaveUpgrade(ctx, w, w.Target.State, w.Target.Code, "正在等待采集器重新连接")
	}
	revert := w.Target.State == "reverting"
	if w.RequestID != "" {
		state, message, item := upgradeOutcome(view, w.RequestID, w.StepAt)
		if state == "missing" && w.Target.State == "sending" {
			return a.sendUpgrade(ctx, call, w, view)
		}
		switch {
		case state == "done" && revert:
			return a.DB.SaveUpgrade(ctx, w, "reverted", w.Target.Code, "")
		case state == "done":
			code := ""
			if w.Spec.Product == rollout.ProductEngine {
				if w.Target.FromVersion, w.Target.ToVersion = item.EngineFrom, item.EngineTo; item.EngineFrom == item.EngineTo {
					code = "already_current"
				}
			}
			return a.DB.SaveUpgrade(ctx, w, "observing", code, "")
		case state == "failed" && revert:
			return a.DB.SaveUpgrade(ctx, w, "revert_failed", w.Target.Code, message)
		case state == "failed":
			return a.DB.SaveUpgrade(ctx, w, "failed", "upgrade_failed", message)
		}
		if !revert {
			w.Target.State = "running"
		}
		return a.DB.SaveUpgrade(ctx, w, w.Target.State, w.Target.Code, message)
	}
	return a.sendUpgrade(ctx, call, w, view)
}

// upgradeOutcome 在采集器的升级状态中查找这次请求的结果。
func upgradeOutcome(view upgradeapi.View, request string, submitted time.Time) (state, message string, found upgrade.Operation) {
	if view.Active != nil && view.Active.ID == request {
		if view.Active.Phase == upgrade.PhaseStuck {
			return "failed", view.Active.Message, *view.Active
		}
		return "running", view.Active.Phase, *view.Active
	}
	for _, item := range view.History {
		if item.ID == request {
			if item.Phase == upgrade.PhaseDone {
				return "done", "", item
			}
			return "failed", item.Message, item
		}
		// 升级服务拒绝请求时没有沿用请求编号。
		if strings.HasPrefix(item.ID, "refused_") && item.Started.After(submitted.Add(-time.Minute)) {
			return "failed", item.Message, item
		}
	}
	if view.Pending || view.Active != nil {
		return "running", "", found
	}
	return "missing", "", found
}

func (a *API) sendUpgrade(ctx context.Context, call collectorCall, w store.UpgradeWork, view upgradeapi.View) error {
	revert := w.Target.State == "reverting"
	next, failed := "running", "failed"
	if revert {
		next, failed = "reverting", "revert_failed"
	}
	fail := func(code, message string) error { return a.DB.SaveUpgrade(ctx, w, failed, code, message) }
	if !view.Enabled {
		return fail("upgrade_unavailable", view.Reason)
	}
	if view.Pending || view.Active != nil {
		return fail("upgrade_busy", "采集器正在执行另一项升级")
	}
	path, version := "upgrade/apply", w.Spec.Version
	switch {
	case w.Spec.Product == rollout.ProductEngine && revert:
		path, version = "upgrade/engine-rollback", ""
		if view.Engine != nil {
			version = view.Engine.Previous
		}
	case w.Spec.Product == rollout.ProductEngine:
		path, version = "upgrade/engine", "latest"
	case revert:
		path, version = "upgrade/rollback", ""
		if view.Previous != nil {
			version = view.Previous.Version
		}
	default:
		w.Target.FromVersion = view.Version
		if view.Version == version {
			return a.DB.SaveUpgrade(ctx, w, "observing", "already_current", "")
		}
	}
	if version == "" {
		return fail("rollback_unavailable", "采集器没有可以回退的版本")
	}
	// 传送大文件时持续延长执行权，平台退出后其他进程可以接手。
	ctx, cancel := context.WithTimeout(ctx, sensorConsoleTimeout)
	defer cancel()
	go func() {
		timer := time.NewTicker(upgradeLease / 3)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if a.DB.RenewUpgrade(ctx, w, upgradeLease) != nil {
					cancel()
					return
				}
			}
		}
	}()
	if path == "upgrade/apply" {
		file, summary, err := a.collectorDesk().OpenUploaded()
		if err != nil {
			return fail("upgrade_target_changed", "平台上的升级包已经删除")
		}
		defer file.Close()
		if summary.Version != version {
			return fail("upgrade_target_changed", "平台上的升级包已经更换")
		}
		if problem := call.do(ctx, "PUT", "upgrade/package", "application/octet-stream", file, summary.Size, nil); problem != nil {
			return a.retryUpgrade(ctx, w, failed, problem)
		}
	}
	body, err := json.Marshal(map[string]string{"version": version})
	if err != nil {
		return err
	}
	// 请求编号先保存再提交，提交结果未知时按编号到采集器核对，不会重复升级。
	call.grant.RequestID = store.RandomID("upgrade_")
	if err := a.DB.SubmitUpgrade(ctx, w, call.grant.RequestID); err != nil {
		return err
	}
	if problem := call.do(ctx, "POST", path, "application/json", bytes.NewReader(body), int64(len(body)), nil); problem != nil && problem.permanent {
		return fail(problem.code, problem.message)
	}
	w.Target.State = next
	return a.DB.SaveUpgrade(ctx, w, next, w.Target.Code, "")
}

// retryUpgrade 在传送中断时保留目标等待重试，被采集器拒绝时直接结束。
func (a *API) retryUpgrade(ctx context.Context, w store.UpgradeWork, failed string, problem *callProblem) error {
	if problem.permanent {
		return a.DB.SaveUpgrade(ctx, w, failed, problem.code, problem.message)
	}
	return a.DB.SaveUpgrade(ctx, w, w.Target.State, w.Target.Code, "传送中断，正在重试")
}

type collectorCall struct {
	api    *API
	tunnel *console.Tunnel
	grant  console.Grant
}

// callProblem 说明调用失败的原因。permanent 表示采集器已经明确拒绝，重试没有意义。
type callProblem struct {
	code, message string
	permanent     bool
}

func (c collectorCall) view(ctx context.Context) (view upgradeapi.View, problem *callProblem) {
	problem = c.do(ctx, "GET", "upgrade", "", nil, 0, &view)
	return view, problem
}

func (c collectorCall) do(ctx context.Context, method, path, media string, body io.Reader, size int64, output any) *callProblem {
	unreachable := &callProblem{code: "console_unreachable", message: "与采集器的管理通道中断"}
	if c.grant.RequestID == "" {
		c.grant.RequestID = store.RandomID("upgrade_")
	}
	request, err := c.api.grantedRequest(ctx, c.grant, method, path, body)
	if err != nil {
		return unreachable
	}
	request.ContentLength = size
	request.Header.Set("User-Agent", "StarBeacon")
	if media != "" {
		request.Header.Set("Content-Type", media)
	}
	response, err := c.tunnel.RoundTrip(request)
	if err != nil {
		return unreachable
	}
	defer response.Body.Close()
	content := io.LimitReader(response.Body, 1<<20)
	if response.StatusCode < 300 {
		if output == nil {
			_, _ = io.Copy(io.Discard, content)
		} else if json.NewDecoder(content).Decode(output) != nil {
			return unreachable
		}
		return nil
	}
	if response.StatusCode == http.StatusNotFound {
		return &callProblem{"upgrade_unsupported", "采集器的版本较旧，不支持这项远程操作，请在采集器主机上使用部署脚本", true}
	}
	var refused struct {
		Message string `json:"message"`
	}
	if json.NewDecoder(content).Decode(&refused) != nil || refused.Message == "" || len(refused.Message) > 512 {
		refused.Message = "采集器没有接受升级请求"
	}
	return &callProblem{"collector_rejected", refused.Message, response.StatusCode < 500}
}
