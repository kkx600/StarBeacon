package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	KindEngine         = "engine"
	KindEngineRollback = "engine_rollback"
)

// Engine 更新检测引擎。引擎来自系统软件源或运行镜像，与采集器程序分别升级，切换期间采集器停止运行。
type Engine interface {
	// Installed 返回已安装的版本。
	Installed(ctx context.Context) (string, error)
	// Running 返回正在检测的版本，没有开始检测时为空。alive 表示引擎进程存在，可能还在装载规则。
	Running(ctx context.Context) (version string, alive bool)
	// Prepare 取得新版本，不影响正在运行的服务，返回取得的版本。
	Prepare(ctx context.Context) (string, error)
	// Switch 保存当前版本并安装 Prepare 取得的版本。
	Switch(ctx context.Context) error
	// Swap 交换当前版本和保存的版本。
	Swap(ctx context.Context) error
}

// EngineState 记录引擎的版本。Previous 为空时没有可以回退的版本。
type EngineState struct {
	Version  string `json:"version"`
	Previous string `json:"previous,omitempty"`
}

var enginePattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)

// UpgradeEngine 升级到软件源提供的最新版本。新版本没有正常检测时恢复原来的版本。
func (m *Manager) UpgradeEngine(ctx context.Context, options Options) (State, error) {
	s, err := m.beginEngine(ctx, KindEngine, options)
	if err != nil {
		return s, err
	}
	target, err := m.Engine.Prepare(ctx)
	if err != nil {
		return m.abandon(s, fmt.Errorf("取得新版本失败：%w", err))
	}
	if compareEngine(target, s.Operation.EngineFrom) <= 0 {
		// 已经是最新版本不算失败，也不影响可以回退的版本。
		s.Operation.EngineTo = s.Operation.EngineFrom
		return s, m.finish(&s, PhaseDone, "软件源中没有更新的版本")
	}
	s.Operation.EngineTo = target
	return m.changeEngine(ctx, s, m.Engine.Switch)
}

// RollbackEngine 恢复升级前的引擎版本。
func (m *Manager) RollbackEngine(ctx context.Context, options Options) (State, error) {
	s, err := m.State()
	if err == nil && (s.Engine == nil || s.Engine.Previous == "") {
		return s, errors.New("没有可以回退的检测引擎版本")
	}
	if s, err = m.beginEngine(ctx, KindEngineRollback, options); err != nil {
		return s, err
	}
	s.Operation.EngineTo = s.Engine.Previous
	return m.changeEngine(ctx, s, m.Engine.Swap)
}

func (m *Manager) beginEngine(ctx context.Context, kind string, options Options) (State, error) {
	s, err := m.ready(options)
	if err != nil {
		return s, err
	}
	if m.Engine == nil || s.Current == nil {
		return s, errors.New("本机没有由部署脚本管理的检测引擎")
	}
	installed, err := m.Engine.Installed(ctx)
	if err != nil {
		if kind != KindEngineRollback {
			return s, fmt.Errorf("读取检测引擎版本失败：%w", err)
		}
		// 引擎损坏到不能报告版本时，正需要回退。
		installed = s.Engine.Version
	}
	running, _ := m.Engine.Running(ctx)
	s.Operation = &Operation{ID: options.ID, Kind: kind, Phase: PhasePreparing, From: s.Current, To: s.Current, Actor: options.Actor, Started: m.now(),
		EngineFrom: installed, Detecting: running != "" || kind == KindEngineRollback}
	return s, m.save(&s)
}

func (m *Manager) changeEngine(ctx context.Context, s State, install func(context.Context) error) (State, error) {
	if err := m.phase(&s, PhaseStopping); err != nil {
		return s, err
	}
	// 从这里开始检测会中断，命令行退出不能让服务停在一半。
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
	defer cancel()
	if err := m.Runtime.Stop(ctx); err != nil {
		return m.restoreEngine(ctx, s, fmt.Errorf("停止服务失败：%w", err))
	}
	if err := m.Runtime.Guard(ctx); err != nil {
		return m.restoreEngine(ctx, s, err)
	}
	if err := install(ctx); err != nil {
		return m.restoreEngine(ctx, s, fmt.Errorf("安装检测引擎失败：%w", err))
	}
	if err := m.startEngine(ctx, &s, s.Operation.EngineTo); err != nil {
		return m.restoreEngine(ctx, s, err)
	}
	s.Engine = &EngineState{Version: s.Operation.EngineTo}
	if s.Operation.Kind == KindEngine {
		s.Engine.Previous = s.Operation.EngineFrom
	}
	return s, m.finish(&s, PhaseDone, "")
}

// startEngine 启动采集器，并确认正在检测的就是 version。规则较多时装载需要几分钟。
func (m *Manager) startEngine(ctx context.Context, s *State, version string) error {
	if err := m.phase(s, PhaseStarting); err != nil {
		return err
	}
	if err := m.Runtime.Start(ctx, m.Current(*s)); err != nil {
		return fmt.Errorf("启动服务失败：%w", err)
	}
	if err := m.phase(s, PhaseChecking); err != nil {
		return err
	}
	if err := m.Runtime.Check(ctx, *s.Current); err != nil {
		return fmt.Errorf("采集器没有正常运行：%w", err)
	}
	if installed, err := m.Engine.Installed(ctx); err != nil || installed != version {
		return fmt.Errorf("安装的检测引擎是 %s，不是 %s", installed, version)
	}
	if !s.Operation.Detecting {
		return nil
	}
	wait := m.EngineWait
	if wait == 0 {
		wait = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	// 装载规则可能要几分钟，但进程一直不存在说明引擎无法启动，不必等到时限。
	for seen := time.Now(); ; {
		running, alive := m.Engine.Running(ctx)
		if running == version {
			return nil
		}
		if alive {
			seen = time.Now()
		} else if time.Since(seen) > wait/6 {
			return fmt.Errorf("检测引擎 %s 无法启动", version)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("检测引擎 %s 没有开始检测", version)
		case <-time.After(min(wait/20+time.Millisecond, 3*time.Second)):
		}
	}
}

// restoreEngine 恢复操作之前的版本。以实际安装的版本为准，中断在任何一步都能判断是否需要换回。
func (m *Manager) restoreEngine(ctx context.Context, s State, cause error) (State, error) {
	stuck := func(step string, err error) (State, error) {
		problem := errors.Join(cause, fmt.Errorf("自动还原时%s：%w", step, err))
		s.Operation.Phase, s.Operation.Message = PhaseStuck, problem.Error()
		return s, errors.Join(problem, m.save(&s))
	}
	s.Operation.Message = cause.Error()
	if err := m.phase(&s, PhaseRestoring); err != nil {
		return stuck("无法记录状态", err)
	}
	if err := m.Runtime.Stop(ctx); err != nil {
		return stuck("停止服务失败", err)
	}
	installed, err := m.Engine.Installed(ctx)
	if err != nil || installed != s.Operation.EngineFrom {
		if err := m.Engine.Swap(ctx); err != nil {
			return stuck("恢复检测引擎失败", err)
		}
	}
	if err := m.startEngine(ctx, &s, s.Operation.EngineFrom); err != nil {
		return stuck("启动原版本失败", err)
	}
	// 失败的版本不作为可以回退的目标。
	s.Engine = &EngineState{Version: s.Operation.EngineFrom}
	return s, errors.Join(cause, m.finish(&s, PhaseRestored, cause.Error()))
}

func compareEngine(a, b string) int { return Compare("v"+fill(a), "v"+fill(b)) }

// fill 补齐为三段版本号。
func fill(version string) string {
	parts := strings.Split(version, ".")
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	return strings.Join(parts[:3], ".")
}

// engineStep 执行部署脚本中的一步，返回最后一行输出。
func (s *Services) engineStep(ctx context.Context, step string) (string, error) {
	var output bytes.Buffer
	err := s.command(ctx, &output, []string{"DEBIAN_FRONTEND=noninteractive"}, "bash", filepath.Join(s.current(), "install.sh"), "engine-step", step)
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	return strings.TrimSpace(lines[len(lines)-1]), scriptError(err)
}

// scriptError 只保留部署脚本给出的说明。脚本没有说明原因时保留全部输出，便于定位。
func scriptError(err error) error {
	if err == nil {
		return nil
	}
	const mark = " 失败 "
	text := err.Error()
	at := strings.LastIndex(text, mark)
	if at < 0 || strings.Contains(text[at:], "行的命令没有成功") {
		return err
	}
	return errors.New(strings.TrimSpace(text[at+len(mark):]))
}

func (s *Services) engineVersion(ctx context.Context, step string) (string, error) {
	version, err := s.engineStep(ctx, step)
	if err == nil && !enginePattern.MatchString(version) {
		err = errors.New("无法识别检测引擎版本")
	}
	return version, err
}

func (s *Services) Installed(ctx context.Context) (string, error) {
	return s.engineVersion(ctx, "version")
}
func (s *Services) Prepare(ctx context.Context) (string, error) {
	return s.engineVersion(ctx, "prepare")
}
func (s *Services) Switch(ctx context.Context) error {
	_, err := s.engineStep(ctx, "switch")
	return err
}
func (s *Services) Swap(ctx context.Context) error {
	_, err := s.engineStep(ctx, "swap")
	return err
}
func (s *Services) Running(ctx context.Context) (string, bool) {
	if s.Detecting == nil || s.Config.DataDir == "" {
		return "", false
	}
	return s.Detecting(ctx, s.Config.DataDir)
}
