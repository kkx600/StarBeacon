package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	KindInstall  = "install"
	KindUpgrade  = "upgrade"
	KindRollback = "rollback"

	// 升级过程的各个阶段，页面据此显示进度。
	PhasePreparing = "preparing"
	PhaseBackup    = "backup"
	PhaseStopping  = "stopping"
	PhaseMigrating = "migrating"
	PhaseStarting  = "starting"
	PhaseChecking  = "checking"
	PhaseRestoring = "restoring"
	PhaseDone      = "done"
	PhaseRestored  = "restored"
	PhaseFailed    = "failed"
	PhaseStuck     = "stuck"

	// historyLimit 是保留的升级记录数，releaseLimit 是除当前和上一版本外保留的程序目录数。
	historyLimit = 50
	releaseLimit = 1
	stateName    = "state.json"
	currentName  = "current"
)

var (
	ErrBusy        = errors.New("另一项升级正在进行")
	ErrNotNewer    = errors.New("升级包的版本不高于当前版本")
	ErrNoPrevious  = errors.New("没有可以回退的版本")
	ErrInterrupted = errors.New("上一次升级没有完成，需要先恢复")

	operationID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{7,63}$`)
)

// Release 指向一个已经安装的版本目录。
type Release struct {
	Label          string `json:"label"`
	Version        string `json:"version"`
	Commit         string `json:"commit"`
	DatabaseSchema int    `json:"database_schema,omitempty"`
}

func released(m Manifest) Release {
	return Release{Label: m.Label(), Version: m.Version, Commit: m.Commit, DatabaseSchema: m.DatabaseSchema}
}

type Operation struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	Phase    string     `json:"phase"`
	From     *Release   `json:"from,omitempty"`
	To       *Release   `json:"to,omitempty"`
	Actor    string     `json:"actor,omitempty"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	// Migrated 表示数据库结构可能已经改为目标版本，还原时需要退回。
	Migrated bool   `json:"migrated,omitempty"`
	Backup   string `json:"backup,omitempty"`
	Message  string `json:"message,omitempty"`
	// EngineFrom 与 EngineTo 只用于检测引擎的升级。Detecting 表示开始前引擎正在检测，完成后也必须在检测。
	EngineFrom string `json:"engine_from,omitempty"`
	EngineTo   string `json:"engine_to,omitempty"`
	Detecting  bool   `json:"detecting,omitempty"`
}

// State 保存在程序目录旁边，由部署管理员所有；页面读取它的副本。
type State struct {
	SchemaVersion int      `json:"schema_version"`
	Product       string   `json:"product"`
	Mode          string   `json:"mode"`
	Current       *Release `json:"current,omitempty"`
	Previous      *Release `json:"previous,omitempty"`
	// Engine 在升级过检测引擎之后才有内容。
	Engine    *EngineState `json:"engine,omitempty"`
	Operation *Operation   `json:"operation,omitempty"`
	History   []Operation  `json:"history,omitempty"`
	KeyID     string       `json:"key_id,omitempty"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// Runtime 负责实际的服务。directory 总是某个版本的程序目录。
type Runtime interface {
	// Backup 在停机前备份，返回备份位置；没有需要备份的内容时返回空。
	Backup(ctx context.Context, directory, name string) (string, error)
	Stop(ctx context.Context) error
	// Guard 在服务停止后核对数据可以安全切换。
	Guard(ctx context.Context) error
	// Migrate 使用 directory 中的程序把数据库结构调整到 schema。
	Migrate(ctx context.Context, directory string, schema int) error
	Start(ctx context.Context, directory string) error
	// Check 确认正在运行的就是这个版本并且已经就绪。
	Check(ctx context.Context, release Release) error
}

type Manager struct {
	Product string
	Mode    string
	Root    string
	KeyID   string
	Runtime Runtime
	// Engine 只在采集器上提供。EngineWait 是等待引擎装载规则并开始检测的最长时间。
	Engine     Engine
	EngineWait time.Duration
	// Report 在状态变化后调用，用来更新页面可以读取的副本。
	Report func(State)
	// Now 只影响记录中的时间。
	Now func() time.Time
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC().Truncate(time.Second)
}

func (m *Manager) Releases() string { return filepath.Join(m.Root, "releases") }

// Current 返回正在使用的程序目录，没有安装时为空。
func (m *Manager) Current(s State) string {
	if s.Current == nil {
		return ""
	}
	return filepath.Join(m.Releases(), s.Current.Label)
}

// Lock 保证同一台主机上只有一项升级。目录和状态必须由部署管理员所有。
func (m *Manager) Lock() (release func(), err error) {
	if !filepath.IsAbs(m.Root) || filepath.Clean(m.Root) != m.Root || m.Root == "/" {
		return nil, errors.New("程序目录必须是绝对路径")
	}
	for _, directory := range []string{m.Root, m.Releases()} {
		if err := os.MkdirAll(directory, 0755); err != nil {
			return nil, err
		}
		if err := owned(directory); err != nil {
			return nil, err
		}
	}
	file, err := os.OpenFile(filepath.Join(m.Root, ".lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, ErrBusy
	}
	return func() { file.Close() }, nil
}

func owned(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s 必须由当前管理员所有，并且其他用户不能写入", directory)
	}
	return nil
}

func (m *Manager) State() (State, error) {
	s := State{SchemaVersion: 1, Product: m.Product, Mode: m.Mode, KeyID: m.KeyID}
	raw, err := os.ReadFile(filepath.Join(m.Root, stateName))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	var stored State
	if json.Unmarshal(raw, &stored) != nil || stored.SchemaVersion != 1 || stored.Product != m.Product {
		return s, errors.New("升级状态文件已损坏")
	}
	stored.Mode, stored.KeyID = m.Mode, m.KeyID
	return stored, nil
}

func (m *Manager) save(s *State) error {
	s.UpdatedAt = m.now()
	if err := writeJSON(filepath.Join(m.Root, stateName), s, 0644); err != nil {
		return err
	}
	if m.Report != nil {
		m.Report(*s)
	}
	return nil
}

func writeJSON(name string, value any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(value, "", " ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(name), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(append(raw, '\n'))
	if err = errors.Join(err, temporary.Chmod(mode), temporary.Sync(), temporary.Close()); err != nil {
		return err
	}
	if err = os.Rename(temporary.Name(), name); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(name))
}

type Options struct {
	ID    string
	Actor string
	// SkipBackup 由管理员明确选择，表示已经自行备份。
	SkipBackup bool
	// AllowOlder 允许安装更低或相同的版本，只在本机命令行提供。
	AllowOlder bool
}

func (o Options) valid() bool { return operationID.MatchString(o.ID) && len(o.Actor) <= 128 }

// Apply 安装或升级到包中的版本。返回错误时服务已经还原到原来的版本，除非阶段为 stuck。
func (m *Manager) Apply(ctx context.Context, p *Package, options Options) (State, error) {
	s, err := m.ready(options)
	if err != nil {
		return s, err
	}
	if p.Manifest.Product != m.Product {
		return s, fmt.Errorf("这是%s的升级包", productName(p.Manifest.Product))
	}
	target := released(p.Manifest)
	kind := KindInstall
	if s.Current != nil {
		kind = KindUpgrade
		if s.Current.Label == target.Label {
			return s, fmt.Errorf("当前已经是 %s", target.Version)
		}
		if !options.AllowOlder && Compare(target.Version, s.Current.Version) <= 0 {
			return s, fmt.Errorf("%w：升级包 %s，当前 %s", ErrNotNewer, target.Version, s.Current.Version)
		}
	}
	s.Operation = &Operation{ID: options.ID, Kind: kind, Phase: PhasePreparing, From: s.Current, To: &target, Actor: options.Actor, Started: m.now()}
	if err := m.save(&s); err != nil {
		return s, err
	}
	// 展开和核对都在停机之前完成，这一步失败不影响正在运行的服务。
	if _, err := p.Stage(ctx, m.Releases(), m.Current(s)); err != nil {
		return m.abandon(s, err)
	}
	return m.change(ctx, s, target, options)
}

// Rollback 回到上一个版本。数据库结构由当前版本的程序退回。
func (m *Manager) Rollback(ctx context.Context, options Options) (State, error) {
	s, err := m.ready(options)
	if err != nil {
		return s, err
	}
	if s.Current == nil || s.Previous == nil {
		return s, ErrNoPrevious
	}
	target := *s.Previous
	s.Operation = &Operation{ID: options.ID, Kind: KindRollback, Phase: PhasePreparing, From: s.Current, To: &target, Actor: options.Actor, Started: m.now()}
	if err := m.save(&s); err != nil {
		return s, err
	}
	if err := m.intact(ctx, target); err != nil {
		return m.abandon(s, fmt.Errorf("上一版本的程序不完整：%w", err))
	}
	return m.change(ctx, s, target, options)
}

func (m *Manager) ready(options Options) (State, error) {
	s, err := m.State()
	if err != nil {
		return s, err
	}
	if !options.valid() {
		return s, errors.New("升级请求编号无效")
	}
	if s.Operation != nil && s.Operation.Finished == nil {
		return s, ErrInterrupted
	}
	return s, nil
}

func (m *Manager) intact(ctx context.Context, release Release) error {
	directory := filepath.Join(m.Releases(), release.Label)
	manifest, err := Installed(directory)
	if err != nil {
		return err
	}
	return verifyTree(ctx, directory, manifest)
}

func (m *Manager) change(ctx context.Context, s State, target Release, options Options) (State, error) {
	from := s.Current
	if from != nil && !options.SkipBackup {
		if err := m.phase(&s, PhaseBackup); err != nil {
			return s, err
		}
		backup, err := m.Runtime.Backup(ctx, m.Current(s), s.Operation.ID)
		if err != nil {
			return m.abandon(s, fmt.Errorf("升级前备份失败：%w", err))
		}
		s.Operation.Backup = backup
	}
	if err := m.phase(&s, PhaseStopping); err != nil {
		return s, err
	}
	// 从这里开始服务会中断。命令行退出或连接断开不能让服务停在一半。
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
	defer cancel()
	if err := m.Runtime.Stop(ctx); err != nil {
		return m.restore(ctx, s, fmt.Errorf("停止服务失败：%w", err))
	}
	if err := m.Runtime.Guard(ctx); err != nil {
		return m.restore(ctx, s, err)
	}
	if from == nil || from.DatabaseSchema != target.DatabaseSchema {
		s.Operation.Migrated = true
		if err := m.phase(&s, PhaseMigrating); err != nil {
			return m.restore(ctx, s, err)
		}
		// 结构只能由认识它的程序退回，所以降低编号时使用当前版本，提高编号时使用目标版本。
		directory := filepath.Join(m.Releases(), target.Label)
		if from != nil && from.DatabaseSchema > target.DatabaseSchema {
			directory = m.Current(s)
		}
		if err := m.Runtime.Migrate(ctx, directory, target.DatabaseSchema); err != nil {
			return m.restore(ctx, s, fmt.Errorf("数据库迁移失败：%w", err))
		}
	}
	if err := m.phase(&s, PhaseStarting); err != nil {
		return m.restore(ctx, s, err)
	}
	if err := m.activate(ctx, target); err != nil {
		return m.restore(ctx, s, err)
	}
	if err := m.phase(&s, PhaseChecking); err != nil {
		return m.restore(ctx, s, err)
	}
	if err := m.Runtime.Check(ctx, target); err != nil {
		return m.restore(ctx, s, fmt.Errorf("新版本没有正常运行：%w", err))
	}
	if s.Previous = from; s.Operation.Kind == KindRollback {
		// 回退后不再保留更新的版本作为“上一版本”，避免来回切换时弄错方向。
		s.Previous = nil
	}
	s.Current = &target
	if err := m.finish(&s, PhaseDone, ""); err != nil {
		return s, err
	}
	m.prune(s)
	return s, nil
}

func (m *Manager) activate(ctx context.Context, release Release) error {
	if err := m.point(release.Label); err != nil {
		return err
	}
	if err := m.Runtime.Start(ctx, filepath.Join(m.Releases(), release.Label)); err != nil {
		return fmt.Errorf("启动服务失败：%w", err)
	}
	return nil
}

// point 原子地切换 current 链接。
func (m *Manager) point(label string) error {
	temporary := filepath.Join(m.Root, ".next")
	if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(filepath.Join("releases", label), temporary); err != nil {
		return err
	}
	if err := os.Rename(temporary, filepath.Join(m.Root, currentName)); err != nil {
		return err
	}
	return syncDirectory(m.Root)
}

func (m *Manager) phase(s *State, phase string) error {
	s.Operation.Phase = phase
	return m.save(s)
}

func (m *Manager) finish(s *State, phase, message string) error {
	now := m.now()
	s.Operation.Phase, s.Operation.Finished, s.Operation.Message = phase, &now, message
	s.History = append([]Operation{*s.Operation}, s.History...)
	s.History = s.History[:min(len(s.History), historyLimit)]
	return m.save(s)
}

// abandon 用于停机之前的失败，正在运行的服务没有受到影响。
func (m *Manager) abandon(s State, cause error) (State, error) {
	return s, errors.Join(cause, m.finish(&s, PhaseFailed, cause.Error()))
}

// restore 回到升级之前的版本。每一步都要成功，否则标记为 stuck 等待管理员处理，不假装已经恢复。
func (m *Manager) restore(ctx context.Context, s State, cause error) (State, error) {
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
	from := s.Operation.From
	if from == nil {
		// 首次安装失败时没有可以恢复的版本，只撤销程序链接，数据保持原样。
		if err := os.Remove(filepath.Join(m.Root, currentName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return stuck("撤销程序链接失败", err)
		}
		return s, errors.Join(cause, m.finish(&s, PhaseFailed, cause.Error()))
	}
	if s.Operation.Migrated && from.DatabaseSchema != s.Operation.To.DatabaseSchema {
		newer := s.Operation.To.Label
		if from.DatabaseSchema > s.Operation.To.DatabaseSchema {
			newer = from.Label
		}
		if err := m.Runtime.Migrate(ctx, filepath.Join(m.Releases(), newer), from.DatabaseSchema); err != nil {
			return stuck("退回数据库结构失败", err)
		}
	}
	if err := m.intact(ctx, *from); err != nil {
		return stuck("原版本的程序不完整", err)
	}
	if err := m.activate(ctx, *from); err != nil {
		return stuck("启动原版本失败", err)
	}
	if err := m.Runtime.Check(ctx, *from); err != nil {
		return stuck("原版本没有正常运行", err)
	}
	return s, errors.Join(cause, m.finish(&s, PhaseRestored, cause.Error()))
}

// Recover 处理主机断电等原因中断的升级，回到升级之前的版本。没有中断时什么也不做。
func (m *Manager) Recover(ctx context.Context) (State, error) {
	s, err := m.State()
	if err != nil || s.Operation == nil || s.Operation.Finished != nil {
		return s, err
	}
	if s.Operation.Phase == PhasePreparing || s.Operation.Phase == PhaseBackup {
		s, _ = m.abandon(s, errors.New("升级在准备阶段中断，服务没有变化"))
		return s, nil
	}
	if s.Operation.Kind == KindEngine || s.Operation.Kind == KindEngineRollback {
		if m.Engine == nil {
			return s, ErrInterrupted
		}
		s, _ = m.restoreEngine(ctx, s, errors.New("升级过程被中断"))
	} else {
		s, _ = m.restore(ctx, s, errors.New("升级过程被中断"))
	}
	if s.Operation.Phase == PhaseStuck {
		return s, errors.New(s.Operation.Message)
	}
	return s, nil
}

// prune 删除更早的程序目录，保留当前、上一版本和最近的一个。
func (m *Manager) prune(s State) {
	keep := map[string]bool{}
	for _, release := range []*Release{s.Current, s.Previous} {
		if release != nil {
			keep[release.Label] = true
		}
	}
	entries, err := os.ReadDir(m.Releases())
	if err != nil {
		return
	}
	type candidate struct {
		name string
		at   time.Time
	}
	var old []candidate
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && entry.IsDir() && !keep[entry.Name()] {
			old = append(old, candidate{entry.Name(), info.ModTime()})
		}
	}
	slices.SortFunc(old, func(a, b candidate) int { return b.at.Compare(a.at) })
	for i, item := range old {
		if i >= releaseLimit || strings.HasPrefix(item.name, ".") {
			_ = os.RemoveAll(filepath.Join(m.Releases(), item.name))
		}
	}
}

func productName(product string) string {
	if product == ProductCollector {
		return "采集器"
	}
	return "平台"
}
