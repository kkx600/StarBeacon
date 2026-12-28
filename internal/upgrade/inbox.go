package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// 页面不直接执行升级。服务账号只把升级包和请求写入 Inbox，由 systemd 监视到请求后，以部署管理员身份运行升级程序。
// 升级程序不信任 Inbox 中的任何内容：升级包必须有受信任的签名、版本必须更高，回退只能回到上一版本。
const (
	requestName  = "request.json"
	uploadName   = "upload.zip"
	reportName   = "status.json"
	requestLimit = 4096

	ActionApply    = "apply"
	ActionRollback = "rollback"
	// 检测引擎的升级和回退只用于采集器。
	ActionEngine         = "engine"
	ActionEngineRollback = "engine-rollback"
)

var actions = []string{ActionApply, ActionRollback, ActionEngine, ActionEngineRollback}

type Request struct {
	ID         string    `json:"id"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor"`
	SkipBackup bool      `json:"skip_backup,omitempty"`
	Requested  time.Time `json:"requested"`
}

func (r Request) valid() bool {
	return operationID.MatchString(r.ID) && slices.Contains(actions, r.Action) && len(r.Actor) <= 128
}

// Summary 是上传后、升级前显示给管理员核对的内容。
type Summary struct {
	Product        string    `json:"product"`
	Kind           string    `json:"kind"`
	Version        string    `json:"version"`
	Commit         string    `json:"commit"`
	Arch           string    `json:"arch"`
	BuiltAt        time.Time `json:"built_at"`
	BaseVersion    string    `json:"base_version,omitempty"`
	Size           int64     `json:"size"`
	Changed        int       `json:"changed"`
	DatabaseSchema int       `json:"database_schema,omitempty"`
	Signed         bool      `json:"signed"`
}

func (p *Package) Summary() Summary {
	m := p.Manifest
	out := Summary{Product: m.Product, Kind: m.Kind, Version: m.Version, Commit: m.Commit, Arch: m.Arch, BuiltAt: m.BuiltAt, Size: p.Size, Changed: len(m.Changes), DatabaseSchema: m.DatabaseSchema, Signed: p.Signed}
	if m.Base != nil {
		out.BaseVersion = m.Base.Version
	}
	return out
}

// Desk 供服务进程使用：保存上传、提交请求、读取状态。
type Desk struct {
	Inbox     string
	Report    string
	PublicKey string
}

// Enabled 表示这台主机装有升级服务。没有时页面只显示版本，不提供升级操作。
func (d Desk) Enabled() bool { return d.Inbox != "" && d.Report != "" && d.PublicKey != "" }

// Receive 保存上传内容并核对签名，不合格的包不会留在磁盘上。
func (d Desk) Receive(ctx context.Context, product string, body io.Reader) (Summary, error) {
	key, err := LoadPublicKey(d.PublicKey)
	if err != nil {
		return Summary{}, err
	}
	if err := os.MkdirAll(d.Inbox, 0700); err != nil {
		return Summary{}, err
	}
	if pending, err := d.pending(); err != nil || pending {
		return Summary{}, errors.Join(err, ErrBusy)
	}
	file, err := os.CreateTemp(d.Inbox, ".receiving-")
	if err != nil {
		return Summary{}, err
	}
	defer os.Remove(file.Name())
	size, err := io.Copy(file, io.LimitReader(contextReader{ctx, body}, MaxPackageBytes+1))
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return Summary{}, err
	}
	if size > MaxPackageBytes {
		return Summary{}, fmt.Errorf("升级包不能超过 %d MB", MaxPackageBytes>>20)
	}
	p, err := Open(file.Name(), key)
	if err != nil {
		return Summary{}, err
	}
	defer p.Close()
	if p.Manifest.Product != product {
		return Summary{}, fmt.Errorf("这是%s的升级包", productName(p.Manifest.Product))
	}
	return p.Summary(), os.Rename(file.Name(), filepath.Join(d.Inbox, uploadName))
}

type contextReader struct {
	context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// Uploaded 返回已经上传、等待升级的包。
func (d Desk) Uploaded() (Summary, error) {
	key, err := LoadPublicKey(d.PublicKey)
	if err != nil {
		return Summary{}, err
	}
	p, err := Open(filepath.Join(d.Inbox, uploadName), key)
	if err != nil {
		return Summary{}, err
	}
	defer p.Close()
	return p.Summary(), nil
}

// OpenUploaded 打开已经上传的包，用于转发给采集器。文件在核对之后读取，采集器会再次核对签名。
func (d Desk) OpenUploaded() (*os.File, Summary, error) {
	summary, err := d.Uploaded()
	if err != nil {
		return nil, summary, err
	}
	file, err := os.OpenFile(filepath.Join(d.Inbox, uploadName), os.O_RDONLY|unix.O_NOFOLLOW, 0)
	return file, summary, err
}

// Discard 删除已经上传但不再使用的包。
func (d Desk) Discard() error {
	if pending, err := d.pending(); err != nil || pending {
		return errors.Join(err, ErrBusy)
	}
	if err := os.Remove(filepath.Join(d.Inbox, uploadName)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (d Desk) pending() (bool, error) {
	_, err := os.Lstat(filepath.Join(d.Inbox, requestName))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Submit 提交升级或回退。升级服务取走请求之前，不接受第二个请求。
func (d Desk) Submit(request Request) error {
	if !request.valid() {
		return errors.New("升级请求无效")
	}
	// 升级检测引擎和回退不需要先上传，目录可能还没有建立。
	if err := os.MkdirAll(d.Inbox, 0700); err != nil {
		return err
	}
	if pending, err := d.pending(); err != nil || pending {
		return errors.Join(err, ErrBusy)
	}
	return writeJSON(filepath.Join(d.Inbox, requestName), request, 0600)
}

// Status 读取升级服务写出的状态。还没有运行过升级时返回空状态。
func (d Desk) Status() (State, bool, error) {
	var s State
	raw, err := os.ReadFile(filepath.Join(d.Report, reportName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return s, false, err
	}
	if err == nil && (len(raw) > 1<<20 || json.Unmarshal(raw, &s) != nil) {
		return s, false, errors.New("升级状态无法读取")
	}
	pending, err := d.pending()
	return s, pending, err
}

// Publish 把状态写到页面可以读取的位置。
func Publish(directory string, s State) error {
	if err := os.MkdirAll(directory, 0755); err != nil {
		return err
	}
	return writeJSON(filepath.Join(directory, reportName), s, 0644)
}

// Serve 处理一次页面请求，由升级服务以部署管理员身份运行。
func (m *Manager) Serve(ctx context.Context, c Config) error {
	key, err := LoadPublicKey(c.PublicKey)
	if err != nil {
		return err
	}
	// 上级目录归服务账号所有。限定在其中打开，链接指向别处时直接失败。
	parent, err := os.OpenRoot(filepath.Dir(c.Inbox))
	if err != nil {
		return err
	}
	defer parent.Close()
	inbox, err := parent.OpenRoot(filepath.Base(c.Inbox))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer inbox.Close()
	request, err := takeRequest(inbox)
	if err != nil || request == nil {
		return err
	}
	options := Options{ID: request.ID, Actor: request.Actor, SkipBackup: request.SkipBackup}
	switch request.Action {
	case ActionRollback:
		_, err = m.Rollback(ctx, options)
		return m.explain(err)
	case ActionEngine:
		_, err = m.UpgradeEngine(ctx, options)
		return m.explain(err)
	case ActionEngineRollback:
		_, err = m.RollbackEngine(ctx, options)
		return m.explain(err)
	}
	// 升级包在读取期间仍可能被改写，因此先复制到只有部署管理员可写的目录，再核对和使用这一份。
	private, err := m.adopt(inbox)
	if err != nil {
		return m.explain(err)
	}
	defer os.Remove(private)
	p, err := Open(private, key)
	if err != nil {
		return m.explain(err)
	}
	defer p.Close()
	if _, err = m.Apply(ctx, p, options); err == nil {
		_ = inbox.Remove(uploadName)
	}
	return m.explain(err)
}

func takeRequest(inbox *os.Root) (*Request, error) {
	file, err := inbox.OpenFile(requestName, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, requestLimit+1))
	// 先取走再执行：请求只执行一次，执行失败由页面重新提交。
	if err = errors.Join(err, file.Close(), inbox.Remove(requestName)); err != nil {
		return nil, err
	}
	var request Request
	if len(raw) > requestLimit || json.Unmarshal(raw, &request) != nil || !request.valid() {
		return nil, errors.New("升级请求无效")
	}
	return &request, nil
}

func (m *Manager) adopt(inbox *os.Root) (string, error) {
	source, err := inbox.OpenFile(uploadName, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("没有找到已上传的升级包，请重新上传")
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxPackageBytes {
		return "", ErrPackage
	}
	target, err := os.CreateTemp(m.Root, ".package-")
	if err != nil {
		return "", err
	}
	_, err = io.Copy(target, io.LimitReader(source, MaxPackageBytes))
	if err = errors.Join(err, target.Sync(), target.Close()); err != nil {
		os.Remove(target.Name())
		return "", err
	}
	return target.Name(), nil
}

var hiddenPath = regexp.MustCompile(`(/[A-Za-z0-9._-]+){3,}`)

// explain 把没有进入升级过程的失败也写入状态，页面不会一直停在“等待升级”。
func (m *Manager) explain(cause error) error {
	if cause == nil {
		return nil
	}
	s, err := m.State()
	if err != nil {
		return errors.Join(cause, err)
	}
	if s.Operation == nil || s.Operation.Finished == nil || s.Operation.Message != cause.Error() {
		if s.Operation != nil && s.Operation.Finished == nil {
			return cause
		}
		now := m.now()
		refused := Operation{ID: "refused_" + fmt.Sprint(now.UnixNano()), Kind: KindUpgrade, Phase: PhaseFailed, Started: now, Finished: &now, Message: hiddenPath.ReplaceAllString(cause.Error(), "…")}
		s.Operation, s.History = &refused, append([]Operation{refused}, s.History...)
		s.History = s.History[:min(len(s.History), historyLimit)]
		return errors.Join(cause, m.save(&s))
	}
	return cause
}
