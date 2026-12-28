package packetanalysis

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	nativeLauncher = "/opt/tshark/bin/packet-analysis"
	nativeBrowser  = "/opt/tshark/bin/sharkd"
	MaxRunTime     = 10 * time.Minute
)

var (
	ErrIsolation    = errors.New("固定版本的离线数据包隔离环境不可用")
	ErrNativeFailed = errors.New("离线解析器未完成任务")
	ErrTimeLimit    = fmt.Errorf("离线解析达到时限：%w", context.DeadlineExceeded)
)

type Parser interface {
	Parse(context.Context, string, string, func(Packet) error) (int, error)
}

// Runner 使用由专用镜像导出的只读根文件系统，同一任务只映射一份冻结输入。
type Runner struct {
	root    string
	bwrap   string
	ready   chan struct{}
	browse  bool
	catalog ProtocolCatalog
}

// NewRunner 只核对路径与权限。解析器在 Verify 完成后可用，此前提交的任务等待。
func NewRunner(root string) (*Runner, error) {
	if runtime.GOOS != "linux" || !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return nil, fmt.Errorf("%w：解析器根目录或操作系统无效", ErrIsolation)
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("%w：解析器根目录无法确认", ErrIsolation)
	}
	info, err := os.Stat(canonical)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("%w：解析器根目录可被非所有者写入或不是目录", ErrIsolation)
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil || !filepath.IsAbs(bwrap) {
		return nil, fmt.Errorf("%w：找不到受信的 Bubblewrap 执行路径", ErrIsolation)
	}
	// 逐包查看使用同一版本的常驻解析程序，旧的解析环境没有这个程序。
	_, missing := os.Stat(filepath.Join(canonical, nativeBrowser))
	return &Runner{root: canonical, bwrap: bwrap, ready: make(chan struct{}), browse: missing == nil}, nil
}

// Verify 在隔离环境中启动一次解析器并读取协议目录。首次读取程序库较慢，磁盘繁忙时可能超过一分钟，
// 超时后继续重试，不影响平台其他功能；版本不符或配置有误时返回错误。
func (r *Runner) Verify(ctx context.Context) error {
	for wait := 5 * time.Second; ; wait = min(2*wait, 5*time.Minute) {
		err := r.verify(ctx)
		if err == nil {
			r.catalog = r.nativeCatalog(ctx)
			close(r.ready)
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		slog.Warn("数据包解析环境启动超时，稍后重试", "retry_after", wait.String())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func (r *Runner) verify(ctx context.Context) error {
	probe, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	command, filter, err := r.command(probe, "", nil, "--version")
	if err != nil {
		return err
	}
	defer filter.Close()
	output, err := command.Output()
	if probe.Err() != nil {
		return fmt.Errorf("%w：%w", ErrIsolation, probe.Err())
	}
	if err != nil {
		return fmt.Errorf("%w：离线启动验证失败（%v）", ErrIsolation, err)
	}
	line, _, _ := strings.Cut(string(output), "\n")
	want := "TShark (Wireshark) " + EngineVersion
	if line != want && !strings.HasPrefix(line, want+" ") {
		return fmt.Errorf("%w：TShark 版本不符", ErrIsolation)
	}
	return nil
}

// CanBrowse 说明解析环境是否带有逐包查看程序。
func (r *Runner) CanBrowse() bool { return r != nil && r.browse }

func (r *Runner) Catalog() ProtocolCatalog {
	if r == nil {
		return ProtocolCatalog{State: "unconfigured"}
	}
	select {
	case <-r.ready:
		return r.catalog.clone()
	default:
		return ProtocolCatalog{State: "unavailable"}
	}
}

func (r *Runner) command(ctx context.Context, input string, keylog *os.File, args ...string) (*exec.Cmd, *os.File, error) {
	filter, err := nativeSeccompFilter()
	if err != nil {
		return nil, nil, ErrIsolation
	}
	options := []string{
		"--die-with-parent", "--new-session", "--unshare-all", "--unshare-user",
		"--uid", "65532", "--gid", "65532", "--cap-drop", "ALL", "--clearenv",
		"--ro-bind", r.root, "/", "--proc", "/proc", "--dev", "/dev", "--seccomp", "3",
	}
	if input != "" {
		options = append(options, "--ro-bind", input, EvidencePath)
	}
	if keylog != nil {
		options = append(options, "--ro-bind-data", "4", EvidenceKeyPath)
	}
	options = append(options, "--chdir", "/evidence", "--", nativeLauncher)
	cmd := exec.CommandContext(ctx, r.bwrap, append(options, args...)...)
	cmd.Env, cmd.Dir = []string{"LANG=C.UTF-8"}, "/"
	cmd.Stderr, cmd.WaitDelay = io.Discard, 2*time.Second
	cmd.ExtraFiles = []*os.File{filter}
	if keylog != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, keylog)
	}
	return cmd, filter, nil
}

func (r *Runner) Parse(ctx context.Context, input, filter string, emit func(Packet) error) (int, error) {
	if _, err := NativeArguments(filter); err != nil {
		return 0, err
	}
	return r.parse(ctx, input, nil, MaxPDMLBytes, emit, "analyze", filter)
}

// Summarize 从指定序号之后只读取摘要字段。
func (r *Runner) Summarize(ctx context.Context, input, filter string, after uint32, emit func(Packet) error) (int, error) {
	if _, err := NativeSummaryArguments(filter, after); err != nil {
		return 0, err
	}
	return r.execute(ctx, input, nil, emit, func(output io.Reader) (int, error) { return ReadSummary(output, emit) }, "summarize", filter, strconv.FormatUint(uint64(after), 10))
}

func (r *Runner) parse(ctx context.Context, input string, keys *os.File, outputLimit int64, emit func(Packet) error, args ...string) (int, error) {
	return r.execute(ctx, input, keys, emit, func(output io.Reader) (int, error) { return ReadPDML(output, outputLimit, emit) }, args...)
}

func (r *Runner) execute(ctx context.Context, input string, keys *os.File, emit func(Packet) error, read func(io.Reader) (int, error), args ...string) (int, error) {
	if r == nil || !filepath.IsAbs(input) || emit == nil {
		return 0, ErrIsolation
	}
	info, err := os.Lstat(input)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 12 || info.Size() > MaxInputBytes {
		return 0, ErrIsolation
	}
	select {
	case <-r.ready:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	job := ctx
	ctx, cancel := context.WithTimeout(ctx, MaxRunTime)
	defer cancel()
	cmd, rules, err := r.command(ctx, input, keys, args...)
	if err != nil {
		return 0, err
	}
	defer rules.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, ErrNativeFailed
	}
	if err := cmd.Start(); err != nil {
		return 0, ErrIsolation
	}
	count, readErr := read(stdout)
	interrupted := ctx.Err()
	if readErr != nil {
		cancel()
	}
	runErr := cmd.Wait()
	if interrupted != nil {
		if job.Err() == nil {
			return count, ErrTimeLimit
		}
		return count, interrupted
	}
	if readErr != nil && !errors.Is(readErr, ErrPDMLFormat) {
		return count, readErr
	}
	if err := ctx.Err(); err != nil && readErr == nil {
		return count, err
	}
	if runErr != nil {
		return count, ErrNativeFailed
	}
	return count, readErr
}
