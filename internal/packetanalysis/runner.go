package packetanalysis

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	catalog ProtocolCatalog
}

func NewRunner(ctx context.Context, root string) (*Runner, error) {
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
	r := &Runner{root: canonical, bwrap: bwrap}
	// 首次读取解析器的程序库较慢，磁盘繁忙时可能超过数秒。配置有误会立即返回，不受这个时限影响。
	probe, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	command, filter, err := r.command(probe, "", nil, "--version")
	if err != nil {
		return nil, err
	}
	defer filter.Close()
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("%w：离线启动验证失败（%v）", ErrIsolation, err)
	}
	line, _, _ := strings.Cut(string(output), "\n")
	want := "TShark (Wireshark) " + EngineVersion
	if line != want && !strings.HasPrefix(line, want+" ") {
		return nil, fmt.Errorf("%w：TShark 版本不符", ErrIsolation)
	}
	r.catalog = r.nativeCatalog(ctx)
	return r, nil
}

func (r *Runner) Catalog() ProtocolCatalog {
	if r == nil {
		return ProtocolCatalog{State: "unconfigured"}
	}
	return r.catalog.clone()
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
