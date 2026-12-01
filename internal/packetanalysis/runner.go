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
)

type Parser interface {
	Parse(context.Context, string, string, func(Packet) error) (int, error)
}

// Runner 使用由专用镜像导出的只读根文件系统，同一任务只映射一份冻结输入。
type Runner struct {
	root  string
	bwrap string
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
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command, filter, err := r.command(probe, "", "--version")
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
	return r, nil
}

func (r *Runner) command(ctx context.Context, input string, args ...string) (*exec.Cmd, *os.File, error) {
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
	options = append(options, "--chdir", "/evidence", "--", nativeLauncher)
	cmd := exec.CommandContext(ctx, r.bwrap, append(options, args...)...)
	cmd.Env, cmd.Dir = []string{"LANG=C.UTF-8"}, "/"
	cmd.Stderr, cmd.WaitDelay = io.Discard, 2*time.Second
	cmd.ExtraFiles = []*os.File{filter}
	return cmd, filter, nil
}

func (r *Runner) Parse(ctx context.Context, input, filter string, emit func(Packet) error) (int, error) {
	if _, err := NativeArguments(filter); err != nil {
		return 0, err
	}
	if r == nil || !filepath.IsAbs(input) || emit == nil {
		return 0, ErrIsolation
	}
	info, err := os.Lstat(input)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 12 || info.Size() > MaxInputBytes {
		return 0, ErrIsolation
	}
	ctx, cancel := context.WithTimeout(ctx, MaxRunTime)
	defer cancel()
	cmd, rules, err := r.command(ctx, input, "analyze", filter)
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
	count, readErr := ReadPDML(stdout, MaxPDMLBytes, emit)
	interrupted := ctx.Err()
	if readErr != nil {
		cancel()
	}
	runErr := cmd.Wait()
	if interrupted != nil {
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
