//go:build linux

package agent

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func captureProcessAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}

// favourCaptureProcess 提高当前线程的调度优先级，随后启动的检测引擎会继承。处理器不足时先保证检测，
// 归档压缩和上送有缓冲，可以稍后完成。服务单元放开了这项限制，没有放开时保持原优先级。
func favourCaptureProcess() { _ = unix.Setpriority(unix.PRIO_PROCESS, 0, -10) }
