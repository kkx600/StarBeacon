// 离线镜像入口只接受受限的分析或逐包查看，使用固定程序、输入路径和环境。
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"

	"github.com/kkx600/StarBeacon/internal/packetanalysis"
)

const (
	tshark = "/opt/tshark/bin/tshark"
	sharkd = "/opt/tshark/bin/sharkd"
)

var environment = []string{
	"LANG=C.UTF-8",
	"TZ=UTC0",
	"XDG_CONFIG_HOME=/nonexistent",
	"XDG_CACHE_HOME=/nonexistent",
}

func main() {
	if err := launch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func launch(args []string) error {
	if os.Geteuid() == 0 {
		return errors.New("离线解析器要求非 root 用户")
	}
	if len(args) == 1 && args[0] == "--version" {
		return syscall.Exec(tshark, []string{tshark, "--version"}, environment)
	}
	if err := verifyOfflineNetwork(); err != nil {
		return err
	}
	program, processorSeconds := tshark, uint64(600)
	var command []string
	var inputLimit int64
	switch {
	case len(args) == 1 && args[0] == "protocols":
		command = []string{"-G", "protocols"}
	case len(args) == 2 && args[0] == "analyze":
		var err error
		command, err = packetanalysis.NativeArguments(args[1])
		if err != nil {
			return err
		}
		inputLimit = packetanalysis.MaxInputBytes
	case len(args) == 3 && args[0] == "summarize":
		after, err := strconv.ParseUint(args[2], 10, 32)
		if err != nil {
			return errors.New("摘要起始序号无效")
		}
		if command, err = packetanalysis.NativeSummaryArguments(args[1], uint32(after)); err != nil {
			return err
		}
		inputLimit = packetanalysis.MaxInputBytes
	case len(args) == 1 && args[0] == "browse":
		// 从标准输入逐行接收查询，没有网络监听。
		program, processorSeconds = sharkd, 3600
		command, inputLimit = []string{"-"}, packetanalysis.MaxInputBytes
	case len(args) == 1 && args[0] == "decryption-baseline":
		command, inputLimit = packetanalysis.NativeDecryptionArguments(false), packetanalysis.MaxTLSCaptureBytes
	case len(args) == 1 && args[0] == "decryption-verify":
		info, err := os.Lstat(packetanalysis.EvidenceKeyPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > packetanalysis.MaxTLSKeyBytes {
			return errors.New("案件会话密钥挂载无效")
		}
		command, inputLimit = packetanalysis.NativeDecryptionArguments(true), packetanalysis.MaxTLSCaptureBytes
	default:
		return errors.New("解析器需要受限的离线分析请求")
	}
	if inputLimit > 0 {
		info, err := os.Lstat(packetanalysis.EvidencePath)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 12 || info.Size() > inputLimit {
			return errors.New("离线解析输入缺失或超过大小预算")
		}
	}
	for _, limit := range []struct {
		resource int
		ceiling  uint64
	}{
		{syscall.RLIMIT_AS, 4 << 30},
		{syscall.RLIMIT_CPU, processorSeconds},
		{syscall.RLIMIT_FSIZE, packetanalysis.MaxNativeFileBytes},
		{syscall.RLIMIT_NOFILE, 64},
		{syscall.RLIMIT_CORE, 0},
	} {
		if err := lowerLimit(limit.resource, limit.ceiling); err != nil {
			return errors.New("无法设置离线解析器资源预算")
		}
	}
	return syscall.Exec(program, append([]string{program}, command...), environment)
}

func verifyOfflineNetwork() error {
	devices, err := net.Interfaces()
	if err != nil {
		return errors.New("无法核对离线解析器的网络隔离")
	}
	for _, device := range devices {
		if device.Flags&net.FlagLoopback == 0 {
			return errors.New("离线解析器所在容器仍有非回环网卡")
		}
	}
	return nil
}

func lowerLimit(resource int, ceiling uint64) error {
	var existing syscall.Rlimit
	if err := syscall.Getrlimit(resource, &existing); err != nil {
		return err
	}
	existing.Cur = min(existing.Cur, ceiling)
	existing.Max = min(existing.Max, ceiling)
	return syscall.Setrlimit(resource, &existing)
}
