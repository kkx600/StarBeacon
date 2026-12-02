package packetanalysis

import (
	"encoding/binary"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func privateKeyFile(material []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("starbeacon-session", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, ErrIsolation
	}
	file := os.NewFile(uintptr(fd), "starbeacon-session")
	if n, err := file.Write(material); err != nil || n != len(material) {
		file.Close()
		return nil, ErrIsolation
	}
	if _, err := file.Seek(0, 0); err != nil {
		file.Close()
		return nil, ErrIsolation
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil {
		file.Close()
		return nil, ErrIsolation
	}
	return file, nil
}

// 过滤在 Bubblewrap 完成初始隔离后加载。解析器可以运行普通线程，创建或加入其他命名空间被拒绝。
func nativeSeccompFilter() (*os.File, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, ErrIsolation
	}
	const (
		// 内核 seccomp_data 中系统调用号、架构及第一参数低位的字节偏移。
		call              = 0
		auditArchitecture = 4
		firstArgument     = 16
		namespaceFlags    = unix.CLONE_NEWCGROUP | unix.CLONE_NEWIPC | unix.CLONE_NEWNET | unix.CLONE_NEWNS |
			unix.CLONE_NEWPID | unix.CLONE_NEWUSER | unix.CLONE_NEWUTS
		denied      = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		unsupported = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	)
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	jump := func(value uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: yes, Jf: no, K: value}
	}
	mask := func(value uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: yes, Jf: no, K: value}
	}
	result := func(value uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: value}
	}
	rules := []unix.SockFilter{load(auditArchitecture), jump(arch, 1, 0), result(unix.SECCOMP_RET_KILL_PROCESS), load(call)}
	if runtime.GOARCH == "amd64" {
		// x32 调用与 amd64 有相同的审计架构标识，单独拒绝其调用号。
		rules = append(rules, mask(1<<30, 0, 1), result(unix.SECCOMP_RET_KILL_PROCESS))
	}
	rules = append(rules,
		jump(unix.SYS_UNSHARE, 0, 1), result(denied),
		jump(unix.SYS_SETNS, 0, 1), result(denied),
		// clone3 的参数位于指针中。ENOSYS 允许标准库回退到可核对 flags 的 clone。
		jump(unix.SYS_CLONE3, 0, 1), result(unsupported),
		jump(unix.SYS_CLONE, 0, 3), load(firstArgument), mask(namespaceFlags, 0, 1), result(denied),
		result(unix.SECCOMP_RET_ALLOW),
	)
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	err = binary.Write(write, binary.LittleEndian, rules)
	closeErr := write.Close()
	if err != nil || closeErr != nil {
		_ = read.Close()
		if err != nil {
			return nil, err
		}
		return nil, closeErr
	}
	return read, nil
}
