//go:build linux

package packetarchive

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func preallocateCapture(file *os.File, bytes int64) error {
	// fallocate 被信号打断时不会自动重启，Go 运行时的抢占信号也会触发。
	err := error(unix.EINTR)
	for errors.Is(err, unix.EINTR) {
		err = unix.Fallocate(int(file.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, bytes)
	}
	switch {
	case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS):
		return nil
	case errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return ErrQuota
	default:
		return err
	}
}

// writebackBytes 是原包每次通知内核开始落盘的数据量。
const writebackBytes = 4 << 20

// steadyFile 让原包持续落盘。原包每秒刷盘一次，数据攒到那时才写出会占满磁盘，
// 同一块盘上的事件队列要等它写完，1 Gbit/s 时单次提交会等上半秒。
type steadyFile struct {
	file             *os.File
	fd               int
	written, started int64
}

func steadyWrites(file *os.File) io.Writer { return &steadyFile{file: file, fd: int(file.Fd())} }

func (f *steadyFile) Write(p []byte) (int, error) {
	n, err := f.file.Write(p)
	if f.written += int64(n); f.written-f.started >= writebackBytes {
		// 只是提前开始写出，持久性仍由定时刷盘保证。文件系统不支持时忽略。
		_ = unix.SyncFileRange(f.fd, f.started, f.written-f.started, unix.SYNC_FILE_RANGE_WRITE)
		f.started = f.written
	}
	return n, err
}
