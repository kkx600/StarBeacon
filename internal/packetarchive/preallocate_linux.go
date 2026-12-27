//go:build linux

package packetarchive

import (
	"errors"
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
