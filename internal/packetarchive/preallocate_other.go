//go:build !linux

package packetarchive

import (
	"io"
	"os"
)

func preallocateCapture(_ *os.File, _ int64) error { return nil }

func steadyWrites(file *os.File) io.Writer { return file }
