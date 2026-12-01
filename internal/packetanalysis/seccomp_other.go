//go:build !linux

package packetanalysis

import "os"

func nativeSeccompFilter() (*os.File, error) {
	return nil, ErrIsolation
}
