package hostmetrics

import (
	"os"
	"runtime/debug"

	"github.com/shirou/gopsutil/v4/mem"
)

// TotalMemory 返回主机内存字节数，读取不到时返回 0。
func TotalMemory() uint64 {
	if stat, err := mem.VirtualMemory(); err == nil {
		return stat.Total
	}
	return 0
}

// LimitMemory 把程序的内存目标设为主机内存的 1/share，但不低于 floor。接近目标时更频繁地回收，不会因此拒绝分配。
// 已经用 GOMEMLIMIT 指定时不改动。
func LimitMemory(share uint64, floor int64) {
	if total := TotalMemory(); os.Getenv("GOMEMLIMIT") == "" && total > 0 && share > 0 {
		debug.SetMemoryLimit(max(int64(total/share), floor))
	}
}
