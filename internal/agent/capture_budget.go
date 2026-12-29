package agent

import (
	"runtime"
	"sync"

	"github.com/kkx600/StarBeacon/internal/hostmetrics"
)

// captureBudget 是采集各部分按主机规格取用的默认值。全量规则约占 0.8 GB，重载期间加倍，其余部分须在剩下的内存里分配。
type captureBudget struct {
	// Threads 是每个网卡的检测线程，Ring 是每个线程的抓包环包数，RingTotal 是全部线程合计的上限。
	Threads, Ring, RingTotal int
	// 以下为检测引擎的内存上限，模板或用户给出更大的值时保留原值。
	Reassembly, Stream, Flow string
	FlowRows                 int
	// 原包和计量各自的抓包环，按每个网卡计。
	ArchiveMiB, MeterMiB int
	// Prepares 和 Uploads 是同时压缩和同时上传的原包段数。
	Prepares, Uploads int
}

// budgetFor 按内存分三档。4 GB 适合 200 Mbit/s 以内的单网卡，12 GB 以上使用经过 1 Gbit/s 实测的参数。
func budgetFor(memory uint64, processors int) captureBudget {
	b := captureBudget{Threads: 4, Ring: 50_000, RingTotal: 400_000, Reassembly: "1 GiB", Stream: "256 MiB", Flow: "512 MiB", FlowRows: 1 << 18, ArchiveMiB: 256, MeterMiB: 64, Prepares: 6, Uploads: 4}
	switch {
	case memory == 0:
	case memory >= 12<<30:
		// 1 Gbit/s 时重组内存有时超过 1 GiB，用完后部分会话不能完整重组。
		b.Reassembly = "2 GiB"
		// 磁盘或处理器短时繁忙时原包采集会停顿一两秒，1 Gbit/s 下 256 MiB 只够 2 秒。
		b.ArchiveMiB = 512
	case memory >= 6<<30:
		b.RingTotal, b.Reassembly, b.Stream, b.Flow, b.ArchiveMiB, b.Prepares, b.Uploads = 200_000, "512 MiB", "128 MiB", "256 MiB", 128, 2, 2
	default:
		b.Ring, b.RingTotal, b.Reassembly, b.Stream, b.Flow, b.FlowRows = 30_000, 60_000, "256 MiB", "64 MiB", "128 MiB", 1<<16
		// 两条上传通道让一段等待平台确认时，下一段可以继续传。
		b.ArchiveMiB, b.MeterMiB, b.Prepares, b.Uploads = 64, 32, 1, 2
	}
	// 1 Gbit/s 的混合流量需要约 8 个线程，留一半处理器给收包、计量和原包归档。
	b.Threads = min(max(b.Threads, min(processors/2, 16)), max(1, processors))
	// 压缩一段 256 MiB 约需 8 核秒，1 Gbit/s 时每 2 秒产生一段。最多用三分之一的处理器。
	b.Prepares = min(b.Prepares, max(1, processors/3))
	if b.Uploads >= 4 {
		// 每段大部分时间在等平台核验和保存，处理器较多时同时处理更多段。
		b.Uploads = max(b.Uploads, min(processors/2, 8))
	}
	return b
}

var hostBudget = sync.OnceValue(func() captureBudget { return budgetFor(hostmetrics.TotalMemory(), runtime.NumCPU()) })
