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
	// Uploads 是同时封存和上传的原包段数。
	Uploads int
}

// budgetFor 按内存分三档。4 GB 适合 200 Mbit/s 以内的单网卡，12 GB 以上使用经过 1 Gbit/s 实测的参数。
func budgetFor(memory uint64, processors int) captureBudget {
	b := captureBudget{Threads: 4, Ring: 50_000, RingTotal: 400_000, Reassembly: "1 GiB", Stream: "256 MiB", Flow: "512 MiB", FlowRows: 1 << 18, ArchiveMiB: 256, MeterMiB: 64, Uploads: 4}
	switch {
	case memory == 0 || memory >= 12<<30:
	case memory >= 6<<30:
		b.RingTotal, b.Reassembly, b.Stream, b.Flow, b.ArchiveMiB, b.Uploads = 200_000, "512 MiB", "128 MiB", "256 MiB", 128, 2
	default:
		b.Ring, b.RingTotal, b.Reassembly, b.Stream, b.Flow, b.FlowRows = 30_000, 60_000, "256 MiB", "64 MiB", "128 MiB", 1<<16
		// 两条通道让一段等待平台确认时，下一段可以继续压缩。
		b.ArchiveMiB, b.MeterMiB, b.Uploads = 64, 32, 2
	}
	b.Threads = min(b.Threads, max(1, processors))
	return b
}

var hostBudget = sync.OnceValue(func() captureBudget { return budgetFor(hostmetrics.TotalMemory(), runtime.NumCPU()) })
