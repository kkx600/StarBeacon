// Package hostmetrics 采集探针主机的运行数据：处理器、内存、磁盘、关键进程和每个网卡的速率。
package hostmetrics

import (
	"cmp"
	"context"
	"math"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	psnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

const (
	// Interval 是采样间隔，也是实时曲线的分辨率。
	Interval = 5 * time.Second
	// MaxInterfaces 限制单条样本的大小，虚拟网卡很多的主机按流量保留较大的部分。
	MaxInterfaces = 16
	liveSamples   = 720  // 一小时
	minuteSamples = 1440 // 一天
)

// Interface 的速率是采样区间的平均值，单位为比特每秒和包每秒。
type Interface struct {
	Name      string  `json:"name"`
	RXBits    float64 `json:"rx_bps"`
	TXBits    float64 `json:"tx_bps"`
	RXPackets float64 `json:"rx_pps"`
	TXPackets float64 `json:"tx_pps"`
	RXDropped float64 `json:"rx_drop_pps"`
	RXPeak    float64 `json:"rx_peak_bps"`
}

type Process struct {
	CPU    float64 `json:"cpu_percent"` // 单个处理器核心为 100
	Memory uint64  `json:"memory_bytes"`
}

// Sample 描述一个采样区间，At 为区间结束时刻。
type Sample struct {
	At          time.Time   `json:"at"`
	Seconds     int         `json:"seconds"`
	CPU         float64     `json:"cpu_percent"`
	Cores       int         `json:"cores"`
	Load        float64     `json:"load1"`
	MemoryUsed  uint64      `json:"memory_used"`
	MemoryTotal uint64      `json:"memory_total"`
	DiskUsed    uint64      `json:"disk_used"`
	DiskTotal   uint64      `json:"disk_total"`
	Agent       *Process    `json:"agent,omitempty"`
	Engine      *Process    `json:"engine,omitempty"`
	Interfaces  []Interface `json:"interfaces"`
}

// Valid 拒绝超出物理含义或数量上限的样本。
func (s Sample) Valid(now time.Time) bool {
	finite := func(values ...float64) bool {
		return !slices.ContainsFunc(values, func(v float64) bool { return math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1e15 })
	}
	if s.At.IsZero() || s.At.After(now.Add(5*time.Minute)) || s.Seconds < 1 || s.Seconds > 60 || s.CPU > 100.5 || !finite(s.CPU, s.Load) ||
		s.Cores < 0 || s.Cores > 4096 || s.MemoryUsed > s.MemoryTotal || s.DiskUsed > s.DiskTotal || len(s.Interfaces) > MaxInterfaces {
		return false
	}
	for _, p := range []*Process{s.Agent, s.Engine} {
		if p != nil && !finite(p.CPU) {
			return false
		}
	}
	names := map[string]bool{}
	for _, i := range s.Interfaces {
		if len(i.Name) < 1 || len(i.Name) > 15 || names[i.Name] || !finite(i.RXBits, i.TXBits, i.RXPackets, i.TXPackets, i.RXDropped, i.RXPeak) {
			return false
		}
		names[i.Name] = true
	}
	return true
}

type counters struct {
	at         time.Time
	busy, all  float64
	processes  map[int32]float64
	interfaces map[string]psnet.IOCountersStat
}

// Collector 在内存中保留最近一小时的 5 秒样本和一天的分钟样本，重启后重新积累。
type Collector struct {
	Path string
	// Engine 返回检测引擎的进程号，未运行时为 0。
	Engine func() int

	mu           sync.RWMutex
	previous     counters
	live         []Sample
	minutes      []Sample
	pending      []Sample // 当前分钟内的样本
	acknowledged time.Time
}

func (c *Collector) Run(ctx context.Context, self int) {
	c.collect(ctx, self, time.Now())
	ticker := time.NewTicker(Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			c.collect(ctx, self, now)
		}
	}
}

func (c *Collector) collect(ctx context.Context, self int, now time.Time) {
	current := counters{at: now, processes: map[int32]float64{}, interfaces: map[string]psnet.IOCountersStat{}}
	sample := Sample{At: now.UTC().Truncate(time.Second), Interfaces: []Interface{}}
	if times, err := cpu.TimesWithContext(ctx, false); err == nil && len(times) == 1 {
		t := times[0]
		// 虚拟机的 guest 时间已计入 user。
		current.all = t.User + t.System + t.Idle + t.Nice + t.Iowait + t.Irq + t.Softirq + t.Steal
		current.busy = current.all - t.Idle - t.Iowait
	}
	sample.Cores, _ = cpu.CountsWithContext(ctx, true)
	if v, err := load.AvgWithContext(ctx); err == nil {
		sample.Load = round(v.Load1)
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		sample.MemoryUsed, sample.MemoryTotal = min(v.Used, v.Total), v.Total
	}
	if v, err := disk.UsageWithContext(ctx, filepath.Dir(c.Path)); err == nil {
		sample.DiskUsed, sample.DiskTotal = min(v.Used, v.Total), v.Total
	}
	if values, err := psnet.IOCountersWithContext(ctx, true); err == nil {
		for _, v := range values {
			if v.Name != "lo" {
				current.interfaces[v.Name] = v
			}
		}
	}
	engine := 0
	if c.Engine != nil {
		engine = c.Engine()
	}
	memory := map[int32]uint64{}
	for _, pid := range []int{self, engine} {
		if pid <= 0 {
			continue
		}
		if p, err := process.NewProcessWithContext(ctx, int32(pid)); err == nil {
			if t, err := p.TimesWithContext(ctx); err == nil {
				current.processes[int32(pid)] = t.User + t.System
			}
			if m, err := p.MemoryInfoWithContext(ctx); err == nil {
				memory[int32(pid)] = m.RSS
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	previous := c.previous
	c.previous = current
	elapsed := current.at.Sub(previous.at).Seconds()
	if previous.at.IsZero() || elapsed < 0.5 {
		return
	}
	sample.Seconds = max(1, min(60, int(math.Round(elapsed))))
	if all := current.all - previous.all; all > 0 {
		sample.CPU = round(min(100, max(0, 100*(current.busy-previous.busy)/all)))
	}
	usage := func(pid int) *Process {
		after, ok := current.processes[int32(pid)]
		if !ok {
			return nil
		}
		value := &Process{Memory: memory[int32(pid)]}
		if before, seen := previous.processes[int32(pid)]; seen && after >= before {
			value.CPU = round(100 * (after - before) / elapsed)
		}
		return value
	}
	sample.Agent, sample.Engine = usage(self), usage(engine)
	for name, after := range current.interfaces {
		before, seen := previous.interfaces[name]
		if !seen {
			continue
		}
		rate := func(after, before uint64, scale float64) float64 {
			if after < before { // 计数器重置
				return 0
			}
			return round(scale * float64(after-before) / elapsed)
		}
		row := Interface{Name: name, RXBits: rate(after.BytesRecv, before.BytesRecv, 8), TXBits: rate(after.BytesSent, before.BytesSent, 8),
			RXPackets: rate(after.PacketsRecv, before.PacketsRecv, 1), TXPackets: rate(after.PacketsSent, before.PacketsSent, 1), RXDropped: rate(after.Dropin, before.Dropin, 1)}
		row.RXPeak = row.RXBits
		sample.Interfaces = append(sample.Interfaces, row)
	}
	sample.Interfaces = limitInterfaces(sample.Interfaces)
	c.live = push(c.live, sample, liveSamples)
	if len(c.pending) > 0 && !c.pending[0].At.Truncate(time.Minute).Equal(sample.At.Truncate(time.Minute)) {
		c.minutes = push(c.minutes, average(c.pending, c.pending[0].At.Truncate(time.Minute)), minuteSamples)
		c.pending = c.pending[:0]
	}
	c.pending = append(c.pending, sample)
}

func round(v float64) float64 { return math.Round(v*100) / 100 }

func push(rows []Sample, row Sample, limit int) []Sample {
	if len(rows) >= limit {
		copy(rows, rows[1:])
		rows = rows[:limit-1]
	}
	return append(rows, row)
}

func limitInterfaces(rows []Interface) []Interface {
	if len(rows) > MaxInterfaces {
		slices.SortFunc(rows, func(a, b Interface) int { return cmp.Compare(b.RXBits+b.TXBits, a.RXBits+a.TXBits) })
		rows = rows[:MaxInterfaces]
	}
	slices.SortFunc(rows, func(a, b Interface) int { return cmp.Compare(a.Name, b.Name) })
	return rows
}

// Reduce 把升序样本按 step 合并，用于限制长时间范围的点数。
func Reduce(rows []Sample, step time.Duration) []Sample {
	out := []Sample{}
	for start := 0; start < len(rows); {
		at, end := rows[start].At.Truncate(step), start+1
		for end < len(rows) && rows[end].At.Truncate(step).Equal(at) {
			end++
		}
		out = append(out, average(rows[start:end], at))
		start = end
	}
	return out
}

// average 合并从 start 开始的一段样本：速率与占用取平均，容量取最后一次，同时保留接收速率峰值。
func average(rows []Sample, start time.Time) Sample {
	out := rows[len(rows)-1]
	out.At, out.Seconds = start, 60
	n := float64(len(rows))
	var cpuSum, loadSum float64
	mean := func(pick func(Sample) *Process) *Process {
		var total Process
		seen := 0
		for _, row := range rows {
			if p := pick(row); p != nil {
				total.CPU += p.CPU
				total.Memory = max(total.Memory, p.Memory)
				seen++
			}
		}
		if seen == 0 {
			return nil
		}
		total.CPU = round(total.CPU / float64(seen))
		return &total
	}
	sums := map[string]*Interface{}
	for _, row := range rows {
		cpuSum += row.CPU
		loadSum += row.Load
		for _, i := range row.Interfaces {
			s := sums[i.Name]
			if s == nil {
				s = &Interface{Name: i.Name}
				sums[i.Name] = s
			}
			s.RXBits += i.RXBits
			s.TXBits += i.TXBits
			s.RXPackets += i.RXPackets
			s.TXPackets += i.TXPackets
			s.RXDropped += i.RXDropped
			s.RXPeak = max(s.RXPeak, i.RXPeak)
		}
	}
	out.CPU, out.Load = round(cpuSum/n), round(loadSum/n)
	out.Agent, out.Engine = mean(func(s Sample) *Process { return s.Agent }), mean(func(s Sample) *Process { return s.Engine })
	out.Interfaces = make([]Interface, 0, len(sums))
	for _, s := range sums {
		out.Interfaces = append(out.Interfaces, Interface{Name: s.Name, RXBits: round(s.RXBits / n), TXBits: round(s.TXBits / n),
			RXPackets: round(s.RXPackets / n), TXPackets: round(s.TXPackets / n), RXDropped: round(s.RXDropped / n), RXPeak: s.RXPeak})
	}
	out.Interfaces = limitInterfaces(out.Interfaces)
	return out
}

// Latest 返回最近一次样本，尚未完成首个区间时为空。
func (c *Collector) Latest() *Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.live) == 0 {
		return nil
	}
	value := c.live[len(c.live)-1]
	return &value
}

// Live 返回最近一小时的样本，Minutes 返回最近一天的分钟样本，均按时间升序。
func (c *Collector) Live() []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.live)
}

func (c *Collector) Minutes() []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.minutes)
}

// Unsent 返回平台尚未确认的分钟样本，最早的在前。平台中断期间最多补传一天。
func (c *Collector) Unsent(limit int) []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	at := slices.IndexFunc(c.minutes, func(s Sample) bool { return s.At.After(c.acknowledged) })
	if at < 0 {
		return nil
	}
	return slices.Clone(c.minutes[at:min(len(c.minutes), at+limit)])
}

func (c *Collector) Acknowledge(through time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if through.After(c.acknowledged) {
		c.acknowledged = through
	}
}
