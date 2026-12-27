package hostmetrics

import (
	"context"
	"math"
	"os"
	"testing"
	"time"
)

func sampleAt(at time.Time, cpu, rx float64) Sample {
	return Sample{At: at, Seconds: 5, CPU: cpu, Cores: 4, MemoryUsed: 1, MemoryTotal: 2, DiskUsed: 1, DiskTotal: 2,
		Engine: &Process{CPU: cpu, Memory: uint64(cpu)}, Interfaces: []Interface{{Name: "eth1", RXBits: rx, RXPeak: rx, RXPackets: rx / 8}}}
}

func TestMinuteAverageKeepsPeakAndProcessUsage(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 5, 0, time.UTC)
	rows := []Sample{sampleAt(start, 10, 800), sampleAt(start.Add(5*time.Second), 30, 2400)}
	rows[1].Engine = nil
	got := average(rows, start.Truncate(time.Minute))
	i := got.Interfaces[0]
	if got.CPU != 20 || got.Seconds != 60 || !got.At.Equal(start.Truncate(time.Minute)) || i.RXBits != 1600 || i.RXPeak != 2400 || got.Engine == nil || got.Engine.CPU != 10 {
		t.Fatal("分钟平均或峰值不正确", got)
	}
}

func TestReduceGroupsByStep(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	rows := []Sample{sampleAt(start, 10, 8), sampleAt(start.Add(4*time.Minute), 30, 24), sampleAt(start.Add(11*time.Minute), 50, 40)}
	got := Reduce(rows, 5*time.Minute)
	// 没有样本的时段保持空缺，不补零。
	if len(got) != 2 || got[0].CPU != 20 || !got[1].At.Equal(start.Add(10*time.Minute)) || got[1].Interfaces[0].RXPeak != 40 || len(Reduce(nil, time.Minute)) != 0 {
		t.Fatal("降采样结果不正确", got)
	}
}

func TestSamplesStayBoundedAndResumeAfterAcknowledgement(t *testing.T) {
	c := &Collector{}
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for i := range minuteSamples + 10 {
		c.minutes = push(c.minutes, sampleAt(start.Add(time.Duration(i)*time.Minute), 1, 1), minuteSamples)
	}
	if len(c.Minutes()) != minuteSamples || !c.Minutes()[0].At.Equal(start.Add(10*time.Minute)) {
		t.Fatal("分钟样本没有上限或丢弃了较新的记录")
	}
	first := c.Unsent(3)
	c.Acknowledge(first[2].At)
	c.Acknowledge(first[0].At)
	next := c.Unsent(3)
	if len(first) != 3 || len(next) != 3 || !next[0].At.Equal(first[2].At.Add(time.Minute)) {
		t.Fatal("补传没有从已确认位置继续", first, next)
	}
}

func TestCollectorMeasuresThisHost(t *testing.T) {
	c := &Collector{Path: t.TempDir() + "/state", Engine: func() int { return 0 }}
	now := time.Now()
	c.collect(context.Background(), os.Getpid(), now.Add(-Interval))
	if c.Latest() != nil {
		t.Fatal("首次读取没有区间，不能给出速率")
	}
	c.collect(context.Background(), os.Getpid(), now)
	got := c.Latest()
	if got == nil || !got.Valid(now) || got.MemoryTotal == 0 || got.DiskTotal == 0 || got.Agent == nil || got.Agent.Memory == 0 || got.Engine != nil {
		t.Fatal("本机运行数据不完整", got)
	}
	for _, mutate := range []func(*Sample){func(s *Sample) { s.CPU = math.NaN() }, func(s *Sample) { s.MemoryUsed = s.MemoryTotal + 1 }, func(s *Sample) { s.At = now.Add(time.Hour) }, func(s *Sample) { s.Interfaces = []Interface{{Name: "a"}, {Name: "a"}} }} {
		bad := *got
		mutate(&bad)
		if bad.Valid(now) {
			t.Fatal("无效样本被接受", bad)
		}
	}
}
