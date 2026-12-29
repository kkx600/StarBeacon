package agent

import (
	"log/slog"
	"strconv"
	"sync/atomic"
	"time"
)

// overload 判断事件是否已经来不及保存或上报。平台中断或磁盘过慢时，事件先占用本地队列，再留在检测日志的暂存中。
// 暂存写满后采集器会停止检测引擎，因此暂存用到一半时先舍弃协议和会话记录，把余量留给告警。
type overload struct {
	wal     *WAL
	capture *CaptureSupervisor
	active  bool
	since   time.Time
	skipped atomic.Int64
}

const recordsSkipped = "protocol_records_skipped"

// Active 由读取循环调用，降到一半以下才恢复，避免来回切换。
func (o *overload) Active() bool {
	spool := 0.0
	if o.capture != nil {
		spool = o.capture.spoolShare()
	}
	switch {
	case !o.active && spool >= 0.5:
		o.active, o.since = true, time.Now()
		o.skipped.Store(0)
		slog.Warn("事件来不及保存或上报，暂时只保存告警", "spool_percent", int(spool*100))
	case o.active && spool < 0.25:
		o.active = false
		slog.Warn("恢复保存全部事件", "skipped", o.skipped.Load(), "seconds", int(time.Since(o.since).Seconds()))
	}
	o.wal.setFailure(recordsSkipped, o.active)
	return o.active
}

// spoolShare 返回检测日志暂存占额度的比例，每两秒由管理循环更新。
func (s *CaptureSupervisor) spoolShare() float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	used, _ := strconv.ParseFloat(s.state.SpoolBytes, 64)
	budget, _ := strconv.ParseFloat(s.state.SpoolBudget, 64)
	if budget <= 0 {
		return 0
	}
	return used / budget
}
