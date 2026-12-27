package flowmeter

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	maxFlowsPerWindow = 1 << 16
	// 同时跟踪的会话数，全部用满约占 80 MiB。每秒 2,000 个新会话时不会达到。
	maxSessions = 1 << 18
	// 保留的历史明细，用于稍后识别出应用时修正已经上报的窗口。超出时先丢弃最早的窗口。
	maxHistorySamples = 1 << 17
	// 静默这么久之后的报文算作新会话。
	sessionIdle = time.Minute
	// 会话结束后的保留时间，等待引擎稍后给出的识别结果。
	sessionRetention = 2 * sessionIdle
)

type flowSample struct {
	flow  Flow
	epoch int64
}

type flowSession struct {
	epoch, last int64
	synSequence uint32
	closed      bool
	label       Label
}

type sampleCount struct {
	Count Bucket
	Label Label
}

type tally struct {
	start    time.Time
	revision int64
	changed  bool
	limited  bool
	drops    *uint64
	rows     map[flowSample]sampleCount
	other    Bucket
}

type Meter struct {
	mu          sync.Mutex
	iface       string
	epoch       string
	sessions    map[Flow]flowSession
	windows     map[int64]*tally
	historySize int
	dropBase    *uint64
	closedUntil time.Time
	coverageAt  time.Time
}

func New(iface, epoch string) *Meter {
	return &Meter{iface: iface, epoch: epoch, sessions: make(map[Flow]flowSession), windows: make(map[int64]*tally)}
}

func (m *Meter) Observe(raw []byte, wire int, vlan *uint16, stamp time.Time) {
	data, ok := measure(raw, wire, vlan)
	if !ok || stamp.IsZero() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	start := stamp.UTC().Truncate(Interval)
	if start.Before(m.closedUntil) {
		return
	}
	sample := m.windows[start.Unix()]
	if sample == nil {
		sample = &tally{start: start, rows: make(map[flowSample]sampleCount)}
		m.windows[start.Unix()] = sample
	}
	if sample.revision > 0 {
		return
	}
	flow := data.flow
	session, tracked := m.sessions[flow]
	point := stamp.UnixNano()
	seenFlow := flow.Protocol != 0 && point >= session.epoch
	newSession := seenFlow && (session.epoch == 0 || point-session.last > int64(sessionIdle) || data.syn && (session.closed || session.synSequence != data.sequence))
	if newSession {
		session = flowSession{epoch: point, synSequence: data.sequence, label: Label{Status: "unknown"}}
	}
	if seenFlow && !tracked && len(m.sessions) >= maxSessions {
		// 会话表已满时仍按地址计入未识别流量，只是不再跟踪这个会话。
		seenFlow, newSession = false, false
		sample.limited = true
	}
	key := flowSample{flow: flow}
	if seenFlow {
		key.epoch = session.epoch
	}
	value, found := sample.rows[key]
	if !found {
		if len(sample.rows) >= maxFlowsPerWindow {
			sample.limited = true
			sample.other.add(packetCount(data, false, false))
			sample.changed = true
			return
		}
		value.Label = session.label
		if !seenFlow {
			value.Label = Label{Status: "unknown"}
		}
		m.historySize++
	}
	if seenFlow {
		session.last = max(point, session.last)
		session.closed = session.closed || data.closing
		m.sessions[flow] = session
	}
	value.Count.add(packetCount(data, seenFlow && !found, newSession))
	sample.rows[key] = value
	sample.changed = true
}

// Coverage 从实际打开采集套接字时开始。空窗口区分观察到零流量和观测缺失。
func (m *Meter) Coverage(opened time.Time, drops *uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.coverageAt = opened.UTC()
	m.dropBase = drops
}

func (m *Meter) Limit(at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := at.UTC().Truncate(Interval)
	if window := m.windows[start.Unix()]; window != nil {
		window.limited = true
	} else {
		m.windows[start.Unix()] = &tally{start: start, limited: true}
	}
}

func packetCount(data frame, active, fresh bool) Bucket {
	count := Bucket{Packets: 1}
	if data.backward {
		count.BToA = data.bytes
	} else {
		count.AToB = data.bytes
	}
	if active {
		count.Active = 1
	}
	if fresh {
		count.New = 1
	}
	return count
}

func (m *Meter) Classify(flow Flow, stamp time.Time, label Label) bool {
	if !label.valid() || label.Status == "unknown" || stamp.IsZero() {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[flow]
	point := stamp.UnixNano()
	if !ok || point < session.epoch-int64(time.Second) || point > session.last+int64(time.Second) {
		return false
	}
	if session.label.Status == "mixed" || session.label.Status == "candidate" && (label.Product != session.label.Product || label.Category != session.label.Category) {
		label = Label{Status: "mixed"}
	}
	if session.label == label {
		return true
	}
	session.label = label
	m.sessions[flow] = session
	key := flowSample{flow, session.epoch}
	for _, window := range m.windows {
		if value, exists := window.rows[key]; exists {
			value.Label = label
			window.rows[key], window.changed = value, true
		}
	}
	return true
}

func (m *Meter) Flush(at time.Time, drops *uint64) []Window {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := at.UTC().Truncate(Interval)
	start := current.Add(-Interval)
	if !m.coverageAt.IsZero() && m.coverageAt.Before(current) && !start.Before(m.closedUntil) {
		window := m.windows[start.Unix()]
		if window == nil {
			window = &tally{start: start}
			m.windows[start.Unix()] = window
		}
		window.changed = true
		window.limited = window.limited || start.Before(m.coverageAt)
	}
	m.closedUntil = maxTime(m.closedUntil, current)
	var output []Window
	var keys []int64
	for key := range m.windows {
		if key < current.Unix() {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		window := m.windows[key]
		if window.revision == 0 && window.start.Add(Interval).Equal(current) && drops != nil && m.dropBase != nil && *drops >= *m.dropBase {
			value := *drops - *m.dropBase
			window.drops = &value
		}
		if window.changed {
			window.revision++
			rows, limited := aggregate(window)
			output = append(output, Window{m.iface, m.epoch, window.start, key / 5, window.revision, limited, window.drops, rows})
			window.changed = false
		}
		if window.start.Before(current.Add(-CorrectionWindow)) || m.historySize > maxHistorySamples {
			m.historySize -= len(window.rows)
			delete(m.windows, key)
		}
	}
	for flow, session := range m.sessions {
		if at.UnixNano()-session.last > int64(sessionRetention) {
			delete(m.sessions, flow)
		}
	}
	m.dropBase = drops
	return output
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// mergeAddresses 在地址对超出明细行数时保留流量最大的地址对，其余按应用合并。合并只丢失地址，应用和识别状态的总量不变。
func mergeAddresses(rows []Bucket, other *Bucket) []Bucket {
	labels := make(map[Label]struct{})
	for _, row := range rows {
		labels[row.Label] = struct{}{}
	}
	keep := MaxRows - 1 - min(len(labels), MaxRows/2)
	merged := make(map[Label]Bucket)
	for _, row := range rows[keep:] {
		value := merged[row.Label]
		value.Label = row.Label
		value.add(row)
		merged[row.Label] = value
	}
	rest := slices.SortedFunc(maps.Values(merged), func(a, b Bucket) int {
		return cmp.Or(cmp.Compare(b.AToB+b.BToA, a.AToB+a.BToA), cmp.Compare(a.Status, b.Status), cmp.Compare(a.Product, b.Product), cmp.Compare(a.Category, b.Category), cmp.Compare(a.ProductName, b.ProductName))
	})
	rows = rows[:keep]
	for i, row := range rest {
		if i < MaxRows/2 {
			rows = append(rows, row)
		} else {
			other.add(row)
		}
	}
	return rows
}

func aggregate(window *tally) ([]Bucket, bool) {
	type dimension struct {
		a, b netip.Addr
		Label
	}
	values := make(map[dimension]Bucket, len(window.rows))
	for sample, value := range window.rows {
		key := dimension{sample.flow.A.Addr(), sample.flow.B.Addr(), value.Label}
		current := values[key]
		current.A, current.B, current.Label = key.a, key.b, key.Label
		current.add(value.Count)
		values[key] = current
	}
	rows := make([]Bucket, 0, len(values))
	for _, value := range values {
		rows = append(rows, value)
	}
	slices.SortFunc(rows, func(a, b Bucket) int {
		return cmp.Or(cmp.Compare(b.AToB+b.BToA, a.AToB+a.BToA), a.A.Compare(b.A), a.B.Compare(b.B),
			cmp.Compare(a.Status, b.Status), cmp.Compare(a.Product, b.Product), cmp.Compare(a.Category, b.Category), cmp.Compare(a.ProductName, b.ProductName))
	})
	other, limited := window.other, window.limited
	if len(rows) > MaxRows || other.Packets > 0 && len(rows) == MaxRows {
		rows = mergeAddresses(rows, &other)
		limited = true
	}
	if other.Packets > 0 {
		other.Status = "other"
		rows = append(rows, other)
	}
	return rows, limited || other.Packets > 0
}
