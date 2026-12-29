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
	// row 指向 window 中属于这个会话的计数，换到下一个时间窗后重新查找。
	window *tally
	row    *sampleCount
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
	rows     map[flowSample]*sampleCount
	other    Bucket
}

type Meter struct {
	mu          sync.Mutex
	iface       string
	epoch       string
	sessions    map[Flow]*flowSession
	windows     map[int64]*tally
	historySize int
	dropBase    *uint64
	closedUntil time.Time
	coverageAt  time.Time
	// 上一个报文所在的时间窗和会话。
	current     *tally
	currentFrom int64
	recentFlow  Flow
	recent      *flowSession
}

func New(iface, epoch string) *Meter {
	return &Meter{iface: iface, epoch: epoch, sessions: make(map[Flow]*flowSession), windows: make(map[int64]*tally)}
}

// Observe 计入一个报文。每个报文都会经过这里，已知会话只查一次会话表，连续到来的同一会话不再查表。
func (m *Meter) Observe(raw []byte, wire int, vlan *uint16, stamp time.Time) {
	data, ok := measure(raw, wire, vlan)
	if !ok || stamp.IsZero() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	point := stamp.UnixNano()
	sample := m.window(stamp, point)
	if sample == nil {
		return
	}
	flow, session := data.flow, m.recent
	if session == nil || m.recentFlow != flow {
		session = m.sessions[flow]
	}
	seenFlow := flow.Protocol != 0 && (session == nil || point >= session.epoch)
	newSession := seenFlow && (session == nil || point-session.last > int64(sessionIdle) || data.syn && (session.closed || session.synSequence != data.sequence))
	if newSession {
		if session == nil && len(m.sessions) >= maxSessions {
			// 会话表已满时仍按地址计入未识别流量，只是不再跟踪这个会话。
			seenFlow, newSession = false, false
			sample.limited = true
		} else {
			session = &flowSession{epoch: point, synSequence: data.sequence, label: Label{Status: "unknown"}}
		}
	}
	var row *sampleCount
	key := flowSample{flow: flow}
	if seenFlow {
		key.epoch = session.epoch
		if session.window == sample {
			row = session.row
		}
	}
	if row == nil {
		row = sample.rows[key]
	}
	found := row != nil
	if !found {
		if len(sample.rows) >= maxFlowsPerWindow {
			sample.limited = true
			sample.other.count(data, false, false)
			sample.changed = true
			return
		}
		row = &sampleCount{Label: Label{Status: "unknown"}}
		if seenFlow {
			row.Label = session.label
		}
		sample.rows[key] = row
		m.historySize++
	}
	if seenFlow {
		session.last = max(point, session.last)
		session.closed = session.closed || data.closing
		session.window, session.row = sample, row
		if newSession {
			m.sessions[flow] = session
		}
		m.recentFlow, m.recent = flow, session
	}
	row.Count.count(data, seenFlow && !found, newSession)
	sample.changed = true
}

// window 返回报文所属的时间窗，已经上报的时间窗返回空。报文大多落在同一个窗口，记住上次的结果。
func (m *Meter) window(stamp time.Time, point int64) *tally {
	if m.current == nil || point < m.currentFrom || point >= m.currentFrom+int64(Interval) {
		start := stamp.UTC().Truncate(Interval)
		if start.Before(m.closedUntil) {
			return nil
		}
		sample := m.windows[start.Unix()]
		if sample == nil {
			sample = &tally{start: start}
			m.windows[start.Unix()] = sample
		}
		if sample.rows == nil {
			sample.rows = make(map[flowSample]*sampleCount)
		}
		m.current, m.currentFrom = sample, start.UnixNano()
	}
	if m.current.revision > 0 {
		return nil
	}
	return m.current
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

// count 计入一个报文。active 表示会话在这个时间窗首次出现，fresh 表示新会话。
func (b *Bucket) count(data frame, active, fresh bool) {
	b.Packets++
	if data.backward {
		b.BToA += data.bytes
	} else {
		b.AToB += data.bytes
	}
	if active {
		b.Active++
	}
	if fresh {
		b.New++
	}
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
	key := flowSample{flow, session.epoch}
	for _, window := range m.windows {
		if value, exists := window.rows[key]; exists {
			value.Label, window.changed = label, true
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
	m.current, m.recent = nil, nil
	for flow, session := range m.sessions {
		// 不再引用已经上报的时间窗，使其能及时释放。
		session.window, session.row = nil, nil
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
